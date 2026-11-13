# WinFPC — FPC1020 fingerprint port for Xiaomi haydn / K40 Pro (SM8350)

Windows port of the FPC1020 touch fingerprint sensor found on Redmi K40
Pro (codename *haydn*). The sensor is physically wired to a Trust
Zone-owned SPI controller, so HLOS software never talks to the sensor
directly — everything goes through the *fingerpr* trustlet.

## How it fits together

```
WinBio service
   │  WBDI IOCTLs (sample chassis, UMDF v1)
   ▼
WudfBioUsbSample.dll  ── this repo's driver/
   │  FpcTee          {group, sub} command framing
   │  TzSecureChannel resolve / exchange ioctls
   ▼
platform secure-channel driver (in-box, ACPI QCOM05DD)
   ▼
fingerpr trustlet ── SPI, matcher, template store all inside TZ
   ▲
TrEE extension (tree-ext/) registers + loads the trustlet at boot

EngineAdapter.dll (adapters/engine_adapter)
   │  vendor IOCTLs over the WBDI sensor handle
   ▼
On-device enroll / identify flows through the same driver
```

The trustlet image is platform property: it ships with the TrEE
extension package and is loaded at boot. The WBDI driver never loads or
unloads it — it resolves the running instance by registration name and
exchanges frames with it.

## ACPI resource and power flow

FPS1 declares `GpioInt` (finger-down, GPIO 38) and `GpioIo` (reset,
GPIO 39) in `_CRS`, plus a PEP-F package that votes the sensor rail
(L3C, 3.3 V) and sequences the reset pin per device power state.

- `OnPrepareHardware` (IPnpCallbackHardware2) walks the translated
  resource list, proves the interrupt arrived, and fails device start
  loudly when the board description is broken.
- `OnD0Entry` / `OnD0Exit` (IPnpCallback) bracket the powered window:
  once the PEP has applied the D0 sequence the driver attaches to the
  trustlet and brings its sensor path up; before the rail drops the
  session is parked again.
- The finger-down interrupt is declared wake-capable; the capture flow
  parks inside the synchronous trustlet exchange rather than an ISR
  (UMDF v1 has no interrupt delivery), so the GPIO line only needs to
  wake the SoC.

Board facts the port is pinned to (from the device tree and the stock
kernel driver):

| Signal | Value |
|---|---|
| Finger-down IRQ | TLMM GPIO 38, rising edge |
| Sensor reset    | TLMM GPIO 39 |
| Sensor rail     | L3C, 3.3 V |
| Reset timing    | high ≥100 µs → low 5 ms → high 5 ms |

## Repository layout

| Path | Contents |
|---|---|
| `driver/` | WBDI driver (Microsoft sample chassis + WinFPC sensor bring-up) |
| `driver/TzSecureChannel.*` | secure-channel session helper (resolve/exchange) |
| `driver/FpcTee.*` | fingerpr command layer: sensor init, capture, enroll, identify |
| `driver/inc/FpcVendor.h` | vendor IOCTL contract shared with the engine adapter |
| `adapters/` | WinBio adapters: engine (WinFPC), sensor/storage (built-in) |
| `tree-ext/` | TrEE extension INF: delivers + registers the fingerpr secure service |
| `acpi/` *(untracked)* | board ASL: FPS1 device + PEP-F power resources |
| `tools/` *(untracked)* | vendor-image utilities (mdt+b merger, INF packager) |
| `ta-out/` *(untracked)* | merged trustlet images staged from the vendor set |

## Installable driver package

Building the solution (Release|ARM64) assembles the complete package
through `driver/mkpkg.ps1`, hooked into both projects as an
after-build step — no manual scripts to run:

| File | Role |
|---|---|
| `out/WinFpcDriver/WinFpcDriver.inf` | rendered from the INX (ARM64) |
| `out/WinFpcDriver/WinFpcDriver.dll` | UMDF driver |
| `out/WinFpcDriver/WinFpcDriver.pdb` | driver symbols |
| `out/WinFpcDriver/EngineAdapter.dll` | WinBio engine adapter |
| `out/WinFpcDriver/EngineAdapter.pdb` | adapter symbols |
| `out/WinFpcDriver/winfpcdriver.cat` | package catalog (test-signed) |

The packager also generates and signs the catalog: `mkpkg.ps1` runs
inf2cat (`10_RS4_ARM64`) over the staged files and signs the result
with `driver/certs/winfpc-test.pfx` when present (the pfx is local,
not tracked). Deploy the matching certificate to the target machine -
or enable test signing - before installing.

Debug builds stage the same set into `out/WinFpcDriver-Debug`. The
packager tolerates partially built trees (missing artifacts are
skipped), so the package completes whichever project builds last; the
solution wires EngineAdapter after the driver for deterministic runs.

The INF has no catalog yet: test-sign the driver (or run with signature
enforcement off) before `pnputil /add-driver ... /install`. Install the
TrEE extension package (`tree-ext/out`) first — it ships the trustlet
images the driver attaches to at boot.

## Bring-up order

1. **TA loads** — install `tree-ext/out` package; confirm the platform
   TrEE stack accepts `fingerpr.mbn` (biggest risk item: signature and
   runtime compatibility are only provable on the phone).
2. **Device appears** — flash the ACPI additions; FPS1 should show up
   under the Biometric class with a driver-less badge until step 3.
3. **Driver binds** — build `Release|ARM64`, install the driver package
   and confirm a WinBio biometric unit appears; the driver must resolve
   the boot-loaded trustlet by name (step 1 has to be in place).
4. **Capture round trip** — exercise `IOCTL_BIOMETRIC_CAPTURE_DATA`;
   the driver performs a blocking exchange with the trustlet.
5. **Enroll/identify** — route the bio commands through the engine
   adapter (the stock engine skeleton needs a real implementation).

## Known open risks

- The secure-channel driver may restrict its device interface to
  privileged callers; the UMDF host's access is unverified.
- The exchange ioctl is unbuffered; UMDF buffer marshalling for that
  method is unverified on device.
- The capture flow assumes the trustlet parks inside the exchange until
  a finger event, which replaces the kernel GPIO wait the Android HAL
  uses. If the trustlet returns immediately instead, the driver needs a
  GPIO/interrupt path (PEP wake + UMDF interrupt) before capture works.
- The engine/storage adapters are still the non-functional skeletons.
