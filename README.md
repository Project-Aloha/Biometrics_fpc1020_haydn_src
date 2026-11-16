# WinFPC

Windows ARM64 fingerprint driver for Xiaomi Haydn (SM8350), using UMDF 2,
WBDI and Qualcomm TrEE. The engine adapter connects on-device matching to
Windows Biometric Framework (WBF) and Windows Hello.

## Enrollment

The current mode binds fingerprints already enrolled in Android on the same
phone. It does not learn new fingerprints in Windows.

- Use the complete, current FPC database from this phone. Android uses
  `/data/vendor/fpc/user.db`; a backup filename does not guarantee freshness.
- A new finger must first be enrolled in Android and included in the database
  used by the private package.
- Binding requires Windows account authorization and two fresh matches of the
  same finger. WBF checks duplicates and stores the selected protected template.
- Existing Windows bindings do not need to be removed when updating the driver.
  The bootstrap database is needed for additional bindings, not ordinary unlock.

The source database is read-only. Do not decrypt, truncate, publish or commit
it, and never use another phone's database.

## Build

- Visual Studio 2022, Windows SDK/WDK `10.0.26100.0`, UMDF `2.23`.
- Build `driver/WinFpcDriver.vcxproj` and
  `adapters/engine_adapter/EngineAdapter.vcxproj` with `Release | ARM64`.
- Package with `driver/mkpkg.ps1`, supplying `-DriverOutputDir`,
  `-EngineOutputDir` and `-KitBinDir`.
- Add `-AndroidDatabaseFile` for a preconfigured private package. The script
  copies the database unchanged and refuses to overwrite an existing private
  output directory. Generic packages contain no database and leave binding off.

## Install

Current private package: `out/WinFpcDriver-Android-Private-1.0.24`.

The phone must already trust the test certificate and permit the test-signed
driver. The package does not change certificate trust or boot policy.

1. Transfer the complete package to this phone's Windows installation.
2. Run in an administrator terminal inside the package directory:

   ```powershell
   pnputil /add-driver .\WinFpcDriver.inf /install
   ```

3. Confirm device version `1.0.24.0`, then restart Windows.
4. For a new binding, open Windows Hello fingerprint setup and authorize with
   the Windows PIN. Present an Android-enrolled finger, lift it, then present
   the same finger again.

Keep PIN/password sign-in available. Do not modify package files after signing;
the catalog covers the database too. Installation also retains a database copy
in Driver Store, so deleting the source folder does not remove every copy.

## Configuration

Private packages configure these values automatically in the device's driver
software key (`PLUGPLAY_REGKEY_DRIVER`), not hardware `Device Parameters`:

| Value | Type | Meaning |
| --- | --- | --- |
| `AndroidEnrollment` | `REG_DWORD` | `1` enables binding; absent or `0` uses native enrollment |
| `AndroidDatabasePath` | `REG_SZ` | Absolute local fixed-disk path to the protected database |

Manual database files must not be reparse points. Ownership must be SYSTEM or
Administrators; allow entries are limited to those principals and read-only
LocalService. Protect the containing directory as well.

Disabling binding does not erase WBF records, installed database copies or
Android templates. Native Windows enrollment remains blocked by Gatekeeper
error `-30`.

## Status

The user has reported successful fingerprint unlock with `1.0.24.0`. Local
regression, ARM64 build and package checks passed; repeated unlock, additional
bindings, restart persistence and power transitions still need device coverage.
The previously observed `SensorInit` error `0xE890808F` (`-9`) remains unresolved.
