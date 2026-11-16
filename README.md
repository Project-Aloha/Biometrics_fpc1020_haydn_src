---
page_type: sample
description: "Contains the Windows Biometric Driver Interface sample and the Windows Biometric Service Adapter samples."
languages:
- cpp
products:
- windows
- windows-wdk
---

# Windows Biometric Driver Samples (UMDF Version 1)

The Windows Biometric Driver Samples contain the Windows Biometric Driver Interface sample and the Windows Biometric Service Adapter samples.

## Android Template Binding (Experimental)

WinFPC can optionally bind a fingerprint already enrolled in Android to a
Windows account through the normal WBF enrollment workflow. This mode imports
the same device's protected FPC database. It does not create a new fingerprint
template or use the temporary Gatekeeper-user enrollment bridge.

This mode is disabled in the generic package. The explicitly generated private
package described below enables it during installation. It has been compiled for ARM64 and exercised
with synthetic data; importing a real Android database, matching on the phone,
and Windows Hello login have not been verified. Keep password/PIN sign-in
available. Do not treat this as a production authentication implementation.

### Prerequisites

- A complete database from this phone's Android FPC implementation, containing
  the intended fingerprint. The inspected HAL uses
  `/data/vendor/fpc/user.db` and makes a backup after saving. A backup's name
  alone does not prove that it is current or compatible.
- Transfer the protected file unchanged. Do not remove the length field,
  decrypt it, or combine files from another phone. The Android loader sends
  the entire file to the TA, which remains responsible for its protection.
- For manual configuration, store the file on a local fixed disk, outside the
  source tree and generic driver package. The file must not be a directory or reparse point. The resolved
  handle path must also refer to a local fixed disk.
- The owner must be SYSTEM or Built-in Administrators. Allow entries are
  restricted to SYSTEM, Built-in Administrators, and read-only LocalService.
  Other principals, including a normal user's read or write grant, are
  rejected. Protect the containing directory as well. Configure these ACLs
  with administrator rights; WUDFHost needs read access, not write access.

The source database is opened read-only without write/delete sharing. WinFPC
never truncates or saves back to it, and does not access Android's original
filesystem or Gatekeeper records in this mode. No database belongs in Git.

### Configuration

Set these values at the root of the fingerprint device's driver software key
opened by `WdfDeviceOpenRegistryKey(..., PLUGPLAY_REGKEY_DRIVER, KEY_READ, ...)`:

| Value | Type | Setting |
| --- | --- | --- |
| `AndroidEnrollment` | `REG_DWORD` | `1` enables template binding; absent or `0` preserves normal enrollment |
| `AndroidDatabasePath` | `REG_SZ` | Absolute DOS path, for example `C:\ProgramData\WinFpc\android.db` |

Use the software key associated with the actual fingerprint device, not its
hardware `Device Parameters` key or a similarly named service key. Do not
configure a network path, environment-variable path, alternate data
stream, or a user-controlled template file. With binding enabled, a missing or
invalid database fails enrollment rather than falling back to Gatekeeper.
The generic INF does not enable this mode or ship a database.

### Preconfigured Private Package

The locally generated `out/WinFpcDriver-Android-Private-1.0.20` package includes the
provided database unchanged as `android.db`. It is private biometric material:
do not publish the directory, share it with another device, or commit it to Git.
The original backup and the generic package remain unchanged.

This private INF is version `11/16/2026, 1.0.20.0`. Installation copies the
database to `%SystemRoot%\System32\drivers\UMDF\WinFpcData\android.db`, sets
the protected file owner/DACL for SYSTEM, Administrators and read-only
LocalService, and writes `AndroidEnrollment=1` plus the installed database path
at the root of the device's driver software key. Its AddReg section is referenced
from `Biometric_Install.NT`, where `HKR` denotes that software key. The UMDF
reader opens the same key with `PLUGPLAY_REGKEY_DRIVER` and `KEY_READ`. No manual
database copy, ACL command, or registry editing is required for this package.

The previous `1.0.18.0` private package is retained unchanged. That package wrote
to hardware `Device Parameters`; its reader did not establish an explicit,
verified mapping to those values, and collapsed enable-query failures into
`0x8007064A`. Versions `1.0.19.0` and later use the documented software-key pairing and
preserves the original query status. It does not try the old location as a
fallback. The latest phone trace confirms configuration reads, the unchanged
332477-byte database import, the first real match and template isolation succeed.
The second capture succeeds, but identification returns `0xF11FC064`.

Version `1.0.20.0` completes each successful identify exchange with the original
BIO/5 update/finish command. The inspected TA requires engine state 1 for identify,
sets state 6 after it, and uses that finish command to release the previous result
and restore state 1. Repeating identify without it returns internal status 100,
mapped to the observed error. A failed finish never returns a matching ID. The
previous `1.0.19.0` package remains unchanged. Local production-function and
bounded actual-instruction checks are not verification of the new package on
the phone or of Windows Hello sign-in.

1. Transfer the entire private package directory to this phone's Windows
  installation. Keep all files together and do not replace `android.db` after
  signing; the catalog covers its exact contents.
2. Ensure this phone already trusts the existing WinFPC test certificate and
  permits this test-signed driver. The package does not configure certificate
  trust or boot policy. Do not use it on another device.
3. Open an administrator terminal in that directory and run:

  ```powershell
  pnputil /add-driver .\WinFpcDriver.inf /install
  ```

4. Confirm the matching fingerprint device is using version `1.0.20.0`, then
  restart Windows. If installation reports no matching device or a signature
  rejection, stop rather than removing unrelated driver packages.
5. Open Settings > Accounts > Sign-in options > Fingerprint recognition
  (Windows Hello) > Set up/Add another finger, and authorize with the Windows
  PIN when asked. Present a finger already enrolled in the supplied Android
  database, lift it, and present the same finger again. This binds an existing
  Android template; it does not learn a new finger.
6. Keep PIN/password sign-in available. After Windows reports successful
  binding, lock the phone and try that finger. The previous phone trace confirms
  import acceptance and a first on-device match, not completed binding,
  persistence or Hello sign-in. Those remain unverified for the new package.

To regenerate this private package, use the existing `driver/mkpkg.ps1` with
`-AndroidDatabaseFile` pointing to the complete protected database, in addition
to its normal build-output and kit-directory arguments. It creates a separate
output directory and refuses to overwrite an existing private package. The
source INX and generic package remain database-free and disabled by default.

Disabling the mode later requires setting the installed software-key value
`AndroidEnrollment` to zero; reinstalling a generic INF alone does not guarantee
that the existing device parameter is removed. This does not erase WBF records,
the installed bootstrap database, or the Android originals. The private package
also leaves a database copy in Driver Store, so removing only the source folder
does not remove every installed copy.

### Binding and Rollback

1. Enable the mode with the protected database path, then start adding a
	fingerprint using Windows account settings. Windows/WBF still owns account
	authorization and the eventual SID binding.
2. Present an Android-enrolled finger. A real TA match selects its template.
	Other templates are removed only from the currently loaded TA database;
	the protected source file is not rewritten.
3. Lift and present the same finger again. A fresh capture must match the same
	ID before the enrollment can be finalized. A non-match is not successful
	enrollment, and the previous capture token cannot be reused as a new sample.
4. The selected template is exported through the TA and checked for duplicates
	using the existing WBF path before WBF stores the record for the account.
	Importing a file alone never produces a Windows identity or a match.

After a successful WBF commit, ordinary matching uses the protected template
stored in the WBF record, not the bootstrap path. Additional bindings still
require the source database. Every binding starts with a fresh import of that
file. Cancel, device stop, and disconnect clear the binding session state.

Set `AndroidEnrollment` to `0` or remove it to restore the previous enrollment
path; this does not fix that path's Gatekeeper error -30. Remove any unwanted
Windows fingerprint through Windows settings. Disabling bootstrap alone does
not delete already committed WBF records or Android templates.

Configuration diagnostics are `AndroidConfigOpen`, `AndroidConfigEnable`, and
`AndroidConfigPath`. They report the original NTSTATUS and, for the enable
query, the DWORD value; they do not log the path or template contents. The
remaining stages are `AndroidDatabaseRead`, `AndroidDatabaseImport`,
`AndroidEnrollmentMatch`, and `AndroidEnrollmentRetain`. They report status,
size, or TA result only. `IdentifyComplete` reports the TA finish status and its
HRESULT; no template contents are logged. Failure at import is not permission to clear the
original database, bypass its integrity checks, or reset RPMB.

## Windows Biometric Driver Interface

This sample implements the Windows Biometric Driver Interface (WBDI). It contains skeleton code for handling the mandatory IOCTLs necessary to interoperate with the Windows Biometric Framework. A WBDI driver can be deployed in conjunction with an engine adapter DLL to allow a sensor to be exposed from the Windows Biometric Framework. This sample has been written to make use of the UMDF framework, which allows for ease of development and system stability.

## Windows Biometric Service Adapters

These samples provide skeleton code that developers can use as a basis for writing Sensor, Engine, and Storage Adapters for the Windows Biometric Service. Note that the stubs in these samples are non-functional, and Adapter writers will need to follow the programming guidelines in the WinBio Service documentation in order produce a working Adapter component.

## Build the sample

For information on how to build a driver solution using Microsoft Visual Studio, see [Building a Driver with Visual Studio and the WDK](https://docs.microsoft.com/windows-hardware/drivers/develop/building-a-driver).

> [!NOTE]
> You can obtain the co-installers by downloading the *wdfcoinstaller.msi* package from [WDK 8 Redistributable Components](https://go.microsoft.com/fwlink/p/?LinkID=253170).

## Installation

### Windows Biometric Driver Interface installation

The sample requires the use of a suitable fingerprint sensor. It does not capture real data, but it does create a biometric unit in the Windows Biometric Framework.

### Windows Biometric Service Adapters installation

To write and test an Adapter plug-in, it will be necessary to have a biometric device and a working WBDI driver for the device.

Adapters are generally installed along with the WBDI driver for the corresponding device. Consult the WinBio Service documentation for information on the INF file commands used for installing Adapters. Note that Adapters are trusted plug-in components, so they can only be installed using a privileged account.

## Design and operation

### Windows Biometric Driver Interface

This sample is taken from the UMDF FX2 sample and has been modified to expose WBDI. It has the necessary hooks to make this a WBDI driver:

- Installs WBDI driver, including correct class GUID settings and icons, and registry settings for Windows Biometric Framework configuration.
- Publishes WBDI device interface.
- Supports all the mandatory [WBDI IOCTLs](https://docs.microsoft.com/windows-hardware/drivers/ddi/content/_biometric/#ioctls).
- Supports cancellation.
- Can be opened with exclusivity.

All of these things are required for the Windows Biometric Framework service to recognize this device as a biometric device and set up a Biometric Unit. It allows the service to properly control the device.

The sample makes use of ATL support for simplified handling of COM objects with UMDF.

The driver makes use of a parallel queue so that multiple requests can be outstanding at once.

It uses device level-locking to simplify internal thread synchronization. This means that only one framework callback can be active at a time.

It supports cancellation of any IOCTL which may be I/O intensive, particularly a capture IOCTL. This sample does not have a real capture mechanism, so it is simulated by a 5 second delay returning a capture IOCTL. Cancellation is supported through the mechanism exposed by WUDF, with a callback for a request object. Cancellation support is required for all IOCTLs.

There are hooks for all [WBDI IOCTLs](https://docs.microsoft.com/windows-hardware/drivers/ddi/content/_biometric/#ioctls), including the optional IOCTLs.

PnP is very simple for this driver. It needs to only implement **OnPrepareHardware** and **OnReleaseHardware** from **IPnpCallbackHardware**.

Some device drivers may need to keep several pending reads to the WinUsb I/O target in order to properly flush all I/O that comes from the device during a capture.

### Windows Biometric Service Adapters

WinBio Adapters are plug-in components that provide a standard interface layer between the Windows Biometric Service and a biometric device. The WinBio Service recognizes three types of Adapters:

- Sensor Adapters - expose the sample-capture capabilities of the biometric device.
- Engine Adapters - expose the sample manipulation, template generation, and matching capabilities of the device.
- Storage Adapters - expose the template storage and retrieval capabilities of the device.

For many simple biometric devices, it will only be necessary to write a WBDI driver for the device plus an Engine Adapter to perform matching operations. Consult the programming guidelines in the WinBio Service documentation for more details.

Each Adapter sample contains a well-known interface-discovery function, whose job is to return the address of a function dispatch table. When the WinBio Service loads an Adapter plug-in, it uses the interface-discovery function to locate the dispatch table, and then calls various methods in the table to communicate with the biometric device. The purpose, arguments, and return codes of each Adapter method are described in the WinBio Service programming guidelines. More information on adapter plug-ins is available at [WBDI Plug-in Reference](https://docs.microsoft.com/windows/desktop/SecBioMet/plug-in-reference).
