/*++

Copyright (c) 2026 WinFPC contributors.

Module Name:

    FpcVendor.h

Abstract:

    Vendor command channel between the WinFPC engine adapter (running in
    the Windows Biometric service) and the WinFPC WBDI driver.

    The sensor matches on device: every WBDI capture hands one frame to
    the trustlet, and the engine adapter then asks the driver - through
    the codes below - to run the enrollment or identification step on
    that frame. Results come back in the shared structures, and the
    engine adapter records {TemplateId, FingerId} pairs in the WinBio
    database so verification can map a matched finger back to an account.

Environment:

    Win32, user mode only (shared by driver and adapters).

--*/

#pragma once

#ifndef _WINFPC_VENDOR_
#define _WINFPC_VENDOR_

//
// Vendor codes sit in the WBDI vendor range (function codes 0x8000+ of
// the biometric device type).
//
#define IOCTL_BFP_GET_SENSOR_INFO \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x8100u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_BEGIN_ENROLL \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x8101u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_UPDATE_ENROLL \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x8102u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_COMMIT_ENROLL \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x8103u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_DISCARD_ENROLL \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x8104u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_IDENTIFY \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x8105u, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 1)

//
// IOCTL_BFP_GET_SENSOR_INFO - geometry and capacity of the sensor as
// reported by the trustlet.
//
typedef struct _BFP_SENSOR_INFO {
    UINT32 PayloadSize;
    UINT32 Width;
    UINT32 Height;
    UINT32 MaxEnrollments;
} BFP_SENSOR_INFO, *PBFP_SENSOR_INFO;

//
// IOCTL_BFP_BEGIN_ENROLL - start an enrollment collection.
//
typedef struct _BFP_BEGIN_ENROLL {
    UINT32 PayloadSize;
    UINT32 SubFactor;
} BFP_BEGIN_ENROLL, *PBFP_BEGIN_ENROLL;

//
// IOCTL_BFP_UPDATE_ENROLL - enroll the frame captured by the most
// recent WBDI capture. Remaining counts the presses still needed.
//
typedef struct _BFP_ENROLL_STATUS {
    UINT32 PayloadSize;
    UINT32 Remaining;
    UINT32 TemplateId;
    UINT32 FingerId;
} BFP_ENROLL_STATUS, *PBFP_ENROLL_STATUS;

//
// IOCTL_BFP_COMMIT_ENROLL - finalize the collection; the trustlet
// returns the durable template identifier and the finger it stored.
//
typedef struct _BFP_ENROLL_COMMIT {
    UINT32 PayloadSize;
    UINT32 TemplateId;
    UINT32 FingerId;
} BFP_ENROLL_COMMIT, *PBFP_ENROLL_COMMIT;

//
// IOCTL_BFP_IDENTIFY - match the frame captured by the most recent WBDI
// capture against the enrolled set.
//
typedef struct _BFP_IDENTIFY_RESULT {
    UINT32 PayloadSize;
    UINT32 Matched;      // 0 = no match
    UINT32 FingerId;
    UINT32 TemplateId;
} BFP_IDENTIFY_RESULT, *PBFP_IDENTIFY_RESULT;

//
// Opaque record payload the engine adapter stores in the WinBio
// database alongside each enrolled account. The finger id doubles as
// the index vector element for content queries.
//
typedef struct _BFP_ENROLLMENT_RECORD {
    UINT32 TemplateId;
    UINT32 FingerId;
} BFP_ENROLLMENT_RECORD, *PBFP_ENROLLMENT_RECORD;

#pragma pack(pop)

#endif // _WINFPC_VENDOR_
