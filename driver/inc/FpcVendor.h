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
// Vendor codes sit in the WBDI vendor range (function codes 0x800+ of
// the biometric device type).
//
#define IOCTL_BFP_GET_SENSOR_INFO                                                                  \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x800u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_BEGIN_ENROLL                                                                     \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x801u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_UPDATE_ENROLL                                                                    \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x802u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_COMMIT_ENROLL                                                                    \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x803u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_DISCARD_ENROLL                                                                   \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x804u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_IDENTIFY CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x805u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BFP_VALIDATE_CAPTURE                                                                 \
    CTL_CODE(FILE_DEVICE_BIOMETRIC, 0x806u, METHOD_BUFFERED, FILE_ANY_ACCESS)

static const GUID BfpCaptureFormat =
    {0x9f3d2728, 0x06c5, 0x4615, {0x97, 0x84, 0x0d, 0x2e, 0x97, 0xd8, 0x73, 0x6b}};

static inline BOOL
BfpIsSupportedCaptureFlags(
    UCHAR Flags
)
{
    const UCHAR dataType = Flags & ~WINBIO_DATA_FLAG_OPTION_MASK_PRESENT;
    return dataType == WINBIO_DATA_FLAG_RAW || dataType == WINBIO_DATA_FLAG_PROCESSED;
}

#pragma pack(push, 1)

#define BFP_MAX_DATABASE_BYTES (16u * 1024u * 1024u)
#define BFP_MAX_CANDIDATES 128u

typedef struct _BFP_CAPTURE_TOKEN
{
    UINT32 PayloadSize;
    UINT32 Purpose;
    GUID Nonce;
} BFP_CAPTURE_TOKEN, *PBFP_CAPTURE_TOKEN;

typedef struct _BFP_CAPTURE_BIR
{
    WINBIO_BIR Bir;
    WINBIO_BIR_HEADER Header;
    BFP_CAPTURE_TOKEN Token;
} BFP_CAPTURE_BIR, *PBFP_CAPTURE_BIR;

//
// IOCTL_BFP_GET_SENSOR_INFO - geometry and capacity of the sensor as
// reported by the trustlet.
//
typedef struct _BFP_SENSOR_INFO
{
    UINT32 PayloadSize;
    UINT32 Width;
    UINT32 Height;
    UINT32 MaxEnrollments;
} BFP_SENSOR_INFO, *PBFP_SENSOR_INFO;

//
// IOCTL_BFP_BEGIN_ENROLL - start an enrollment collection.
//
typedef struct _BFP_BEGIN_ENROLL
{
    UINT32 PayloadSize;
    UINT32 SubFactor;
} BFP_BEGIN_ENROLL, *PBFP_BEGIN_ENROLL;

//
// IOCTL_BFP_UPDATE_ENROLL - enroll the frame captured by the most
// recent WBDI capture. Remaining counts the presses still needed.
//
typedef struct _BFP_ENROLL_STATUS
{
    UINT32 PayloadSize;
    UINT32 Remaining;
    UINT32 TemplateId;
    UINT32 FingerId;
    HRESULT WinBioHresult;
} BFP_ENROLL_STATUS, *PBFP_ENROLL_STATUS;

//
// IOCTL_BFP_COMMIT_ENROLL - finalize the collection; the trustlet
// returns the durable template identifier and the finger it stored.
//
typedef struct _BFP_ENROLL_COMMIT
{
    UINT32 PayloadSize;
    UINT32 TemplateId;
    UINT32 FingerId;
    UINT32 DatabaseBytes;
} BFP_ENROLL_COMMIT, *PBFP_ENROLL_COMMIT;

typedef struct _BFP_MATCH_REQUEST
{
    BFP_CAPTURE_TOKEN Token;
    UINT32 CandidateCount;
} BFP_MATCH_REQUEST, *PBFP_MATCH_REQUEST;

typedef struct _BFP_MATCH_CANDIDATE
{
    UINT32 FingerId;
    UINT32 DatabaseBytes;
} BFP_MATCH_CANDIDATE, *PBFP_MATCH_CANDIDATE;

//
// IOCTL_BFP_IDENTIFY - match the frame captured by the most recent WBDI
// capture against the enrolled set.
//
typedef struct _BFP_IDENTIFY_RESULT
{
    UINT32 PayloadSize;
    UINT32 Matched; // 0 = no match
    UINT32 FingerId;
    UINT32 TemplateId;
    UINT32 CandidateIndex;
} BFP_IDENTIFY_RESULT, *PBFP_IDENTIFY_RESULT;

//
// Opaque record payload the engine adapter stores in the WinBio
// database alongside each enrolled account. The finger id doubles as
// the index vector element for content queries.
//
typedef struct _BFP_ENROLLMENT_RECORD
{
    UINT32 TemplateId;
    UINT32 FingerId;
} BFP_ENROLLMENT_RECORD, *PBFP_ENROLLMENT_RECORD;

#pragma pack(pop)

#endif // _WINFPC_VENDOR_
