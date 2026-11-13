//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     TzSecureChannel.h
//
// Abstract:
//
//     Thin user-mode session helper for talking to trustlet images loaded
//     by the Qualcomm secure-channel driver exposed on SM8350 Windows
//     ports (the "qcscm" system device, ACPI QCOM05DD).
//
//     The wire contract was pinned down for this port by studying how the
//     stock Windows display driver opens a crypto trustlet and by diffing
//     against the Android QSEECom flow used by the stock fingerprint HAL:
//
//       - the platform TrEE stack loads registered secure services at
//         boot; drivers resolve the running instance by registration
//         name and get back a session id (buffered ioctl);
//       - one ioctl carries a command to a resolved session; the buffer
//         is [3 x u32 control words][app payload...] and the driver
//         walks the app payload through the offset/length control words
//         (unbuffered ioctl, so buffers must stay valid for the call).
//
//     Everything here is expressed from scratch for the WinFPC port; only
//     the numeric contract (device type, function codes, on-wire layout)
//     has to match the target driver, which it does by construction.
//

#pragma once

#include <windows.h>

//
// Device interface the secure-channel driver publishes.
// Value: 41C66D2A-A9F1-40CA-A329-AE096C03EE68
//
#define TZ_SCM_INTERFACE_STRING \
    L"{41C66D2A-A9F1-40CA-A329-AE096C03EE68}"

//
// Control codes. Device category 50001, function ids observed on the
// shipping SM8350 driver set.
//
#define TZ_SCM_DEVICE_CATEGORY   50001u

#define TZ_IOCTL_APP_RESOLVE \
    CTL_CODE(TZ_SCM_DEVICE_CATEGORY, 0x1017u, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TZ_IOCTL_APP_EXCHANGE \
    CTL_CODE(TZ_SCM_DEVICE_CATEGORY, 0x1019u, METHOD_NEITHER,  FILE_ANY_ACCESS)

//
// On-wire sizes. The exchange request/response frames each start with
// three u32 control words followed by the app-visible payload.
//
#define TZ_APP_NAME_MAX     32
#define TZ_PATH_MAX         256
#define TZ_EXCHANGE_HEAD    12

//
// How the resolution ioctl should locate the trustlet. The platform TrEE
// stack preloads registered secure services at boot, so drivers attach
// to the running instance by name instead of shipping images.
//
#define TZ_LOOKUP_BY_NAME  0L

#pragma pack(push, 1)

//
// Trustlet resolution request. The name field is the trustlet
// registration name; the trailing storage is part of the wire layout
// even though name lookups leave it empty.
//
typedef struct _TZ_APP_LOAD_INPUT {
    UCHAR  Name[TZ_APP_NAME_MAX];
    UINT32 Source;
    union {
        struct {
            UINT32 Bytes;
            UINT32 Offset;
        } Image;
        WCHAR  Path[TZ_PATH_MAX];
    } U;
} TZ_APP_LOAD_INPUT, *PTZ_APP_LOAD_INPUT;

typedef struct _TZ_APP_LOAD_OUTPUT {
    UINT32 Session;
    INT32  Result;
} TZ_APP_LOAD_OUTPUT, *PTZ_APP_LOAD_OUTPUT;

//
// Exchange frames. The app payload begins immediately after the third
// control word; callers fill the payload area and this layer fills the
// control words.
//
typedef struct _TZ_EXCHANGE_INPUT {
    UINT32 Session;
    UINT32 FrameBytes;    // whole frame length, head included
    UINT32 PayloadOffset; // TZ_EXCHANGE_HEAD for inline payloads
} TZ_EXCHANGE_INPUT, *PTZ_EXCHANGE_INPUT;

typedef struct _TZ_EXCHANGE_OUTPUT {
    UINT32 FrameBytes;
    UINT32 PayloadOffset;
    INT32  Result;
} TZ_EXCHANGE_OUTPUT, *PTZ_EXCHANGE_OUTPUT;

#pragma pack(pop)

//
// Session channel. Not internally synchronized; the WBDI sample already
// serializes device access, so callers ride on that.
//
class TzSecureChannel
{
public:
    TzSecureChannel();
    ~TzSecureChannel();

    //
    // Enumerate the secure-channel interface and grab a handle to it.
    //
    HRESULT
    Connect();

    //
    // Attach to a trustlet that the platform TrEE stack loaded at boot.
    // Name is the trustlet registration name (for the fingerprint port
    // that is "fingerpr"). Session receives the id used for exchanges.
    // The trustlet lifecycle belongs to the platform; this channel never
    // loads or drops images itself.
    //
    HRESULT
    QueryTrustlet(
        _In_z_ PCSTR Name,
        _Out_ UINT32 *Session
    );

    //
    // One round trip with the trustlet. Both frames must be at least
    // TZ_EXCHANGE_HEAD bytes; the payload areas follow the control words.
    // The response Result word is surfaced through TrustletResult when
    // provided.
    //
    HRESULT
    Exchange(
        _In_ UINT32 Session,
        _In_reads_bytes_(RequestBytes)  PVOID Request,
        _In_ ULONG RequestBytes,
        _Out_writes_bytes_(ResponseBytes) PVOID Response,
        _In_ ULONG ResponseBytes,
        _Out_opt_ INT32 *TrustletResult
    );

    BOOL
    Connected() const
    {
        return m_Handle != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE m_Handle;

    TzSecureChannel(const TzSecureChannel &);
    TzSecureChannel &operator=(const TzSecureChannel &);
};
