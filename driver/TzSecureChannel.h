//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     TzSecureChannel.h
//
// Abstract:
//
//     User-mode channel to the registered biometric TrEE service.
//     The platform owns the trustlet lifecycle and application ID.
//     Commands use TrEE function 0; SCM supplies the shared allocation.
//
//     The FPC outer command references an SHMBRIDGE allocation by physical
//     address. Target permissions and runtime compatibility remain unverified.
//

#pragma once

#include <windows.h>

//
// Device interface the secure-channel driver publishes.
// Value: 41C66D2A-A9F1-40CA-A329-AE096C03EE68
//
#define TZ_SCM_INTERFACE_STRING L"{41C66D2A-A9F1-40CA-A329-AE096C03EE68}"

//
// Control codes. Device category 50001, function ids observed on the
// shipping SM8350 driver set.
//
#define TZ_SCM_DEVICE_CATEGORY 50001u

#define TZ_IOCTL_SHARED_ALLOCATE                                                                   \
    CTL_CODE(TZ_SCM_DEVICE_CATEGORY, 0x1043u, METHOD_NEITHER, FILE_ANY_ACCESS)
#define TZ_IOCTL_SHARED_FREE                                                                       \
    CTL_CODE(TZ_SCM_DEVICE_CATEGORY, 0x1044u, METHOD_NEITHER, FILE_ANY_ACCESS)

//
// Session channel. Not internally synchronized; the WBDI sample already
// serializes device access, so callers ride on that.
//
class TzSecureChannel
{
  public:
    TzSecureChannel();
    ~TzSecureChannel();

    HRESULT
    Disconnect();
    HRESULT
    ReleaseSharedBuffer();
    HRESULT
    ExchangeShared(
        _Inout_updates_bytes_(MessageBytes) PVOID Message,
        _In_ ULONG MessageBytes,
        _Out_ INT32 *AppResult
    );

    //
    // Open and retain the biometric service and shared-buffer provider.
    //
    HRESULT
    Connect();

    HRESULT
    GetHardwareAuthKey(
        _Out_writes_bytes_(Capacity) UCHAR *Buffer,
        _In_ ULONG Capacity,
        _Out_ ULONG *Bytes
    );

    HRESULT
    CreateEnrollmentAuthToken(
        _In_ UINT64 Challenge,
        _Out_writes_bytes_(Capacity) UCHAR *Token,
        _In_ ULONG Capacity,
        _Out_ ULONG *Bytes
    );

    BOOL
    Connected() const
    {
        return m_Handle != INVALID_HANDLE_VALUE;
    }

  private:
    HANDLE m_Handle;
    HANDLE m_BiometricService;
    UINT64 m_SharedHandle;
    UINT64 m_SharedPhysical;
    PVOID m_SharedVirtual;

    TzSecureChannel(const TzSecureChannel &);
    TzSecureChannel &
    operator=(const TzSecureChannel &);
};
