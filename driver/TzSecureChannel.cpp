//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     TzSecureChannel.cpp
//
// Abstract:
//
//     Implementation of the trustlet session channel. See TzSecureChannel.h.
//

#include "internal.h"

#include <setupapi.h>
#include <initguid.h>
#include <strsafe.h>
#include <malloc.h>
#include <trustedrt.h>

#include "TzSecureChannel.h"

//
// 41C66D2A-A9F1-40CA-A329-AE096C03EE68
//
DEFINE_GUID(
    TZ_SCM_INTERFACE,
    0x41c66d2a,
    0xa9f1,
    0x40ca,
    0xa3,
    0x29,
    0xae,
    0x09,
    0x6c,
    0x03,
    0xee,
    0x68
);

DEFINE_GUID(
    TZ_BIOMETRIC_SERVICE,
    0x2a51aa84,
    0x2dff,
    0x468c,
    0x96,
    0x29,
    0xb5,
    0x01,
    0x03,
    0xb9,
    0x69,
    0xd9
);

DEFINE_GUID(
    TZ_KEYMASTER_SERVICE,
    0xfa4c2e8a,
    0x5184,
    0x4c55,
    0xbe,
    0x8b,
    0x32,
    0x1f,
    0x9d,
    0xda,
    0x00,
    0x01
);

namespace
{

HRESULT
FindInterfacePath(
    _In_ const GUID &InterfaceGuid,
    _Out_writes_(PathChars) PWSTR Path,
    _In_ ULONG PathChars
)
{
    HDEVINFO set =
        SetupDiGetClassDevs(&InterfaceGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE)
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    HRESULT found = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);

    for (DWORD i = 0; FAILED(found); i++)
    {

        SP_DEVICE_INTERFACE_DATA entry;
        entry.cbSize = sizeof(entry);

        if (!SetupDiEnumDeviceInterfaces(set, NULL, &InterfaceGuid, i, &entry))
        {
            DWORD error = GetLastError();
            if (error != ERROR_NO_MORE_ITEMS)
            {
                found = HRESULT_FROM_WIN32(error);
            }
            break;
        }

        DWORD needed = 0;
        SetupDiGetDeviceInterfaceDetail(set, &entry, NULL, 0, &needed, NULL);
        if (needed == 0 || needed > PathChars * sizeof(WCHAR))
        {
            continue;
        }

        SP_DEVICE_INTERFACE_DETAIL_DATA *detail =
            (SP_DEVICE_INTERFACE_DETAIL_DATA *)_malloca(needed);
        if (detail == NULL)
        {
            continue;
        }
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA);

        if (SetupDiGetDeviceInterfaceDetail(set, &entry, detail, needed, NULL, NULL) &&
            SUCCEEDED(StringCchCopyW(Path, PathChars, detail->DevicePath)))
        {
            found = S_OK;
        }
        _freea(detail);
    }

    SetupDiDestroyDeviceInfoList(set);
    return found;
}

} // unnamed namespace

TzSecureChannel::TzSecureChannel()
    : m_Handle(INVALID_HANDLE_VALUE), m_BiometricService(INVALID_HANDLE_VALUE), m_SharedHandle(0),
      m_SharedPhysical(0), m_SharedVirtual(NULL)
{
}

TzSecureChannel::~TzSecureChannel()
{
    Disconnect();
}

HRESULT
TzSecureChannel::Disconnect()
{
    HRESULT hr = ReleaseSharedBuffer();
    if (FAILED(hr))
    {
        return hr;
    }
    if (m_Handle != INVALID_HANDLE_VALUE)
    {
        CloseHandle(m_Handle);
        m_Handle = INVALID_HANDLE_VALUE;
    }
    if (m_BiometricService != INVALID_HANDLE_VALUE)
    {
        CloseHandle(m_BiometricService);
        m_BiometricService = INVALID_HANDLE_VALUE;
    }
    return S_OK;
}
HRESULT
TzSecureChannel::ReleaseSharedBuffer()
{
    if (m_SharedHandle == 0)
    {
        return S_OK;
    }
    if (!Connected())
    {
        return E_NOT_VALID_STATE;
    }
    if (m_SharedVirtual != NULL)
    {
        SecureZeroMemory(m_SharedVirtual, 0x1000);
    }
    UINT64 request = m_SharedHandle;
    UINT32 result = ERROR_GEN_FAILURE;
    DWORD done = 0;
    if (!DeviceIoControl(
            m_Handle, TZ_IOCTL_SHARED_FREE, &request, sizeof(request), &result, sizeof(result),
            &done, NULL
        ))
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }
    if (done != sizeof(result) || result != 0)
    {
        FpcTraceStatus("SharedBufferFreeReply", result, done);
        return E_FAIL;
    }
    m_SharedHandle = 0;
    m_SharedPhysical = 0;
    m_SharedVirtual = NULL;
    return S_OK;
}

HRESULT
TzSecureChannel::ExchangeShared(
    _Inout_updates_bytes_(MessageBytes) PVOID Message,
    _In_ ULONG MessageBytes,
    _Out_ INT32 *AppResult
)
{
    const ULONG allocationBytes = 0x1000;
    struct SharedAllocationReply
    {
        UINT64 Handle;
        UINT64 Physical;
        PVOID Virtual;
    };
    UCHAR request[64] = {};
    UCHAR reply[64] = {};
    static_assert(sizeof(SharedAllocationReply) == 24, "SCM shared allocation ABI");
    static_assert(sizeof(TR_SERVICE_REQUEST) == 48, "TrEE service request ABI");
    static_assert(sizeof(TR_SERVICE_REQUEST_RESPONSE) == 16, "TrEE service response ABI");

    if (AppResult == NULL)
    {
        return E_INVALIDARG;
    }
    *AppResult = -1;
    if (!Connected() || m_BiometricService == INVALID_HANDLE_VALUE || Message == NULL ||
        MessageBytes < 8 || MessageBytes > allocationBytes)
    {
        return E_INVALIDARG;
    }
    if (m_SharedHandle != 0 && (m_SharedVirtual == NULL || m_SharedPhysical == 0))
    {
        return E_NOT_VALID_STATE;
    }
    if (m_SharedHandle == 0)
    {
        ULONG allocation = allocationBytes;
        SharedAllocationReply allocated = {};
        DWORD done = 0;
        if (!DeviceIoControl(
                m_Handle, TZ_IOCTL_SHARED_ALLOCATE, &allocation, sizeof(allocation), &allocated,
                sizeof(allocated), &done, NULL
            ))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        if (done != sizeof(allocated))
        {
            FpcTraceStatus("SharedBufferAllocateReply", ERROR_INVALID_DATA, done);
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        m_SharedHandle = allocated.Handle;
        m_SharedPhysical = allocated.Physical;
        m_SharedVirtual = allocated.Virtual;
        if (m_SharedVirtual == NULL || m_SharedPhysical == 0 || m_SharedHandle == 0)
        {
            HRESULT releaseHr = ReleaseSharedBuffer();
            FpcTraceStatus("SharedBufferAllocateRollback", releaseHr);
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
    }

    RtlZeroMemory(m_SharedVirtual, allocationBytes);
    CopyMemory(m_SharedVirtual, Message, MessageBytes);
    CopyMemory(request, &allocationBytes, sizeof(allocationBytes));
    CopyMemory(request + 4, &m_SharedPhysical, sizeof(m_SharedPhysical));
    TR_SERVICE_REQUEST serviceRequest = {};
    serviceRequest.InterfaceVersion = TRUSTED_RUNTIME_INTERFACE_VERSION;
    serviceRequest.ServiceMajorVersion = 1;
    serviceRequest.FunctionCode = 0;
    serviceRequest.InputBuffer = request;
    serviceRequest.InputBufferSize = sizeof(request);
    serviceRequest.OutputBuffer = reply;
    serviceRequest.OutputBufferSize = sizeof(reply);
    TR_SERVICE_REQUEST_RESPONSE serviceReply = {};
    DWORD done = 0;
    if (!DeviceIoControl(
            m_BiometricService, IOCTL_TR_EXECUTE_FUNCTION, &serviceRequest, sizeof(serviceRequest),
            &serviceReply, sizeof(serviceReply), &done, NULL
        ))
    {
        HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
        FpcTraceStatus("BiometricServiceSend", hr);
        return hr;
    }
    FpcTraceStatus("BiometricServiceSend", S_OK, done);
    if (done != sizeof(serviceReply) ||
        serviceReply.InterfaceVersion != TRUSTED_RUNTIME_INTERFACE_VERSION ||
        serviceReply.BytesWritten < sizeof(*AppResult) || serviceReply.BytesWritten > sizeof(reply))
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    CopyMemory(AppResult, reply, sizeof(*AppResult));
    if (*AppResult < 0)
    {
        const UINT32 encoded = static_cast<UINT32>(*AppResult);
        const UINT32 facility = (encoded >> 26) & 0x1f;
        const INT32 error = facility == 0 || facility == 0x1f
                                ? *AppResult
                                : -static_cast<INT32>((encoded >> 20) & 0x3f);
        FpcTraceStatus("FpccetCommand", *AppResult, 0u - static_cast<UINT32>(error));
        return error == -15 ? HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) : E_FAIL;
    }
    CopyMemory(Message, m_SharedVirtual, MessageBytes);
    return S_OK;
}

HRESULT
TzSecureChannel::Connect()
{
    if (Connected())
    {
        return S_OK;
    }

    WCHAR path[512];
    HRESULT hr = FindInterfacePath(TZ_BIOMETRIC_SERVICE, path, ARRAYSIZE(path));
    FpcTraceStatus("BiometricServiceEnumerate", hr);
    if (FAILED(hr))
    {
        return hr;
    }
    m_BiometricService = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        0, NULL
    );
    if (m_BiometricService == INVALID_HANDLE_VALUE)
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
        FpcTraceStatus("BiometricServiceOpen", hr);
        return hr;
    }
    FpcTraceStatus("BiometricServiceOpen", S_OK);

    TR_SERVICE_INFORMATION service = {};
    DWORD serviceBytes = 0;
    if (!DeviceIoControl(
            m_BiometricService, IOCTL_TR_SERVICE_QUERY, NULL, 0, &service, sizeof(service),
            &serviceBytes, NULL
        ))
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
    }
    else if (serviceBytes != sizeof(service) ||
             service.InterfaceVersion != TRUSTED_RUNTIME_INTERFACE_VERSION ||
             service.ServiceMajorVersion != 1 || service.ServiceMinorVersion != 0)
    {
        hr = HRESULT_FROM_WIN32(ERROR_REVISION_MISMATCH);
    }
    else
    {
        hr = S_OK;
    }
    FpcTraceStatus("BiometricServiceQuery", hr, serviceBytes);
    if (FAILED(hr))
    {
        Disconnect();
        return hr;
    }

    hr = FindInterfacePath(TZ_SCM_INTERFACE, path, ARRAYSIZE(path));
    if (FAILED(hr))
    {
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! secure channel interface not found %!hresult!", hr
        );
        Disconnect();
        return hr;
    }

    m_Handle = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        0, NULL
    );
    if (m_Handle == INVALID_HANDLE_VALUE)
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! cannot open secure channel %!hresult!", hr
        );
        Disconnect();
        return hr;
    }
    return S_OK;
}

HRESULT
TzSecureChannel::GetHardwareAuthKey(
    _Out_writes_bytes_(Capacity) UCHAR *Buffer,
    _In_ ULONG Capacity,
    _Out_ ULONG *Bytes
)
{
    if (Bytes == NULL)
    {
        return E_INVALIDARG;
    }
    *Bytes = 0;
    if (Buffer == NULL || Capacity == 0)
    {
        return E_INVALIDARG;
    }
    SecureZeroMemory(Buffer, Capacity);
    if (!Connected())
    {
        return E_NOT_VALID_STATE;
    }

    WCHAR path[512];
    HRESULT hr = FindInterfacePath(TZ_KEYMASTER_SERVICE, path, ARRAYSIZE(path));
    FpcTraceStatus("KeymasterServiceEnumerate", hr);
    if (FAILED(hr))
    {
        return hr;
    }
    HANDLE keymaster = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        0, NULL
    );
    if (keymaster == INVALID_HANDLE_VALUE)
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
        FpcTraceStatus("KeymasterServiceOpen", hr);
        return hr;
    }
    FpcTraceStatus("KeymasterServiceOpen", S_OK);

    UCHAR request[64] = {};
    UCHAR reply[0x3c0] = {};
    do
    {
        TR_SERVICE_INFORMATION service = {};
        DWORD done = 0;
        if (!DeviceIoControl(
                keymaster, IOCTL_TR_SERVICE_QUERY, NULL, 0, &service, sizeof(service), &done, NULL
            ))
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
        }
        else if (done != sizeof(service) ||
                 service.InterfaceVersion != TRUSTED_RUNTIME_INTERFACE_VERSION ||
                 service.ServiceMajorVersion != 1 || service.ServiceMinorVersion != 0)
        {
            hr = HRESULT_FROM_WIN32(ERROR_REVISION_MISMATCH);
        }
        FpcTraceStatus("KeymasterServiceQuery", hr);
        if (FAILED(hr))
        {
            break;
        }

        const UINT32 command[] = {0x205, 2};
        CopyMemory(request, command, sizeof(command));
        TR_SERVICE_REQUEST execute = {};
        execute.InterfaceVersion = TRUSTED_RUNTIME_INTERFACE_VERSION;
        execute.ServiceMajorVersion = 1;
        execute.FunctionCode = 0;
        execute.InputBuffer = request;
        execute.InputBufferSize = sizeof(request);
        execute.OutputBuffer = reply;
        execute.OutputBufferSize = sizeof(reply);
        TR_SERVICE_REQUEST_RESPONSE response = {};
        done = 0;
        if (!DeviceIoControl(
                keymaster, IOCTL_TR_EXECUTE_FUNCTION, &execute, sizeof(execute), &response,
                sizeof(response), &done, NULL
            ))
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
        }
        else if (done != sizeof(response) ||
                 response.InterfaceVersion != TRUSTED_RUNTIME_INTERFACE_VERSION ||
                 response.BytesWritten < 12 || response.BytesWritten > sizeof(reply))
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        FpcTraceStatus("KeymasterServiceSend", hr);
        if (FAILED(hr))
        {
            break;
        }

        INT32 result = -1;
        UINT32 offset = 0;
        UINT32 length = 0;
        CopyMemory(&result, reply, sizeof(result));
        CopyMemory(&offset, reply + 4, sizeof(offset));
        CopyMemory(&length, reply + 8, sizeof(length));
        FpcTraceStatus("KeymasterAuthKeyResult", result);
        if (result != 0)
        {
            hr = E_FAIL;
        }
        else if (offset < 12 || offset > response.BytesWritten || length == 0 ||
                 length > response.BytesWritten - offset || length > Capacity)
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        else
        {
            CopyMemory(Buffer, reply + offset, length);
            *Bytes = length;
        }
    } while (FALSE);

    SecureZeroMemory(reply, sizeof(reply));
    SecureZeroMemory(request, sizeof(request));
    CloseHandle(keymaster);
    return hr;
}
