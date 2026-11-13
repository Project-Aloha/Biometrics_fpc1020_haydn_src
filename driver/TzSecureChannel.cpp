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
#include "TzSecureChannel.tmh"

#include <setupapi.h>
#include <initguid.h>
#include <strsafe.h>
#include <malloc.h>

#include "TzSecureChannel.h"

//
// 41C66D2A-A9F1-40CA-A329-AE096C03EE68
//
DEFINE_GUID(TZ_SCM_INTERFACE,
    0x41c66d2a, 0xa9f1, 0x40ca, 0xa3, 0x29, 0xae, 0x09, 0x6c, 0x03, 0xee, 0x68);

namespace {

HRESULT
FindInterfacePath(
    _Out_writes_(PathChars) PWSTR Path,
    _In_ ULONG PathChars
    )
{
    HDEVINFO set = SetupDiGetClassDevs(&TZ_SCM_INTERFACE,
                                       NULL,
                                       NULL,
                                       DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    HRESULT found = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);

    for (DWORD i = 0;
         FAILED(found);
         i++) {

        SP_DEVICE_INTERFACE_DATA entry;
        entry.cbSize = sizeof(entry);

        if (!SetupDiEnumDeviceInterfaces(set,
                                         NULL,
                                         &TZ_SCM_INTERFACE,
                                         i,
                                         &entry)) {
            break;
        }

        DWORD needed = 0;
        SetupDiGetDeviceInterfaceDetail(set, &entry, NULL, 0, &needed, NULL);
        if (needed == 0 || needed > PathChars * sizeof(WCHAR)) {
            continue;
        }

        SP_DEVICE_INTERFACE_DETAIL_DATA *detail =
            (SP_DEVICE_INTERFACE_DETAIL_DATA *)_malloca(needed);
        if (detail == NULL) {
            continue;
        }
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA);

        if (SetupDiGetDeviceInterfaceDetail(set, &entry, detail, needed, NULL, NULL) &&
            SUCCEEDED(StringCchCopyW(Path, PathChars, detail->DevicePath))) {
            found = S_OK;
        }
        _freea(detail);
    }

    SetupDiDestroyDeviceInfoList(set);
    return found;
}

} // unnamed namespace

TzSecureChannel::TzSecureChannel()
    : m_Handle(INVALID_HANDLE_VALUE)
{
}

TzSecureChannel::~TzSecureChannel()
{
    if (m_Handle != INVALID_HANDLE_VALUE) {
        CloseHandle(m_Handle);
        m_Handle = INVALID_HANDLE_VALUE;
    }
}

HRESULT
TzSecureChannel::Connect()
{
    if (Connected()) {
        return S_OK;
    }

    WCHAR path[512];
    HRESULT hr = FindInterfacePath(path, ARRAYSIZE(path));
    if (FAILED(hr)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! secure channel interface not found %!hresult!",
                    hr);
        return hr;
    }

    m_Handle = CreateFileW(path,
                           GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL,
                           OPEN_EXISTING,
                           0,
                           NULL);
    if (m_Handle == INVALID_HANDLE_VALUE) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! cannot open secure channel %!hresult!",
                    hr);
        return hr;
    }
    return S_OK;
}

HRESULT
TzSecureChannel::LoadTrustlet(
    _In_z_ PCSTR Name,
    _In_z_ PCWSTR ImagePath,
    _Out_ UINT32 *Session
    )
{
    if (!Connected() || Name == NULL || ImagePath == NULL || Session == NULL) {
        return E_INVALIDARG;
    }

    TZ_APP_LOAD_INPUT request;
    TZ_APP_LOAD_OUTPUT reply;

    RtlZeroMemory(&request, sizeof(request));
    RtlZeroMemory(&reply, sizeof(reply));

    HRESULT hr = StringCchCopyA((PSTR)request.Name,
                                ARRAYSIZE(request.Name),
                                Name);
    if (FAILED(hr)) {
        return hr;
    }

    hr = StringCchCopyW(request.U.Path, ARRAYSIZE(request.U.Path), ImagePath);
    if (FAILED(hr)) {
        return hr;
    }
    request.Source = TZ_LOAD_IMAGE_FILE;

    DWORD done = 0;
    if (!DeviceIoControl(m_Handle,
                         TZ_IOCTL_APP_LOAD,
                         &request, sizeof(request),
                         &reply, sizeof(reply),
                         &done, NULL)) {
        hr = HRESULT_FROM_WIN32(GetLastError());
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! trustlet load failed %!hresult!",
                    hr);
        return hr;
    }

    if (done < sizeof(reply) || reply.Result < 0) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! trustlet load rejected, tz result %d",
                    reply.Result);
        return E_FAIL;
    }

    *Session = reply.Session;
    return S_OK;
}

HRESULT
TzSecureChannel::Exchange(
    _In_ UINT32 Session,
    _In_reads_bytes_(RequestBytes) PVOID Request,
    _In_ ULONG RequestBytes,
    _Out_writes_bytes_(ResponseBytes) PVOID Response,
    _In_ ULONG ResponseBytes,
    _Out_opt_ INT32 *TrustletResult
    )
{
    if (!Connected() || Request == NULL || Response == NULL) {
        return E_INVALIDARG;
    }
    if (RequestBytes < TZ_EXCHANGE_HEAD || ResponseBytes < TZ_EXCHANGE_HEAD) {
        return E_INVALIDARG;
    }

    //
    // The exchange ioctl passes the frames through unmolested, so the
    // control words have to describe the payload placement ourselves:
    // payload always sits directly behind the head.
    //
    PTZ_EXCHANGE_INPUT frame = (PTZ_EXCHANGE_INPUT)Request;
    PTZ_EXCHANGE_OUTPUT result = (PTZ_EXCHANGE_OUTPUT)Response;

    frame->Session = Session;
    frame->FrameBytes = RequestBytes;
    frame->PayloadOffset = TZ_EXCHANGE_HEAD;

    RtlZeroMemory(result, sizeof(*result));
    result->FrameBytes = ResponseBytes;
    result->PayloadOffset = TZ_EXCHANGE_HEAD;

    DWORD done = 0;
    if (!DeviceIoControl(m_Handle,
                         TZ_IOCTL_APP_EXCHANGE,
                         Request, RequestBytes,
                         Response, ResponseBytes,
                         &done, NULL)) {
        HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! exchange failed %!hresult!",
                    hr);
        return hr;
    }

    if (TrustletResult != NULL) {
        *TrustletResult = result->Result;
    }
    if (done < sizeof(*result)) {
        return E_FAIL;
    }
    return S_OK;
}

HRESULT
TzSecureChannel::UnloadTrustlet(_In_ UINT32 Session)
{
    if (!Connected()) {
        return E_INVALIDARG;
    }

    TZ_APP_UNLOAD_INPUT request;
    TZ_APP_UNLOAD_OUTPUT reply;

    request.Session = Session;
    RtlZeroMemory(&reply, sizeof(reply));

    DWORD done = 0;
    if (!DeviceIoControl(m_Handle,
                         TZ_IOCTL_APP_UNLOAD,
                         &request, sizeof(request),
                         &reply, sizeof(reply),
                         &done, NULL)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }
    if (done < sizeof(reply) || reply.Result < 0) {
        return E_FAIL;
    }
    return S_OK;
}
