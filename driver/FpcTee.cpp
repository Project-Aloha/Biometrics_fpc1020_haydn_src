//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     FpcTee.cpp
//
// Abstract:
//
//     Provisional fpccet command layer. See FpcTee.h.
//

#include "internal.h"
#include "FpcTee.h"

FpcTee::FpcTee() : m_Channel(NULL) {}

HRESULT
FpcTee::Attach(
    _In_opt_ TzSecureChannel *Channel
)
{
    if (Channel == NULL)
    {
        //
        // Detach: drop the session binding; further exchanges fail with
        // E_NOT_VALID_STATE until a new channel is attached.
        //
        m_Channel = NULL;
        return S_OK;
    }
    if (!Channel->Connected())
    {
        return E_INVALIDARG;
    }
    m_Channel = Channel;
    return S_OK;
}

HRESULT
FpcTee::Exchange(
    _In_ UINT32 Group,
    _In_ UINT32 Sub,
    _In_reads_bytes_opt_(InLen) const VOID *InPayload,
    _In_ ULONG InLen,
    _Out_writes_bytes_opt_(OutLen) VOID *OutPayload,
    _In_ ULONG OutLen,
    _Out_opt_ INT32 *TaStatus
)
{
    if (!IsAttached())
    {
        return E_NOT_VALID_STATE;
    }
    if (InLen > FPC_TEE_MAX_PAYLOAD || OutLen > FPC_TEE_MAX_PAYLOAD)
    {
        return E_INVALIDARG;
    }
    if ((InLen != 0 && InPayload == NULL) || (OutLen != 0 && OutPayload == NULL))
    {
        return E_INVALIDARG;
    }
    UCHAR message[8 + FPC_TEE_MAX_PAYLOAD] = {};
    CopyMemory(message, &Group, sizeof(Group));
    CopyMemory(message + 4, &Sub, sizeof(Sub));
    if (InLen != 0)
    {
        CopyMemory(message + 8, InPayload, InLen);
    }
    INT32 appResult = FPC_ERROR_IO;
    HRESULT hr = m_Channel->ExchangeShared(message, sizeof(message), &appResult);
    if (SUCCEEDED(hr) && appResult != 0 &&
        !(Group == FPC_TEE_GROUP_BIO && (Sub == 2 || (Sub == 4 && appResult == 12))) &&
        !(Group == FPC_TEE_GROUP_SENSOR && (Sub == 4 || ((Sub == 1 || Sub == 11) && appResult == 1))
        ))
    {
        hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    if (TaStatus != NULL)
    {
        *TaStatus = appResult;
    }
    FpcTraceStatus("FpccetExchange", hr, (Group << 16) | Sub);
    if (SUCCEEDED(hr) && OutLen != 0)
    {
        if (Group == FPC_TEE_GROUP_BIO && Sub == 4 && appResult == 12)
        {
            RtlZeroMemory(OutPayload, OutLen);
        }
        else
        {
            CopyMemory(OutPayload, message + 8, OutLen);
        }
    }
    SecureZeroMemory(message, sizeof(message));
    return hr;
}

HRESULT
FpcTee::SensorInit()
{
    return Exchange(FPC_TEE_GROUP_SENSOR, 0, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::SensorRelease()
{
    return Exchange(FPC_TEE_GROUP_SENSOR, 5, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::BioInit()
{
    return Exchange(FPC_TEE_GROUP_BIO, 0, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::InitHardwareAuth()
{
    if (!IsAttached())
    {
        return E_NOT_VALID_STATE;
    }

    UCHAR message[0x3c0] = {};
    ULONG bytes = 0;
    HRESULT hr = m_Channel->GetHardwareAuthKey(message + 12, sizeof(message) - 12, &bytes);
    if (SUCCEEDED(hr))
    {
        const UINT32 group = 3;
        const UINT32 sub = 5;
        CopyMemory(message, &group, sizeof(group));
        CopyMemory(message + 4, &sub, sizeof(sub));
        CopyMemory(message + 8, &bytes, sizeof(bytes));
        INT32 result = FPC_ERROR_IO;
        hr = m_Channel->ExchangeShared(message, sizeof(message), &result);
        FpcTraceStatus("HardwareAuthTaResult", result);
        if (SUCCEEDED(hr) && result != FPC_ERROR_NONE)
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        HRESULT releaseHr = m_Channel->ReleaseSharedBuffer();
        FpcTraceStatus("HardwareAuthBufferRelease", releaseHr);
        if (SUCCEEDED(hr))
        {
            hr = releaseHr;
        }
    }
    SecureZeroMemory(message, sizeof(message));
    return hr;
}

HRESULT
FpcTee::AuthorizeEnrollment()
{
    if (!IsAttached())
    {
        return E_NOT_VALID_STATE;
    }

    UINT64 challenge = 0;
    HRESULT hr = Exchange(FPC_TEE_GROUP_HW_AUTH, 2, NULL, 0, &challenge, sizeof(challenge), NULL);
    FpcTraceStatus("HardwareAuthChallenge", hr);
    if (FAILED(hr))
    {
        return hr;
    }

    UCHAR authorization[sizeof(UINT32) + 69] = {};
    ULONG tokenBytes = 0;
    hr = m_Channel->CreateEnrollmentAuthToken(
        challenge, authorization + sizeof(UINT32), sizeof(authorization) - sizeof(UINT32),
        &tokenBytes
    );
    FpcTraceStatus("HardwareAuthToken", hr, tokenBytes);
    if (SUCCEEDED(hr))
    {
        if (tokenBytes != sizeof(authorization) - sizeof(UINT32))
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        else
        {
            CopyMemory(authorization, &tokenBytes, sizeof(tokenBytes));
            hr = Exchange(
                FPC_TEE_GROUP_HW_AUTH, 3, authorization, sizeof(authorization), NULL, 0, NULL
            );
            FpcTraceStatus("HardwareAuthAuthorize", hr);
        }
    }
    SecureZeroMemory(authorization, sizeof(authorization));
    challenge = 0;
    return hr;
}

HRESULT
FpcTee::GetSensorInfo(
    _Out_writes_bytes_(OutLen) PVOID Info,
    _In_ ULONG OutLen
)
{
    if (Info == NULL || OutLen == 0)
    {
        return E_INVALIDARG;
    }
    RtlZeroMemory(Info, OutLen);
    return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
}

HRESULT
FpcTee::CheckStatus()
{
    if (!IsAttached())
    {
        return E_NOT_VALID_STATE;
    }
    UCHAR message[0x418] = {};
    const UINT32 group = FPC_TEE_GROUP_TA_INFO;
    CopyMemory(message, &group, sizeof(group));
    INT32 result = FPC_ERROR_IO;
    HRESULT hr = m_Channel->ExchangeShared(message, sizeof(message), &result);
    return FAILED(hr) ? hr : (result == 0 ? S_OK : E_FAIL);
}

HRESULT
FpcTee::CaptureImage(
    _Out_opt_ INT32 *TaStatus
)
{
    UINT32 parameters[] = {0, 0, 0, 1};
    INT32 result = FPC_ERROR_IO;
    HRESULT hr =
        Exchange(FPC_TEE_GROUP_SENSOR, 4, parameters, sizeof(parameters), NULL, 0, &result);
    if (TaStatus != NULL)
    {
        *TaStatus = result;
    }
    return SUCCEEDED(hr) && result != 0 ? WINBIO_E_BAD_CAPTURE : hr;
}

HRESULT
FpcTee::BeginEnrol()
{
    return Exchange(FPC_TEE_GROUP_BIO, 1, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::ArmFingerDown()
{
    return Exchange(FPC_TEE_GROUP_SENSOR, 3, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::ArmFingerUp()
{
    return Exchange(FPC_TEE_GROUP_SENSOR, 2, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::QualifyFingerDown(
    _Out_ BOOLEAN *Present
)
{
    if (Present == NULL)
    {
        return E_INVALIDARG;
    }
    *Present = FALSE;
    INT32 result = FPC_ERROR_IO;
    HRESULT hr = Exchange(FPC_TEE_GROUP_SENSOR, 11, NULL, 0, NULL, 0, &result);
    if (SUCCEEDED(hr))
    {
        *Present = result == 1;
    }
    return hr;
}

HRESULT
FpcTee::CheckFingerUp(
    _Out_ BOOLEAN *Released
)
{
    if (Released == NULL)
    {
        return E_INVALIDARG;
    }
    *Released = FALSE;
    INT32 result = FPC_ERROR_IO;
    HRESULT hr = Exchange(FPC_TEE_GROUP_SENSOR, 1, NULL, 0, NULL, 0, &result);
    if (SUCCEEDED(hr))
    {
        *Released = result == 1;
    }
    return hr;
}

HRESULT
FpcTee::Enrol(
    _Out_opt_ INT32 *TaStatus,
    _Out_opt_ UINT32 *Remaining
)
{
    UINT32 out = 0;
    INT32 result = FPC_ERROR_IO;
    if (Remaining != NULL)
    {
        *Remaining = 0;
    }
    HRESULT hr = Exchange(FPC_TEE_GROUP_BIO, 2, NULL, 0, &out, sizeof(out), &result);
    if (TaStatus != NULL)
    {
        *TaStatus = result;
    }
    if (FAILED(hr))
    {
        return hr;
    }
    switch (result)
    {
    case FPC_ERROR_NONE:
        return S_OK;
    case FPC_STATUS_ENROLL_PROGRESS:
    case FPC_STATUS_ENROLL_TOO_SIMILAR:
        if (out == 0)
        {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        if (Remaining != NULL)
        {
            *Remaining = out;
        }
        return S_OK;
    case FPC_STATUS_ENROLL_LOW_COVERAGE:
    case FPC_STATUS_ENROLL_LOW_QUALITY:
    case FPC_STATUS_ENROLL_LOW_MOBILITY:
        if (Remaining != NULL)
        {
            *Remaining = out;
        }
        return WINBIO_E_BAD_CAPTURE;
    default:
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
}

HRESULT
FpcTee::LoadEmptyDatabase()
{
    return Exchange(FPC_TEE_GROUP_BIO, 7, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::ExportDatabase(
    _Outptr_result_bytebuffer_(*Bytes) UCHAR **Data,
    _Out_ ULONG *Bytes
)
{
    if (Data == NULL || Bytes == NULL)
    {
        return E_INVALIDARG;
    }
    *Data = NULL;
    *Bytes = 0;
    ULONG size = 0;
    ULONG query = 0;
    HRESULT hr = Exchange(4, 6, &query, sizeof(query), &size, sizeof(size), NULL);
    if (FAILED(hr))
    {
        return hr;
    }
    if (size == 0 || size > FPC_TEE_MAX_DATABASE)
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    UCHAR *data = (UCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (data == NULL)
    {
        return E_OUTOFMEMORY;
    }
    hr = TransferDatabase(FALSE, data, size);
    if (FAILED(hr))
    {
        SecureZeroMemory(data, size);
        HeapFree(GetProcessHeap(), 0, data);
        return hr;
    }
    *Data = data;
    *Bytes = size;
    return S_OK;
}

HRESULT
FpcTee::ImportDatabase(
    _In_reads_bytes_(Bytes) const UCHAR *Data,
    _In_ ULONG Bytes
)
{
    if (Data == NULL || Bytes == 0 || Bytes > FPC_TEE_MAX_DATABASE)
    {
        return E_INVALIDARG;
    }
    return TransferDatabase(TRUE, const_cast<UCHAR *>(Data), Bytes);
}

HRESULT
FpcTee::RetainTemplate(
    _In_ UINT32 FingerId
)
{
    if (FingerId == 0)
    {
        return E_INVALIDARG;
    }
    UINT32 capacity = 25;
    UINT32 response[26] = {};
    HRESULT hr = Exchange(
        FPC_TEE_GROUP_BIO, 8, &capacity, sizeof(capacity), response, sizeof(response), NULL
    );
    if (FAILED(hr))
    {
        return hr;
    }
    if (response[0] == 0 || response[0] > capacity)
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    BOOL found = FALSE;
    for (UINT32 index = 1; index <= response[0]; ++index)
    {
        if (response[index] == 0)
        {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        for (UINT32 previous = 1; previous < index; ++previous)
        {
            if (response[previous] == response[index])
            {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
        }
        found = found || response[index] == FingerId;
    }
    if (!found)
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    for (UINT32 index = 1; index <= response[0]; ++index)
    {
        if (response[index] == FingerId)
        {
            continue;
        }
        hr = Exchange(FPC_TEE_GROUP_BIO, 9, &response[index], sizeof(UINT32), NULL, 0, NULL);
        if (FAILED(hr))
        {
            return hr;
        }
    }
    SecureZeroMemory(response, sizeof(response));
    hr = Exchange(
        FPC_TEE_GROUP_BIO, 8, &capacity, sizeof(capacity), response, sizeof(response), NULL
    );
    if (SUCCEEDED(hr) && (response[0] != 1 || response[1] != FingerId))
    {
        hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    return hr;
}

HRESULT
FpcTee::TransferDatabase(
    _In_ BOOLEAN Import,
    _Inout_updates_bytes_(Bytes) UCHAR *Data,
    _In_ ULONG Bytes
)
{
    ULONG parameters[] = {0, Import ? 1u : 0u, Bytes};
    HRESULT hr = Exchange(4, 14, parameters, sizeof(parameters), NULL, 0, NULL);
    if (FAILED(hr))
    {
        return hr;
    }
    UCHAR *message = (UCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x1000);
    if (message == NULL)
    {
        Exchange(4, 15, NULL, 0, NULL, 0, NULL);
        return E_OUTOFMEMORY;
    }
    const ULONG group = 4;
    const ULONG command = Import ? 17 : 16;
    ULONG offset = 0;
    while (offset < Bytes)
    {
        ULONG chunk = min(Bytes - offset, 0x1000u - 0x70u);
        RtlZeroMemory(message, 0x1000);
        CopyMemory(message, &group, sizeof(group));
        CopyMemory(message + 4, &command, sizeof(command));
        CopyMemory(message + 8, &chunk, sizeof(chunk));
        if (Import)
        {
            CopyMemory(message + 12, Data + offset, chunk);
        }
        INT32 remaining = -1;
        hr = m_Channel->ExchangeShared(message, 0x1000, &remaining);
        if (FAILED(hr))
        {
            break;
        }
        if ((ULONG)remaining != Bytes - offset - chunk)
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            break;
        }
        if (!Import)
        {
            CopyMemory(Data + offset, message + 12, chunk);
        }
        offset += chunk;
    }
    SecureZeroMemory(message, 0x1000);
    HeapFree(GetProcessHeap(), 0, message);
    HRESULT finishHr = Exchange(4, 15, NULL, 0, NULL, 0, NULL);
    return FAILED(hr) ? hr : finishHr;
}

HRESULT
FpcTee::EndEnrol(
    _Out_opt_ UINT32 *TemplateId,
    _Out_opt_ UINT32 *FingerId
)
{
    UINT32 fingerId = 0;
    HRESULT hr = Exchange(FPC_TEE_GROUP_BIO, 3, NULL, 0, &fingerId, sizeof(fingerId), NULL);
    if (SUCCEEDED(hr))
    {
        if (TemplateId != NULL)
        {
            *TemplateId = fingerId;
        }
        if (FingerId != NULL)
        {
            *FingerId = fingerId;
        }
    }
    return hr;
}

HRESULT
FpcTee::Identify(
    _Out_opt_ INT32 *TaStatus,
    _Out_opt_ UINT32 *FingerId,
    _Out_opt_ UINT32 *TemplateId
)
{
    if (FingerId != NULL)
    {
        *FingerId = 0;
    }
    if (TemplateId != NULL)
    {
        *TemplateId = 0;
    }
    UINT32 fingerId = 0;
    HRESULT hr = Exchange(FPC_TEE_GROUP_BIO, 4, NULL, 0, &fingerId, sizeof(fingerId), TaStatus);
    if (FAILED(hr))
    {
        return hr;
    }
    UINT32 updated = 0;
    INT32 finishStatus = FPC_ERROR_IO;
    hr = Exchange(FPC_TEE_GROUP_BIO, 5, NULL, 0, &updated, sizeof(updated), &finishStatus);
    FpcTraceStatus("IdentifyComplete", finishStatus, hr);
    if (FAILED(hr))
    {
        if (TaStatus != NULL)
        {
            *TaStatus = finishStatus;
        }
        return hr;
    }
    if (updated > 1)
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    if (SUCCEEDED(hr))
    {
        if (FingerId != NULL)
        {
            *FingerId = fingerId;
        }
        if (TemplateId != NULL)
        {
            *TemplateId = fingerId;
        }
    }
    return hr;
}
