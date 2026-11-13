//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     FpcTee.cpp
//
// Abstract:
//
//     Implementation of the fingerpr TA command layer. See FpcTee.h.
//

#include "internal.h"
#include "FpcTee.h"

namespace {

//
// Full wire frame: three control words + [group][sub] + payload.
//
const ULONG FpcFrameHead = TZ_EXCHANGE_HEAD;                 // 12
const ULONG FpcMsgHead   = 8;                                // group + sub

} // unnamed namespace

FpcTee::FpcTee()
    : m_Channel(NULL),
      m_Session(0)
{
}

HRESULT
FpcTee::Attach(_In_ TzSecureChannel *Channel, _In_ UINT32 Session)
{
    if (Channel == NULL) {
        //
        // Detach: drop the session binding; further exchanges fail with
        // E_NOT_VALID_STATE until a new channel is attached.
        //
        m_Channel = NULL;
        m_Session = 0;
        return S_OK;
    }
    if (!Channel->Connected()) {
        return E_INVALIDARG;
    }
    m_Channel = Channel;
    m_Session = Session;
    return S_OK;
}

HRESULT
FpcTee::Exchange(
    _In_ UINT32 Group,
    _In_ UINT32 Sub,
    _In_reads_bytes_opt_(InLen) const VOID *InPayload, _In_ ULONG InLen,
    _Out_writes_bytes_opt_(OutLen) VOID *OutPayload, _In_ ULONG OutLen,
    _Out_opt_ INT32 *TaStatus)
{
    if (!IsAttached()) {
        return E_NOT_VALID_STATE;
    }
    if (InLen > FPC_TEE_MAX_PAYLOAD || OutLen > FPC_TEE_MAX_PAYLOAD) {
        return E_INVALIDARG;
    }

    UCHAR request[FpcFrameHead + FpcMsgHead + FPC_TEE_MAX_PAYLOAD];
    UCHAR response[FpcFrameHead + FpcMsgHead + FPC_TEE_MAX_PAYLOAD];

    RtlZeroMemory(request, sizeof(request));
    RtlZeroMemory(response, sizeof(response));

    PUINT32 msg = (PUINT32)(request + FpcFrameHead);
    msg[0] = Group;
    msg[1] = Sub;
    if (InLen && InPayload != NULL) {
        RtlCopyMemory(request + FpcFrameHead + FpcMsgHead, InPayload, InLen);
    }

    const ULONG requestBytes = FpcFrameHead + FpcMsgHead + InLen;
    const ULONG responseBytes = FpcFrameHead + FpcMsgHead + OutLen;

    INT32 trustletResult = 0;
    HRESULT hr = m_Channel->Exchange(m_Session,
                                     request, requestBytes,
                                     response, responseBytes,
                                     &trustletResult);
    if (FAILED(hr)) {
        return hr;
    }

    //
    // First u32 of the response payload is the trustlet result; the
    // remainder (if any) is caller-visible output.
    //
    PUINT32 rsp = (PUINT32)(response + FpcFrameHead);
    INT32 status = (INT32)rsp[0];
    if (TaStatus != NULL) {
        *TaStatus = status;
    }
    if (status != FPC_ERROR_NONE) {
        return HRESULT_FROM_WIN32(ERROR_REQUEST_OUT_OF_SEQUENCE);
    }
    if (OutLen && OutPayload != NULL) {
        RtlCopyMemory(OutPayload,
                      response + FpcFrameHead + FpcMsgHead,
                      OutLen);
    }
    return S_OK;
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
FpcTee::GetSensorInfo(_Out_writes_bytes_(OutLen) PVOID Info, _In_ ULONG OutLen)
{
    if (Info == NULL || OutLen == 0) {
        return E_INVALIDARG;
    }
    return Exchange(FPC_TEE_GROUP_DEBUG_INFO, 2, NULL, 0, Info, OutLen, NULL);
}

HRESULT
FpcTee::CaptureImage(_Out_opt_ INT32 *TaStatus)
{
    //
    // The TA parks inside the synchronous send until a finger event or
    // timeout; 0x0a/4 (capture_image) is the single-shot form used by the
    // Android capture worker after arming.
    //
    return Exchange(FPC_TEE_GROUP_SENSOR, 4, NULL, 0, NULL, 0, TaStatus);
}

HRESULT
FpcTee::BeginEnrol()
{
    return Exchange(FPC_TEE_GROUP_BIO, 1, NULL, 0, NULL, 0, NULL);
}

HRESULT
FpcTee::Enrol(_Out_opt_ INT32 *TaStatus, _Out_opt_ UINT32 *Remaining)
{
    UINT32 out[2] = {0, 0};
    HRESULT hr = Exchange(FPC_TEE_GROUP_BIO, 2, NULL, 0, out, sizeof(out), TaStatus);
    if (SUCCEEDED(hr) && Remaining != NULL) {
        *Remaining = out[0];
    }
    return hr;
}

HRESULT
FpcTee::EndEnrol(_Out_opt_ UINT32 *TemplateId, _Out_opt_ UINT32 *FingerId)
{
    UINT32 out[2] = {0, 0};
    HRESULT hr = Exchange(FPC_TEE_GROUP_BIO, 3, NULL, 0, out, sizeof(out), NULL);
    if (SUCCEEDED(hr)) {
        if (TemplateId != NULL) {
            *TemplateId = out[0];
        }
        if (FingerId != NULL) {
            *FingerId = out[1];
        }
    }
    return hr;
}

HRESULT
FpcTee::Identify(_Out_opt_ INT32 *TaStatus, _Out_opt_ UINT32 *FingerId,
                _Out_opt_ UINT32 *TemplateId)
{
    UINT32 out[2] = {0, 0};
    HRESULT hr = Exchange(FPC_TEE_GROUP_BIO, 4, NULL, 0, out, sizeof(out), TaStatus);
    if (SUCCEEDED(hr)) {
        if (FingerId != NULL) {
            *FingerId = out[0];
        }
        if (TemplateId != NULL) {
            *TemplateId = out[1];
        }
    }
    return hr;
}
