/*++

    THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
    ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO
    THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
    PARTICULAR PURPOSE.

    Copyright (c) Microsoft Corporation. All rights reserved

Module Name:

    EngineAdapter.cpp

Abstract:

    This module contains a stub implementation of an Engine Adapter
    plug-in for the Windows Biometric service.

Author:

    -

Environment:

    Win32, user mode only.

Revision History:

NOTES:

    (None)

--*/

///////////////////////////////////////////////////////////////////////////////
//
// Header files...
//
///////////////////////////////////////////////////////////////////////////////
#include "precomp.h"
#include <windows.h>
#include <winioctl.h>
#include <winbio_ioctl.h>
#include "winbio_adapter.h"
#include "..\..\driver\inc\FpcVendor.h"
#include "EngineAdapter.h"
#include <TraceLoggingProvider.h>

TRACELOGGING_DEFINE_PROVIDER(
    g_FpcEngineTraceProvider,
    "WinFPC.Driver",
    (0x45c0544e, 0x8a86, 0x40c6, 0x9a, 0x63, 0x0c, 0xb8, 0x39, 0x30, 0x26, 0x90)
);

static HRESULT
FpcTraceEngineResult(
    _In_z_ PCSTR Stage,
    _In_ HRESULT Result,
    _In_ ULONG Detail = 0
)
{
    TraceLoggingWrite(
        g_FpcEngineTraceProvider, "Status", TraceLoggingLevel(4), TraceLoggingString(Stage, "Stage"),
        TraceLoggingHexInt32(Result, "Result"), TraceLoggingUInt32(Detail, "Detail")
    );
    return Result;
}

//
// WinFPC: vendor command channel shared with the WBDI driver.
//
#include "..\..\driver\inc\FpcVendor.h"

///////////////////////////////////////////////////////////////////////////////
//
// WinFPC helper: run one vendor command against the WBDI device through
// the sensor handle the biometric service opened for this pipeline.
//
///////////////////////////////////////////////////////////////////////////////

static HRESULT
SendVendorIoctl(
    _In_ PWINBIO_PIPELINE Pipeline,
    _In_ ULONG Code,
    _In_reads_bytes_opt_(InputBytes) PVOID Input,
    _In_ DWORD InputBytes,
    _Out_writes_bytes_opt_(OutputBytes) PVOID Output,
    _In_ DWORD OutputBytes,
    _Out_opt_ LPDWORD Returned
)
{
    DWORD localReturned = 0;

    if (Returned != NULL)
    {
        *Returned = 0;
    }
    if ((InputBytes != 0 && Input == NULL) || (OutputBytes != 0 && Output == NULL))
    {
        return E_INVALIDARG;
    }
    if (Pipeline == NULL || Pipeline->SensorHandle == NULL ||
        Pipeline->SensorHandle == INVALID_HANDLE_VALUE)
    {
        return WINBIO_E_DEVICE_FAILURE;
    }

    if (!DeviceIoControl(
            Pipeline->SensorHandle, Code, Input, InputBytes, Output, OutputBytes, &localReturned,
            NULL
        ))
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    if (OutputBytes != 0 && (localReturned > OutputBytes || localReturned < sizeof(UINT32) ||
                             (Code != IOCTL_BFP_COMMIT_ENROLL && localReturned != OutputBytes)))
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    if (OutputBytes != 0)
    {
        UINT32 payloadSize = 0;
        if (OutputBytes < sizeof(payloadSize))
        {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        CopyMemory(&payloadSize, Output, sizeof(payloadSize));
        if (payloadSize != localReturned)
        {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
    }

    if (Returned != NULL)
    {
        *Returned = localReturned;
    }
    return S_OK;
}

static HRESULT
MatchStoredRecords(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ const BFP_CAPTURE_TOKEN *Token,
    _In_opt_ PWINBIO_IDENTITY Subject,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE MatchedSubFactor,
    _Out_ PBOOLEAN Matched
)
{
    struct CandidateIdentity
    {
        WINBIO_IDENTITY Identity;
        WINBIO_BIOMETRIC_SUBTYPE SubFactor;
        BFP_ENROLLMENT_RECORD Record;
    };
    *Matched = FALSE;
    RtlZeroMemory(Identity, sizeof(*Identity));
    *MatchedSubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    ULONG indexVector[] = {0};
    HRESULT hr =
        Subject != NULL
            ? Pipeline->StorageInterface->QueryBySubject(Pipeline, Subject, SubFactor)
            : Pipeline->StorageInterface->QueryByContent(Pipeline, SubFactor, indexVector, 1);
    if (hr == WINBIO_E_DATABASE_NO_RESULTS || hr == WINBIO_E_DATABASE_NO_SUCH_RECORD)
    {
        return S_OK;
    }
    if (FAILED(hr))
    {
        return hr;
    }
    UCHAR *request = (UCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BFP_MAX_DATABASE_BYTES);
    CandidateIdentity *identities = (CandidateIdentity *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CandidateIdentity) * BFP_MAX_CANDIDATES
    );
    if (request == NULL || identities == NULL)
    {
        if (request != NULL)
        {
            HeapFree(GetProcessHeap(), 0, request);
        }
        if (identities != NULL)
        {
            HeapFree(GetProcessHeap(), 0, identities);
        }
        return E_OUTOFMEMORY;
    }
    BFP_MATCH_REQUEST header = {};
    header.Token = *Token;
    ULONG bytes = sizeof(header);
    hr = Pipeline->StorageInterface->FirstRecord(Pipeline);
    while (SUCCEEDED(hr))
    {
        WINBIO_STORAGE_RECORD record = {};
        hr = Pipeline->StorageInterface->GetCurrentRecord(Pipeline, &record);
        if (FAILED(hr))
        {
            break;
        }
        if (header.CandidateCount >= BFP_MAX_CANDIDATES || record.Identity == NULL ||
            record.Identity->Type != WINBIO_ID_TYPE_SID || record.PayloadBlob == NULL ||
            record.PayloadBlobSize != sizeof(BFP_ENROLLMENT_RECORD) ||
            record.TemplateBlob == NULL || record.TemplateBlobSize == 0 ||
            bytes > BFP_MAX_DATABASE_BYTES - sizeof(BFP_MATCH_CANDIDATE) ||
            record.TemplateBlobSize > BFP_MAX_DATABASE_BYTES - bytes - sizeof(BFP_MATCH_CANDIDATE))
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            break;
        }
        CandidateIdentity *identity = &identities[header.CandidateCount];
        identity->Identity = *record.Identity;
        identity->SubFactor = record.SubFactor;
        CopyMemory(&identity->Record, record.PayloadBlob, sizeof(identity->Record));
        BFP_MATCH_CANDIDATE candidate = {};
        candidate.FingerId = identity->Record.FingerId;
        candidate.DatabaseBytes = (ULONG)record.TemplateBlobSize;
        CopyMemory(request + bytes, &candidate, sizeof(candidate));
        bytes += sizeof(candidate);
        CopyMemory(request + bytes, record.TemplateBlob, candidate.DatabaseBytes);
        bytes += candidate.DatabaseBytes;
        ++header.CandidateCount;
        hr = Pipeline->StorageInterface->NextRecord(Pipeline);
    }
    if (hr == WINBIO_E_DATABASE_NO_MORE_RECORDS || hr == WINBIO_E_DATABASE_NO_RESULTS ||
        hr == WINBIO_E_DATABASE_NO_SUCH_RECORD)
    {
        hr = S_OK;
    }
    if (SUCCEEDED(hr) && header.CandidateCount != 0)
    {
        CopyMemory(request, &header, sizeof(header));
        BFP_IDENTIFY_RESULT result = {};
        hr = SendVendorIoctl(
            Pipeline, IOCTL_BFP_IDENTIFY, request, bytes, &result, sizeof(result), NULL
        );
        if (SUCCEEDED(hr) && result.Matched != 0)
        {
            if (result.Matched != 1 || result.CandidateIndex >= header.CandidateCount ||
                result.FingerId != identities[result.CandidateIndex].Record.FingerId ||
                result.TemplateId != identities[result.CandidateIndex].Record.TemplateId)
            {
                hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            else
            {
                *Identity = identities[result.CandidateIndex].Identity;
                *MatchedSubFactor = identities[result.CandidateIndex].SubFactor;
                *Matched = TRUE;
            }
        }
    }
    SecureZeroMemory(request, bytes);
    HeapFree(GetProcessHeap(), 0, request);
    SecureZeroMemory(identities, sizeof(CandidateIdentity) * BFP_MAX_CANDIDATES);
    HeapFree(GetProcessHeap(), 0, identities);
    return hr;
}

static VOID
ReleaseEnrollmentData(
    _Inout_ PWINIBIO_ENGINE_CONTEXT Context
)
{
    if (Context->EnrollmentBlob != NULL)
    {
        SecureZeroMemory(Context->EnrollmentBlob, Context->EnrollmentBlobBytes);
        HeapFree(GetProcessHeap(), 0, Context->EnrollmentBlob);
        Context->EnrollmentBlob = NULL;
        Context->EnrollmentBlobBytes = 0;
    }
    Context->DuplicateChecked = FALSE;
}

static HRESULT
FinalizeEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
)
{
    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    if (!context->EnrollmentActive || context->Remaining != 0)
    {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }
    if (context->EnrollmentBlob != NULL)
    {
        return S_OK;
    }
    const ULONG capacity = sizeof(BFP_ENROLL_COMMIT) + BFP_MAX_DATABASE_BYTES;
    UCHAR *output = (UCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, capacity);
    if (output == NULL)
    {
        return E_OUTOFMEMORY;
    }
    DWORD returned = 0;
    HRESULT hr =
        SendVendorIoctl(Pipeline, IOCTL_BFP_COMMIT_ENROLL, NULL, 0, output, capacity, &returned);
    BFP_ENROLL_COMMIT commit = {};
    if (SUCCEEDED(hr))
    {
        if (returned < sizeof(commit))
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        else
        {
            CopyMemory(&commit, output, sizeof(commit));
            if (commit.DatabaseBytes == 0 || commit.DatabaseBytes > BFP_MAX_DATABASE_BYTES ||
                commit.DatabaseBytes != returned - sizeof(commit) || commit.FingerId == 0 ||
                commit.TemplateId != commit.FingerId)
            {
                hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
        }
    }
    if (FAILED(hr))
    {
        SecureZeroMemory(output, capacity);
        HeapFree(GetProcessHeap(), 0, output);
        return hr;
    }
    context->EnrollmentBlob = output;
    context->EnrollmentBlobBytes = returned;
    context->TemplateId = commit.TemplateId;
    context->FingerId = commit.FingerId;
    context->SampleReady = TRUE;
    return S_OK;
}

///////////////////////////////////////////////////////////////////////////////
//
// Forward declarations for the Engine Adapter's interface routines...
//
///////////////////////////////////////////////////////////////////////////////
static HRESULT WINAPI
EngineAdapterAttach(_Inout_ PWINBIO_PIPELINE Pipeline);

static HRESULT WINAPI
EngineAdapterDetach(_Inout_ PWINBIO_PIPELINE Pipeline);

static HRESULT WINAPI
EngineAdapterClearContext(_Inout_ PWINBIO_PIPELINE Pipeline);

static HRESULT WINAPI
EngineAdapterEndOperation(_Inout_ PWINBIO_PIPELINE Pipeline);

static HRESULT WINAPI
EngineAdapterQueryPreferredFormat(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REGISTERED_FORMAT StandardFormat,
    _Out_ PWINBIO_UUID VendorFormat
);

static HRESULT WINAPI
EngineAdapterQueryIndexVectorSize(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T IndexElementCount
);

static HRESULT WINAPI
EngineAdapterQueryHashAlgorithms(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T AlgorithmCount,
    _Out_ PSIZE_T AlgorithmBufferSize,
    _Out_ PUCHAR *AlgorithmBuffer
);

static HRESULT WINAPI
EngineAdapterSetHashAlgorithm(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ SIZE_T AlgorithmBufferSize,
    _In_ PUCHAR AlgorithmBuffer
);

static HRESULT WINAPI
EngineAdapterAcceptSampleHint(_Inout_ PWINBIO_PIPELINE Pipeline, _Out_ PSIZE_T SampleHint);

static HRESULT WINAPI
EngineAdapterAcceptSampleData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_BIR SampleBuffer,
    _In_ SIZE_T SampleSize,
    _In_ WINBIO_BIR_PURPOSE Purpose,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
);

static HRESULT WINAPI
EngineAdapterExportEngineData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ WINBIO_BIR_DATA_FLAGS Flags,
    _Out_ PWINBIO_BIR *SampleBuffer,
    _Out_ PSIZE_T SampleSize
);

static HRESULT WINAPI
EngineAdapterVerifyFeatureSet(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_IDENTITY Identity,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PBOOLEAN Match,
    _Out_ PUCHAR *PayloadBlob,
    _Out_ PSIZE_T PayloadBlobSize,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
);

static HRESULT WINAPI
EngineAdapterIdentifyFeatureSet(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PUCHAR *PayloadBlob,
    _Out_ PSIZE_T PayloadBlobSize,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
);

static HRESULT WINAPI
EngineAdapterCreateEnrollment(_Inout_ PWINBIO_PIPELINE Pipeline);

static HRESULT WINAPI
EngineAdapterUpdateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
);

static HRESULT WINAPI
EngineAdapterGetEnrollmentStatus(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
);

static HRESULT WINAPI
EngineAdapterGetEnrollmentHash(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize
);

static HRESULT WINAPI
EngineAdapterCheckForDuplicate(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PBOOLEAN Duplicate
);

static HRESULT WINAPI
EngineAdapterCommitEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_IDENTITY Identity,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _In_ PUCHAR PayloadBlob,
    _In_ SIZE_T PayloadBlobSize
);

static HRESULT WINAPI
EngineAdapterDiscardEnrollment(_Inout_ PWINBIO_PIPELINE Pipeline);

static HRESULT WINAPI
EngineAdapterControlUnit(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ ULONG ControlCode,
    _In_ PUCHAR SendBuffer,
    _In_ SIZE_T SendBufferSize,
    _In_ PUCHAR ReceiveBuffer,
    _In_ SIZE_T ReceiveBufferSize,
    _Out_ PSIZE_T ReceiveDataSize,
    _Out_ PULONG OperationStatus
);

static HRESULT WINAPI
EngineAdapterControlUnitPrivileged(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ ULONG ControlCode,
    _In_ PUCHAR SendBuffer,
    _In_ SIZE_T SendBufferSize,
    _In_ PUCHAR ReceiveBuffer,
    _In_ SIZE_T ReceiveBufferSize,
    _Out_ PSIZE_T ReceiveDataSize,
    _Out_ PULONG OperationStatus
);
//-----------------------------------------------------------------------------

///////////////////////////////////////////////////////////////////////////////
//
// Interface dispatch table
//
///////////////////////////////////////////////////////////////////////////////
static WINBIO_ENGINE_INTERFACE g_EngineInterface = {
    WINBIO_ENGINE_INTERFACE_VERSION_1,
    WINBIO_ADAPTER_TYPE_ENGINE,
    sizeof(WINBIO_ENGINE_INTERFACE),
    {0xb876fdc8, 0x34e7, 0x471a, {0x82, 0xc8, 0x9c, 0xba, 0x6a, 0x35, 0x38, 0xec}},

    EngineAdapterAttach,
    EngineAdapterDetach,
    EngineAdapterClearContext,
    EngineAdapterQueryPreferredFormat,
    EngineAdapterQueryIndexVectorSize,
    EngineAdapterQueryHashAlgorithms,
    EngineAdapterSetHashAlgorithm,
    EngineAdapterAcceptSampleHint,
    EngineAdapterAcceptSampleData,
    EngineAdapterExportEngineData,
    EngineAdapterVerifyFeatureSet,
    EngineAdapterIdentifyFeatureSet,
    EngineAdapterCreateEnrollment,
    EngineAdapterUpdateEnrollment,
    EngineAdapterGetEnrollmentStatus,
    EngineAdapterGetEnrollmentHash,
    EngineAdapterCheckForDuplicate,
    EngineAdapterCommitEnrollment,
    EngineAdapterDiscardEnrollment,
    EngineAdapterControlUnit,
    EngineAdapterControlUnitPrivileged
};
//-----------------------------------------------------------------------------

///////////////////////////////////////////////////////////////////////////////
//
// Mandatory DLL entrypoint function.
//
///////////////////////////////////////////////////////////////////////////////
BOOL APIENTRY
DllMain(
    HANDLE ModuleHandle,
    DWORD ReasonForCall,
    LPVOID Reserved
)
{
    UNREFERENCED_PARAMETER(ModuleHandle);
    UNREFERENCED_PARAMETER(Reserved);

    if (ReasonForCall == DLL_PROCESS_ATTACH)
    {
        TraceLoggingRegister(g_FpcEngineTraceProvider);
    }
    else if (ReasonForCall == DLL_PROCESS_DETACH)
    {
        TraceLoggingUnregister(g_FpcEngineTraceProvider);
    }
    return TRUE;
}
//-----------------------------------------------------------------------------

///////////////////////////////////////////////////////////////////////////////
//
// Well-known interface-discovery function exported by the Engine Adapter
//
///////////////////////////////////////////////////////////////////////////////
HRESULT
WINAPI
WbioQueryEngineInterface(
    _Out_ PWINBIO_ENGINE_INTERFACE *EngineInterface
)
{
    if (EngineInterface == NULL)
    {
        return E_INVALIDARG;
    }
    *EngineInterface = &g_EngineInterface;
    return S_OK;
}
//-----------------------------------------------------------------------------

///////////////////////////////////////////////////////////////////////////////
//
// Engine Adapter action routines
//
///////////////////////////////////////////////////////////////////////////////
static HRESULT WINAPI
EngineAdapterAttach(
    _Inout_ PWINBIO_PIPELINE Pipeline
)
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;

    //
    // Allocate the engine context and hook it into the pipeline.
    //

    if (Pipeline == NULL || Pipeline->EngineContext != NULL)
    {
        return E_INVALIDARG;
    }

    context = (PWINIBIO_ENGINE_CONTEXT
    )HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WINIBIO_ENGINE_CONTEXT));
    if (context == NULL)
    {
        return E_OUTOFMEMORY;
    }

    Pipeline->EngineContext = context;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterDetach(
    _Inout_ PWINBIO_PIPELINE Pipeline
)
{
    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }

    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    SendVendorIoctl(Pipeline, IOCTL_BFP_DISCARD_ENROLL, NULL, 0, NULL, 0, NULL);
    ReleaseEnrollmentData(context);
    SecureZeroMemory(context, sizeof(*context));
    HeapFree(GetProcessHeap(), 0, context);
    Pipeline->EngineContext = NULL;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterClearContext(
    _Inout_ PWINBIO_PIPELINE Pipeline
)
{
    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }

    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    HRESULT hr = SendVendorIoctl(Pipeline, IOCTL_BFP_DISCARD_ENROLL, NULL, 0, NULL, 0, NULL);
    ReleaseEnrollmentData(context);
    SecureZeroMemory(context, sizeof(*context));
    return hr;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterQueryPreferredFormat(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REGISTERED_FORMAT StandardFormat,
    _Out_ PWINBIO_UUID VendorFormat
)
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // The vendor BIR identifies the current TA-resident frame.
    //

    if (StandardFormat == NULL || VendorFormat == NULL)
    {
        return E_INVALIDARG;
    }

    StandardFormat->Owner = WINBIO_NO_FORMAT_OWNER_AVAILABLE;
    StandardFormat->Type = WINBIO_NO_FORMAT_TYPE_AVAILABLE;
    *VendorFormat = BfpCaptureFormat;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterQueryIndexVectorSize(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T IndexElementCount
)
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // All isolated template databases share the content index 0.
    //

    if (IndexElementCount == NULL)
    {
        return E_INVALIDARG;
    }

    *IndexElementCount = 1;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterQueryHashAlgorithms(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T AlgorithmCount,
    _Out_ PSIZE_T AlgorithmBufferSize,
    _Out_ PUCHAR *AlgorithmBuffer
)
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // No standalone hash capability is offered.
    //

    if (AlgorithmCount == NULL || AlgorithmBufferSize == NULL || AlgorithmBuffer == NULL)
    {
        return E_INVALIDARG;
    }

    *AlgorithmCount = 0;
    *AlgorithmBufferSize = 0;
    *AlgorithmBuffer = NULL;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterSetHashAlgorithm(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ SIZE_T AlgorithmBufferSize,
    _In_ PUCHAR AlgorithmBuffer
)
{
    UNREFERENCED_PARAMETER(Pipeline);
    UNREFERENCED_PARAMETER(AlgorithmBuffer);

    //
    // No hash algorithms are advertised.
    //

    return AlgorithmBufferSize == 0 ? S_OK : E_NOTIMPL;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterAcceptSampleHint(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T SampleHint
)
{
    if (SampleHint == NULL)
    {
        return E_INVALIDARG;
    }
    *SampleHint = 0;
    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }
    return FpcTraceEngineResult("EngineSampleHint", E_NOTIMPL);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterAcceptSampleData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_BIR SampleBuffer,
    _In_ SIZE_T SampleSize,
    _In_ WINBIO_BIR_PURPOSE Purpose,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
)
{
    //
    // Match-on-device: the driver already handed the frame to the
    // trustlet during the WBDI capture, so there is nothing to consume
    // here. The enrollment or identification step runs when the service
    // follows up with UpdateEnrollment / IdentifyFeatureSet.
    //

    if (Pipeline == NULL || Pipeline->EngineContext == NULL || SampleBuffer == NULL ||
        SampleSize != sizeof(BFP_CAPTURE_BIR))
    {
        return E_INVALIDARG;
    }
    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    context->SampleReady = FALSE;
    BFP_CAPTURE_BIR sample;
    CopyMemory(&sample, SampleBuffer, sizeof(sample));
    if (sample.Bir.HeaderBlock.Offset != FIELD_OFFSET(BFP_CAPTURE_BIR, Header) ||
        sample.Bir.HeaderBlock.Size != sizeof(sample.Header) ||
        sample.Bir.VendorDataBlock.Offset != FIELD_OFFSET(BFP_CAPTURE_BIR, Token) ||
        sample.Bir.VendorDataBlock.Size != sizeof(sample.Token) ||
        sample.Bir.StandardDataBlock.Size != 0 || sample.Bir.SignatureBlock.Size != 0 ||
        sample.Header.Type != WINBIO_TYPE_FINGERPRINT || sample.Header.Purpose != Purpose ||
        !BfpIsSupportedCaptureFlags(sample.Header.DataFlags) ||
        (sample.Header.DataFlags & WINBIO_DATA_FLAG_OPTION_MASK_PRESENT) == 0 ||
        sample.Token.PayloadSize != sizeof(sample.Token) || sample.Token.Purpose != Purpose)
    {
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    HRESULT hr = SendVendorIoctl(
        Pipeline, IOCTL_BFP_VALIDATE_CAPTURE, &sample.Token, sizeof(sample.Token), NULL, 0, NULL
    );
    if (FAILED(hr))
    {
        return hr;
    }
    context->CaptureToken = sample.Token;
    context->SampleReady = TRUE;
    if (RejectDetail != NULL)
    {
        *RejectDetail = 0;
    }
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterExportEngineData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ WINBIO_BIR_DATA_FLAGS Flags,
    _Out_ PWINBIO_BIR *SampleBuffer,
    _Out_ PSIZE_T SampleSize
)
{
    UNREFERENCED_PARAMETER(Pipeline);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(SampleBuffer);
    UNREFERENCED_PARAMETER(SampleSize);
    return E_NOTIMPL;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterVerifyFeatureSet(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_IDENTITY Identity,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PBOOLEAN Match,
    _Out_ PUCHAR *PayloadBlob,
    _Out_ PSIZE_T PayloadBlobSize,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
)
{
    if (HashValue != NULL)
    {
        *HashValue = NULL;
    }
    if (HashSize != NULL)
    {
        *HashSize = 0;
    }

    if (Pipeline == NULL || Identity == NULL || Match == NULL ||
        Pipeline->StorageInterface == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }

    *Match = FALSE;
    if (PayloadBlob != NULL)
    {
        *PayloadBlob = NULL;
    }
    if (PayloadBlobSize != NULL)
    {
        *PayloadBlobSize = 0;
    }
    if (RejectDetail != NULL)
    {
        *RejectDetail = 0;
    }

    //
    // The trustlet matched the captured frame during the identify call;
    // verification then reduces to checking that the matched print
    // belongs to the claimed account.
    //

    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    if (!context->SampleReady || (context->CaptureToken.Purpose & WINBIO_PURPOSE_VERIFY) == 0)
    {
        return WINBIO_E_NO_CAPTURE_DATA;
    }
    context->SampleReady = FALSE;
    WINBIO_IDENTITY matchedIdentity = {};
    WINBIO_BIOMETRIC_SUBTYPE matchedSubFactor;
    return MatchStoredRecords(
        Pipeline, &context->CaptureToken, Identity, SubFactor, &matchedIdentity, &matchedSubFactor,
        Match
    );
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterIdentifyFeatureSet(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PUCHAR *PayloadBlob,
    _Out_ PSIZE_T PayloadBlobSize,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
)
{
    if (HashValue != NULL)
    {
        *HashValue = NULL;
    }
    if (HashSize != NULL)
    {
        *HashSize = 0;
    }

    if (Pipeline == NULL || Identity == NULL || SubFactor == NULL ||
        Pipeline->StorageInterface == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }

    RtlZeroMemory(Identity, sizeof(WINBIO_IDENTITY));
    Identity->Type = WINBIO_ID_TYPE_NULL;
    *SubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    if (PayloadBlob != NULL)
    {
        *PayloadBlob = NULL;
    }
    if (PayloadBlobSize != NULL)
    {
        *PayloadBlobSize = 0;
    }
    if (RejectDetail != NULL)
    {
        *RejectDetail = 0;
    }

    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    if (!context->SampleReady || (context->CaptureToken.Purpose & WINBIO_PURPOSE_IDENTIFY) == 0)
    {
        return WINBIO_E_NO_CAPTURE_DATA;
    }
    context->SampleReady = FALSE;
    BOOLEAN matched = FALSE;
    HRESULT hr = MatchStoredRecords(
        Pipeline, &context->CaptureToken, NULL, WINBIO_SUBTYPE_ANY, Identity, SubFactor, &matched
    );
    return FAILED(hr) ? hr : (matched ? S_OK : WINBIO_E_UNKNOWN_ID);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterCreateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
)
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    BFP_BEGIN_ENROLL begin;
    HRESULT hr;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    if (context->EnrollmentActive || context->EnrollmentBlob != NULL)
    {
        return WINBIO_E_INVALID_DEVICE_STATE;
    }

    RtlZeroMemory(&begin, sizeof(begin));
    begin.PayloadSize = sizeof(begin);
    begin.SubFactor = WINBIO_SUBTYPE_ANY;

    hr = SendVendorIoctl(Pipeline, IOCTL_BFP_BEGIN_ENROLL, &begin, sizeof(begin), NULL, 0, NULL);
    if (FAILED(hr))
    {
        return hr;
    }

    RtlZeroMemory(context, sizeof(WINIBIO_ENGINE_CONTEXT));
    context->EnrollmentActive = TRUE;
    context->Remaining = 1; // until the first update reports the real count
    return FpcTraceEngineResult("EngineBeginEnrollment", S_OK);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterUpdateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
)
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    BFP_ENROLL_STATUS status;
    HRESULT hr;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    if (RejectDetail != NULL)
    {
        *RejectDetail = 0;
    }

    RtlZeroMemory(&status, sizeof(status));
    if (!context->EnrollmentActive || !context->SampleReady ||
        (context->CaptureToken.Purpose & WINBIO_PURPOSE_ENROLL) == 0)
    {
        return FpcTraceEngineResult("EngineUpdateEnrollment", WINBIO_E_INVALID_DEVICE_STATE);
    }
    context->SampleReady = FALSE;
    hr = SendVendorIoctl(
        Pipeline, IOCTL_BFP_UPDATE_ENROLL, &context->CaptureToken, sizeof(context->CaptureToken),
        &status, sizeof(status), NULL
    );
    if (FAILED(hr))
    {
        return FpcTraceEngineResult("EngineUpdateEnrollment", hr);
    }
    if (FAILED(status.WinBioHresult))
    {
        if (RejectDetail != NULL)
        {
            *RejectDetail = WINBIO_FP_POOR_QUALITY;
        }
        return FpcTraceEngineResult("EngineUpdateEnrollment", status.WinBioHresult);
    }

    context->Remaining = status.Remaining;
    return FpcTraceEngineResult(
        "EngineUpdateEnrollment", context->Remaining == 0 ? S_OK : WINBIO_I_MORE_DATA,
        context->Remaining
    );
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterGetEnrollmentStatus(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
)
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    if (RejectDetail != NULL)
    {
        *RejectDetail = 0;
    }

    //
    // The trustlet counts the outstanding presses; the application-side
    // enrollment loop keeps capturing until the collection is ready to
    // commit. Progress travels through UpdateEnrollment's Remaining
    // count, so this call simply reports a healthy collection.
    //

    if (!context->EnrollmentActive)
    {
        return FpcTraceEngineResult("EngineEnrollmentStatus", WINBIO_E_INVALID_DEVICE_STATE);
    }
    return FpcTraceEngineResult(
        "EngineEnrollmentStatus", context->Remaining == 0 ? S_OK : WINBIO_I_MORE_DATA,
        context->Remaining
    );
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterGetEnrollmentHash(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize
)
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // The enrollment material stays inside the trustlet; no hash is
    // produced for the service.
    //

    if (HashValue == NULL || HashSize == NULL)
    {
        return E_INVALIDARG;
    }

    *HashValue = NULL;
    *HashSize = 0;
    return FpcTraceEngineResult("EngineEnrollmentHash", E_NOTIMPL);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterCheckForDuplicate(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PBOOLEAN Duplicate
)
{
    if (Pipeline == NULL || Identity == NULL || SubFactor == NULL || Duplicate == NULL ||
        Pipeline->StorageInterface == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }

    RtlZeroMemory(Identity, sizeof(WINBIO_IDENTITY));
    Identity->Type = WINBIO_ID_TYPE_NULL;
    *SubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    *Duplicate = FALSE;

    //
    // If the last captured frame matches an enrolled print, the
    // collection in progress is a duplicate.
    //

    PWINIBIO_ENGINE_CONTEXT context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    FpcTraceEngineResult("EngineDuplicateCheckEnter", S_OK, context->Remaining);
    if (context->DuplicateChecked)
    {
        return FpcTraceEngineResult("EngineDuplicateCheck", S_OK);
    }
    HRESULT hr = FinalizeEnrollment(Pipeline);
    if (FAILED(hr))
    {
        return FpcTraceEngineResult("EngineDuplicateFinalize", hr, context->Remaining);
    }
    if (!context->SampleReady)
    {
        return FpcTraceEngineResult("EngineDuplicateCheck", WINBIO_E_NO_CAPTURE_DATA);
    }
    context->SampleReady = FALSE;
    hr = MatchStoredRecords(
        Pipeline, &context->CaptureToken, NULL, WINBIO_SUBTYPE_ANY, Identity, SubFactor, Duplicate
    );
    context->DuplicateChecked = SUCCEEDED(hr) && !*Duplicate;
    return FpcTraceEngineResult("EngineDuplicateCheck", hr);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterCommitEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_IDENTITY Identity,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _In_ PUCHAR PayloadBlob,
    _In_ SIZE_T PayloadBlobSize
)
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    BFP_ENROLLMENT_RECORD record;
    WINBIO_STORAGE_RECORD storageRecord;
    ULONG indexVector[] = {0};
    HRESULT hr;

    UNREFERENCED_PARAMETER(PayloadBlob);
    UNREFERENCED_PARAMETER(PayloadBlobSize);

    if (Pipeline == NULL || Pipeline->EngineContext == NULL || Identity == NULL ||
        Pipeline->StorageInterface == NULL || Identity->Type != WINBIO_ID_TYPE_SID ||
        SubFactor == WINBIO_SUBTYPE_ANY || SubFactor == WINBIO_SUBTYPE_NO_INFORMATION)
    {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    if (!context->EnrollmentActive || context->Remaining != 0 || !context->DuplicateChecked ||
        context->EnrollmentBlob == NULL ||
        context->EnrollmentBlobBytes <= sizeof(BFP_ENROLL_COMMIT))
    {
        return FpcTraceEngineResult(
            "EngineCommitEnrollment", WINBIO_E_INVALID_DEVICE_STATE, context->Remaining
        );
    }

    //
    // Finalize the collection inside the trustlet, then keep a tiny
    // descriptor {template id, finger id} in the WinBio database so
    // later matches can be mapped back to this account.
    //

    record.TemplateId = context->TemplateId;
    record.FingerId = context->FingerId;

    RtlZeroMemory(&storageRecord, sizeof(storageRecord));
    storageRecord.Identity = (PWINBIO_IDENTITY)Identity;
    storageRecord.SubFactor = SubFactor;
    storageRecord.IndexElementCount = 1;
    storageRecord.IndexVector = indexVector;
    storageRecord.PayloadBlobSize = sizeof(record);
    storageRecord.PayloadBlob = (PUCHAR)&record;
    storageRecord.TemplateBlobSize = context->EnrollmentBlobBytes - sizeof(BFP_ENROLL_COMMIT);
    storageRecord.TemplateBlob = context->EnrollmentBlob + sizeof(BFP_ENROLL_COMMIT);

    hr = Pipeline->StorageInterface->AddRecord(Pipeline, &storageRecord);
    if (SUCCEEDED(hr))
    {
        ReleaseEnrollmentData(context);
        context->EnrollmentActive = FALSE;
        SendVendorIoctl(Pipeline, IOCTL_BFP_DISCARD_ENROLL, NULL, 0, NULL, 0, NULL);
    }
    return FpcTraceEngineResult("EngineCommitEnrollment", hr);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterDiscardEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
)
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    HRESULT hr;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL)
    {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;
    const DWORD remaining = context->Remaining;

    hr = SendVendorIoctl(Pipeline, IOCTL_BFP_DISCARD_ENROLL, NULL, 0, NULL, 0, NULL);

    ReleaseEnrollmentData(context);
    SecureZeroMemory(context, sizeof(WINIBIO_ENGINE_CONTEXT));
    return FpcTraceEngineResult("EngineDiscardEnrollment", hr, remaining);
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterControlUnit(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ ULONG ControlCode,
    _In_ PUCHAR SendBuffer,
    _In_ SIZE_T SendBufferSize,
    _In_ PUCHAR ReceiveBuffer,
    _In_ SIZE_T ReceiveBufferSize,
    _Out_ PSIZE_T ReceiveDataSize,
    _Out_ PULONG OperationStatus
)
{
    DWORD returned = 0;
    HRESULT hr;

    //
    // Only the read-only sensor query is exposed through generic controls.
    //

    if (ReceiveDataSize != NULL)
    {
        *ReceiveDataSize = 0;
    }
    if (OperationStatus != NULL)
    {
        *OperationStatus = ERROR_NOT_SUPPORTED;
    }
    if (ControlCode != IOCTL_BFP_GET_SENSOR_INFO)
    {
        return E_NOTIMPL;
    }
    if (SendBufferSize != 0 || ReceiveBufferSize != sizeof(BFP_SENSOR_INFO))
    {
        return E_INVALIDARG;
    }
    hr = SendVendorIoctl(
        Pipeline, ControlCode, SendBuffer, (DWORD)SendBufferSize, ReceiveBuffer,
        (DWORD)ReceiveBufferSize, &returned
    );

    if (ReceiveDataSize != NULL)
    {
        *ReceiveDataSize = returned;
    }
    if (OperationStatus != NULL)
    {
        *OperationStatus = SUCCEEDED(hr) ? ERROR_SUCCESS : (ULONG)hr;
    }
    return hr;
}
//-----------------------------------------------------------------------------

static HRESULT WINAPI
EngineAdapterControlUnitPrivileged(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ ULONG ControlCode,
    _In_ PUCHAR SendBuffer,
    _In_ SIZE_T SendBufferSize,
    _In_ PUCHAR ReceiveBuffer,
    _In_ SIZE_T ReceiveBufferSize,
    _Out_ PSIZE_T ReceiveDataSize,
    _Out_ PULONG OperationStatus
)
{
    //
    // Same channel; the driver applies its own access checks.
    //

    return EngineAdapterControlUnit(
        Pipeline, ControlCode, SendBuffer, SendBufferSize, ReceiveBuffer, ReceiveBufferSize,
        ReceiveDataSize, OperationStatus
    );
}
//-----------------------------------------------------------------------------
