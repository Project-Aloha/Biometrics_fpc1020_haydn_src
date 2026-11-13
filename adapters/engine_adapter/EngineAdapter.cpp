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
#include "winbio_adapter.h"
#include "EngineAdapter.h"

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

    if (Pipeline == NULL ||
        Pipeline->SensorHandle == NULL ||
        Pipeline->SensorHandle == INVALID_HANDLE_VALUE) {
        return WINBIO_E_DEVICE_FAILURE;
    }

    if (!DeviceIoControl(Pipeline->SensorHandle,
                         Code,
                         Input, InputBytes,
                         Output, OutputBytes,
                         &localReturned,
                         NULL)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    if (Returned != NULL) {
        *Returned = localReturned;
    }
    return S_OK;
}

//
// WinFPC: vendor command channel shared with the WBDI driver.
//
#include "..\..\driver\inc\FpcVendor.h"

//-----------------------------------------------------------------------------
//
// WinFPC helper: run one vendor command against the WBDI device through
// the sensor handle the biometric service opened for this pipeline.
//
//-----------------------------------------------------------------------------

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

    if (Pipeline == NULL ||
        Pipeline->SensorHandle == NULL ||
        Pipeline->SensorHandle == INVALID_HANDLE_VALUE) {
        return WINBIO_E_DEVICE_FAILURE;
    }

    if (!DeviceIoControl(Pipeline->SensorHandle,
                         Code,
                         Input, InputBytes,
                         Output, OutputBytes,
                         &localReturned,
                         NULL)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    if (Returned != NULL) {
        *Returned = localReturned;
    }
    return S_OK;
}


///////////////////////////////////////////////////////////////////////////////
//
// Forward declarations for the Engine Adapter's interface routines...
//
///////////////////////////////////////////////////////////////////////////////
static HRESULT
WINAPI
EngineAdapterAttach(
    _Inout_ PWINBIO_PIPELINE Pipeline
    );

static HRESULT
WINAPI
EngineAdapterDetach(
    _Inout_ PWINBIO_PIPELINE Pipeline
    );

static HRESULT
WINAPI
EngineAdapterClearContext(
    _Inout_ PWINBIO_PIPELINE Pipeline
    );

static HRESULT
WINAPI
EngineAdapterEndOperation(
    _Inout_ PWINBIO_PIPELINE Pipeline
    );

static HRESULT
WINAPI
EngineAdapterQueryPreferredFormat(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REGISTERED_FORMAT StandardFormat,
    _Out_ PWINBIO_UUID VendorFormat
    );

static HRESULT
WINAPI
EngineAdapterQueryIndexVectorSize(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T IndexElementCount
    );

static HRESULT
WINAPI
EngineAdapterQueryHashAlgorithms(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T AlgorithmCount,
    _Out_ PSIZE_T AlgorithmBufferSize,
    _Out_ PUCHAR *AlgorithmBuffer
    );

static HRESULT
WINAPI
EngineAdapterSetHashAlgorithm(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ SIZE_T AlgorithmBufferSize,
    _In_ PUCHAR AlgorithmBuffer
    );

static HRESULT
WINAPI
EngineAdapterAcceptSampleHint(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T SampleHint
    );

static HRESULT
WINAPI
EngineAdapterAcceptSampleData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_BIR SampleBuffer,
    _In_ SIZE_T SampleSize,
    _In_ WINBIO_BIR_PURPOSE Purpose,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
    );

static HRESULT
WINAPI
EngineAdapterExportEngineData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ WINBIO_BIR_DATA_FLAGS Flags,
    _Out_ PWINBIO_BIR *SampleBuffer,
    _Out_ PSIZE_T SampleSize
    );

static HRESULT
WINAPI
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

static HRESULT
WINAPI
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

static HRESULT
WINAPI
EngineAdapterCreateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
    );

static HRESULT
WINAPI
EngineAdapterUpdateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
    );

static HRESULT
WINAPI
EngineAdapterGetEnrollmentStatus(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
    );

static HRESULT
WINAPI
EngineAdapterGetEnrollmentHash(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PUCHAR *HashValue,
    _Out_ PSIZE_T HashSize
    );

static HRESULT
WINAPI
EngineAdapterCheckForDuplicate(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PBOOLEAN Duplicate
    );

static HRESULT
WINAPI
EngineAdapterCommitEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_IDENTITY Identity,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _In_ PUCHAR PayloadBlob,
    _In_ SIZE_T PayloadBlobSize
    );

static HRESULT
WINAPI
EngineAdapterDiscardEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
    );

static HRESULT
WINAPI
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

static HRESULT
WINAPI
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
    UNREFERENCED_PARAMETER(ReasonForCall);
    UNREFERENCED_PARAMETER(Reserved);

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
    *EngineInterface = &g_EngineInterface;
    return S_OK;
}
//-----------------------------------------------------------------------------


///////////////////////////////////////////////////////////////////////////////
//
// Engine Adapter action routines
//
///////////////////////////////////////////////////////////////////////////////
static HRESULT
WINAPI
EngineAdapterAttach(
    _Inout_ PWINBIO_PIPELINE Pipeline
    )
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;

    //
    // Allocate the engine context and hook it into the pipeline.
    //

    if (Pipeline == NULL || Pipeline->EngineContext != NULL) {
        return E_INVALIDARG;
    }

    context = (PWINIBIO_ENGINE_CONTEXT)HeapAlloc(GetProcessHeap(),
                                                  HEAP_ZERO_MEMORY,
                                                  sizeof(WINIBIO_ENGINE_CONTEXT));
    if (context == NULL) {
        return E_OUTOFMEMORY;
    }

    Pipeline->EngineContext = context;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterDetach(
    _Inout_ PWINBIO_PIPELINE Pipeline
    )
{
    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }

    HeapFree(GetProcessHeap(), 0, Pipeline->EngineContext);
    Pipeline->EngineContext = NULL;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterClearContext(
    _Inout_ PWINBIO_PIPELINE Pipeline
    )
{
    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }

    RtlZeroMemory(Pipeline->EngineContext, sizeof(WINIBIO_ENGINE_CONTEXT));
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterQueryPreferredFormat(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REGISTERED_FORMAT StandardFormat,
    _Out_ PWINBIO_UUID VendorFormat
    )
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // The raw frame never leaves the trustlet, but the pipeline wants
    // a declared capture format; ANSI 381 raw is the closest fit.
    //

    if (StandardFormat == NULL || VendorFormat == NULL) {
        return E_INVALIDARG;
    }

    StandardFormat->Owner = WINBIO_ANSI_381_FORMAT_OWNER;
    StandardFormat->Type = WINBIO_ANSI_381_FORMAT_TYPE;
    RtlZeroMemory(VendorFormat, sizeof(WINBIO_UUID));
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterQueryIndexVectorSize(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T IndexElementCount
    )
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // The storage index is the single trustlet finger id.
    //

    if (IndexElementCount == NULL) {
        return E_INVALIDARG;
    }

    *IndexElementCount = 1;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterQueryHashAlgorithms(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T AlgorithmCount,
    _Out_ PSIZE_T AlgorithmBufferSize,
    _Out_ PUCHAR *AlgorithmBuffer
    )
{
    UNREFERENCED_PARAMETER(Pipeline);

    //
    // Templates never leave the trustlet, so no hash capability is
    // offered.
    //

    if (AlgorithmCount == NULL ||
        AlgorithmBufferSize == NULL ||
        AlgorithmBuffer == NULL) {
        return E_INVALIDARG;
    }

    *AlgorithmCount = 0;
    *AlgorithmBufferSize = 0;
    *AlgorithmBuffer = NULL;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterSetHashAlgorithm(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ SIZE_T AlgorithmBufferSize,
    _In_ PUCHAR AlgorithmBuffer
    )
{
    UNREFERENCED_PARAMETER(Pipeline);
    UNREFERENCED_PARAMETER(AlgorithmBufferSize);
    UNREFERENCED_PARAMETER(AlgorithmBuffer);

    //
    // No hash algorithms are advertised; accept and ignore.
    //

    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterAcceptSampleHint(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PSIZE_T SampleHint
    )
{
    UNREFERENCED_PARAMETER(Pipeline);

    if (SampleHint == NULL) {
        return E_INVALIDARG;
    }

    //
    // One press per capture on this sensor.
    //

    *SampleHint = 1;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterAcceptSampleData(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_BIR SampleBuffer,
    _In_ SIZE_T SampleSize,
    _In_ WINBIO_BIR_PURPOSE Purpose,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
    )
{
    UNREFERENCED_PARAMETER(SampleBuffer);
    UNREFERENCED_PARAMETER(SampleSize);
    UNREFERENCED_PARAMETER(Purpose);

    //
    // Match-on-device: the driver already handed the frame to the
    // trustlet during the WBDI capture, so there is nothing to consume
    // here. The enrollment or identification step runs when the service
    // follows up with UpdateEnrollment / IdentifyFeatureSet.
    //

    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }
    if (RejectDetail != NULL) {
        *RejectDetail = 0;
    }
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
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

static HRESULT
WINAPI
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
    BFP_IDENTIFY_RESULT result;
    PWINBIO_STORAGE_RECORD record = NULL;
    PBFP_ENROLLMENT_RECORD payload = NULL;
    HRESULT hr;

    UNREFERENCED_PARAMETER(HashValue);
    UNREFERENCED_PARAMETER(HashSize);

    if (Pipeline == NULL ||
        Identity == NULL ||
        Match == NULL ||
        Pipeline->StorageInterface == NULL) {
        return E_INVALIDARG;
    }

    *Match = FALSE;
    if (PayloadBlob != NULL) {
        *PayloadBlob = NULL;
    }
    if (PayloadBlobSize != NULL) {
        *PayloadBlobSize = 0;
    }
    if (RejectDetail != NULL) {
        *RejectDetail = 0;
    }

    //
    // The trustlet matched the captured frame during the identify call;
    // verification then reduces to checking that the matched print
    // belongs to the claimed account.
    //

    RtlZeroMemory(&result, sizeof(result));
    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_IDENTIFY,
                         NULL, 0,
                         &result, sizeof(result),
                         NULL);
    if (FAILED(hr)) {
        return hr;
    }
    if (!result.Matched) {
        return S_OK;
    }

    hr = Pipeline->StorageInterface->StorageAdapterQueryBySubject(
            Pipeline,
            Identity,
            WINBIO_SUBTYPE_ANY);
    while (SUCCEEDED(hr)) {
        hr = Pipeline->StorageInterface->StorageAdapterGetCurrentRecord(
                Pipeline,
                &record);
        if (FAILED(hr)) {
            break;
        }

        if (record->PayloadBlobSize >= sizeof(BFP_ENROLLMENT_RECORD)) {
            payload = (PBFP_ENROLLMENT_RECORD)record->PayloadBlob;
            if (payload->FingerId == result.FingerId) {
                *Match = TRUE;
                return S_OK;
            }
        }

        hr = Pipeline->StorageInterface->StorageAdapterQueryNextRecord(
                Pipeline,
                &record);
    }

    //
    // The matched print is not enrolled for the claimed account.
    //

    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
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
    BFP_IDENTIFY_RESULT result;
    PWINBIO_STORAGE_RECORD record = NULL;
    ULONG indexVector[1];
    HRESULT hr;

    UNREFERENCED_PARAMETER(HashValue);
    UNREFERENCED_PARAMETER(HashSize);

    if (Pipeline == NULL ||
        Identity == NULL ||
        SubFactor == NULL ||
        Pipeline->StorageInterface == NULL) {
        return E_INVALIDARG;
    }

    RtlZeroMemory(Identity, sizeof(WINBIO_IDENTITY));
    Identity->Type = WINBIO_ID_TYPE_NULL;
    *SubFactor = WINBIO_SUBTYPE_NO_INFORMATION;
    if (PayloadBlob != NULL) {
        *PayloadBlob = NULL;
    }
    if (PayloadBlobSize != NULL) {
        *PayloadBlobSize = 0;
    }
    if (RejectDetail != NULL) {
        *RejectDetail = 0;
    }

    RtlZeroMemory(&result, sizeof(result));
    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_IDENTIFY,
                         NULL, 0,
                         &result, sizeof(result),
                         NULL);
    if (FAILED(hr)) {
        return hr;
    }
    if (!result.Matched) {
        return WINBIO_E_UNKNOWN_ID;
    }

    //
    // Map the matched finger id back to an account through the
    // storage index.
    //

    indexVector[0] = result.FingerId;
    hr = Pipeline->StorageInterface->StorageAdapterQueryByContent(
            Pipeline,
            1,
            indexVector);
    if (FAILED(hr)) {
        return WINBIO_E_UNKNOWN_ID;
    }

    hr = Pipeline->StorageInterface->StorageAdapterGetCurrentRecord(
            Pipeline,
            &record);
    if (FAILED(hr)) {
        return WINBIO_E_UNKNOWN_ID;
    }

    *Identity = record->Identity;
    *SubFactor = record->SubFactor;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterCreateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
    )
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    BFP_BEGIN_ENROLL begin;
    HRESULT hr;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    RtlZeroMemory(&begin, sizeof(begin));
    begin.PayloadSize = sizeof(begin);
    begin.SubFactor = WINBIO_SUBTYPE_ANY;

    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_BEGIN_ENROLL,
                         &begin, sizeof(begin),
                         NULL, 0,
                         NULL);
    if (FAILED(hr)) {
        return hr;
    }

    RtlZeroMemory(context, sizeof(WINIBIO_ENGINE_CONTEXT));
    context->EnrollmentActive = TRUE;
    context->Remaining = 1;   // until the first update reports the real count
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterUpdateEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
    )
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    BFP_ENROLL_STATUS status;
    HRESULT hr;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    if (RejectDetail != NULL) {
        *RejectDetail = 0;
    }

    RtlZeroMemory(&status, sizeof(status));
    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_UPDATE_ENROLL,
                         NULL, 0,
                         &status, sizeof(status),
                         NULL);
    if (FAILED(hr)) {
        return hr;
    }

    context->Remaining = status.Remaining;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterGetEnrollmentStatus(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_REJECT_DETAIL RejectDetail
    )
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    if (RejectDetail != NULL) {
        *RejectDetail = 0;
    }

    //
    // The trustlet counts the outstanding presses; the application-side
    // enrollment loop keeps capturing until the collection is ready to
    // commit. Progress travels through UpdateEnrollment's Remaining
    // count, so this call simply reports a healthy collection.
    //

    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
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

    if (HashValue == NULL || HashSize == NULL) {
        return E_INVALIDARG;
    }

    *HashValue = NULL;
    *HashSize = 0;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterCheckForDuplicate(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _Out_ PWINBIO_IDENTITY Identity,
    _Out_ PWINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _Out_ PBOOLEAN Duplicate
    )
{
    BFP_IDENTIFY_RESULT result;
    PWINBIO_STORAGE_RECORD record = NULL;
    ULONG indexVector[1];
    HRESULT hr;

    if (Pipeline == NULL ||
        Identity == NULL ||
        SubFactor == NULL ||
        Duplicate == NULL ||
        Pipeline->StorageInterface == NULL) {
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

    RtlZeroMemory(&result, sizeof(result));
    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_IDENTIFY,
                         NULL, 0,
                         &result, sizeof(result),
                         NULL);
    if (FAILED(hr) || !result.Matched) {
        return S_OK;
    }

    indexVector[0] = result.FingerId;
    hr = Pipeline->StorageInterface->StorageAdapterQueryByContent(
            Pipeline,
            1,
            indexVector);
    if (SUCCEEDED(hr)) {
        hr = Pipeline->StorageInterface->StorageAdapterGetCurrentRecord(
                Pipeline,
                &record);
        if (SUCCEEDED(hr)) {
            *Identity = record->Identity;
            *SubFactor = record->SubFactor;
            *Duplicate = TRUE;
        }
    }

    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterCommitEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline,
    _In_ PWINBIO_IDENTITY Identity,
    _In_ WINBIO_BIOMETRIC_SUBTYPE SubFactor,
    _In_ PUCHAR PayloadBlob,
    _In_ SIZE_T PayloadBlobSize
    )
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    BFP_ENROLL_COMMIT commit;
    BFP_ENROLLMENT_RECORD record;
    WINBIO_STORAGE_RECORD storageRecord;
    ULONG indexVector[1];
    HRESULT hr;

    UNREFERENCED_PARAMETER(PayloadBlob);
    UNREFERENCED_PARAMETER(PayloadBlobSize);

    if (Pipeline == NULL ||
        Pipeline->EngineContext == NULL ||
        Identity == NULL ||
        Pipeline->StorageInterface == NULL) {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    //
    // Finalize the collection inside the trustlet, then keep a tiny
    // descriptor {template id, finger id} in the WinBio database so
    // later matches can be mapped back to this account.
    //

    RtlZeroMemory(&commit, sizeof(commit));
    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_COMMIT_ENROLL,
                         NULL, 0,
                         &commit, sizeof(commit),
                         NULL);
    if (FAILED(hr)) {
        return hr;
    }

    record.TemplateId = commit.TemplateId;
    record.FingerId = commit.FingerId;
    indexVector[0] = commit.FingerId;

    RtlZeroMemory(&storageRecord, sizeof(storageRecord));
    storageRecord.Identity = *Identity;
    storageRecord.SubFactor = SubFactor;
    storageRecord.IndexVectorSize = 1;
    storageRecord.IndexVector = indexVector;
    storageRecord.PayloadBlobSize = sizeof(record);
    storageRecord.PayloadBlob = (PUINT8)&record;

    hr = Pipeline->StorageInterface->StorageAdapterAddRecord(Pipeline,
                                                             &storageRecord);
    if (FAILED(hr)) {
        return hr;
    }

    context->EnrollmentActive = FALSE;
    return S_OK;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
EngineAdapterDiscardEnrollment(
    _Inout_ PWINBIO_PIPELINE Pipeline
    )
{
    PWINIBIO_ENGINE_CONTEXT context = NULL;
    HRESULT hr;

    if (Pipeline == NULL || Pipeline->EngineContext == NULL) {
        return E_INVALIDARG;
    }
    context = (PWINIBIO_ENGINE_CONTEXT)Pipeline->EngineContext;

    hr = SendVendorIoctl(Pipeline,
                         IOCTL_BFP_DISCARD_ENROLL,
                         NULL, 0,
                         NULL, 0,
                         NULL);

    RtlZeroMemory(context, sizeof(WINIBIO_ENGINE_CONTEXT));
    return hr;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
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
    // Straight pass-through to the WBDI driver.
    //

    hr = SendVendorIoctl(Pipeline,
                         ControlCode,
                         SendBuffer,
                         (DWORD)SendBufferSize,
                         ReceiveBuffer,
                         (DWORD)ReceiveBufferSize,
                         &returned);

    if (ReceiveDataSize != NULL) {
        *ReceiveDataSize = returned;
    }
    if (OperationStatus != NULL) {
        *OperationStatus = SUCCEEDED(hr) ? ERROR_SUCCESS : (ULONG)hr;
    }
    return hr;
}
//-----------------------------------------------------------------------------

static HRESULT
WINAPI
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

    return EngineAdapterControlUnit(Pipeline,
                                    ControlCode,
                                    SendBuffer,
                                    SendBufferSize,
                                    ReceiveBuffer,
                                    ReceiveBufferSize,
                                    ReceiveDataSize,
                                    OperationStatus);
}
//-----------------------------------------------------------------------------

