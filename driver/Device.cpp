/*++

    Copyright (c) 2026 WinFPC contributors.

Module Name:

    Device.cpp

Abstract:

    PnP / power callbacks and WBDI request handling for the WinFPC
    driver. The sensor is owned by the secure world: every capture,
    enroll and identify step rides the trustlet session established in
    D0.

Environment:

    Windows User-Mode Driver Framework 2.x

--*/

#include "internal.h"
#include "Device.h"

//
// Trustlet registration names, in preference order. Shared with
// Driver.cpp tracing only.
//

const PCSTR FpcTrustletNames[] = {
    "fingerpr",
    "fpccet",
};
const ULONG FpcTrustletNameCount = ARRAYSIZE(FpcTrustletNames);

//
// Local helpers.
//

namespace {

NTSTATUS
HrToNt(
    _In_ HRESULT Hr
    )
{
    if (SUCCEEDED(Hr)) {
        return STATUS_SUCCESS;
    }
    return STATUS_UNSUCCESSFUL;
}

} // unnamed namespace

//
// PnP: resource arrival.
//

NTSTATUS
EvtDevicePrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesTranslated,
    _In_ WDFCMRESLIST ResourcesRaw
    )
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(ResourcesRaw);

    PAGED_CODE();

    //
    // Fail loudly when the ACPI description does not hand us the
    // finger-down interrupt - the port cannot work without it.
    //

    return FpcValidateBoardResources(ResourcesTranslated);
}

NTSTATUS
EvtDeviceReleaseHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    PAGED_CODE();
    return STATUS_SUCCESS;
}

NTSTATUS
FpcValidateBoardResources(
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    ULONG interruptCount = 0;
    ULONG gpioConnections = 0;
    ULONG otherConnections = 0;
    ULONG count;
    ULONG i;

    PAGED_CODE();

    count = WdfCmResourceListGetCount(ResourcesTranslated);

    for (i = 0; i < count; i++) {

        const CM_PARTIAL_RESOURCE_DESCRIPTOR *desc =
            WdfCmResourceListGetDescriptor(ResourcesTranslated, i);

        if (desc == NULL) {
            continue;
        }

        switch (desc->Type) {

        case CmResourceTypeInterrupt:
            interruptCount++;
            TraceEvents(TRACE_LEVEL_INFORMATION,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! finger-down interrupt resource (level %u, vector 0x%x)",
                        desc->u.Interrupt.Level,
                        desc->u.Interrupt.Vector);
            break;

        case CmResourceTypeConnection:
            //
            // Class 1 == GPIO controller connections; the reset pin
            // arrives this way (GpioIo in _CRS).
            //
            if (desc->u.Connection.Class ==
                    CM_RESOURCE_CONNECTION_CLASS_GPIO) {
                gpioConnections++;
            } else {
                otherConnections++;
            }
            break;

        default:
            break;
        }
    }

    TraceEvents(TRACE_LEVEL_INFORMATION,
                BIOMETRIC_TRACE_DEVICE,
                "%!FUNC! resources: %u interrupt(s), %u gpio connection(s), %u other connection(s)",
                interruptCount, gpioConnections, otherConnections);

    //
    // The interrupt is the one resource the driver cannot work without;
    // the reset pin is owned by the PEP sequence but should still be
    // described.
    //

    if (interruptCount == 0) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! no interrupt in _CRS - finger-down wake path is dead");
        return STATUS_UNSUCCESSFUL;
    }
    if (gpioConnections == 0) {
        TraceEvents(TRACE_LEVEL_WARNING,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! no gpio connection in _CRS - reset pin not described for this device");
    }
    return STATUS_SUCCESS;
}

//
// Power: the trustlet session lives inside the powered window.
//

NTSTATUS
EvtDeviceD0Entry(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PDEVICE_CONTEXT context = GetDeviceContext(Device);
    UNREFERENCED_PARAMETER(PreviousState);

    PAGED_CODE();

    //
    // The PEP-F power resources tied to FPS1 have applied the sensor
    // rail vote and the reset sequence by the time this callback runs,
    // so the sensor is electrically up.
    //

    return FpcConnectTrustzone(context);
}

NTSTATUS
EvtDeviceD0Exit(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PDEVICE_CONTEXT context = GetDeviceContext(Device);
    UNREFERENCED_PARAMETER(PreviousState);

    PAGED_CODE();

    //
    // Park the session before the PEP drops the sensor rail, so the
    // trustlet never sees the sensor vanish underneath it.
    //

    FpcDisconnectTrustzone(context);
    return STATUS_SUCCESS;
}

//
// Trustlet session management.
//

NTSTATUS
FpcConnectTrustzone(
    _In_ PDEVICE_CONTEXT Context
    )
{
    HRESULT hr;
    UINT32 session = 0;
    ULONG i;

    PAGED_CODE();

    //
    // The trustlet is platform property: the TrEE extension registers
    // it and the platform loads it at boot. All the driver does is
    // resolve the running instance and bring its sensor path up.
    //

    hr = Context->SecureChannel.Connect();
    if (FAILED(hr)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! no secure channel %!hresult!",
                    hr);
        return HrToNt(hr);
    }

    for (i = 0; i < FpcTrustletNameCount; i++) {
        hr = Context->SecureChannel.QueryTrustlet(FpcTrustletNames[i],
                                                  &session);
        if (SUCCEEDED(hr)) {
            TraceEvents(TRACE_LEVEL_INFORMATION,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! attached to trustlet %s",
                        FpcTrustletNames[i]);
            break;
        }
    }

    if (FAILED(hr)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! no fingerprint trustlet running %!hresult!",
                    hr);
        return HrToNt(hr);
    }

    hr = Context->FpcTee.Attach(&Context->SecureChannel, session);
    if (FAILED(hr)) {
        return HrToNt(hr);
    }

    //
    // Bring the sensor path inside the trustlet up, then the biometric
    // (enroll/identify) layer on top of it.
    //

    hr = Context->FpcTee.SensorInit();
    if (FAILED(hr)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! trustlet sensor init failed %!hresult!",
                    hr);
        Context->FpcTee.Attach(NULL, 0);
        return HrToNt(hr);
    }

    hr = Context->FpcTee.BioInit();
    if (FAILED(hr)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! trustlet bio init failed %!hresult!",
                    hr);
        Context->FpcTee.SensorRelease();
        Context->FpcTee.Attach(NULL, 0);
        return HrToNt(hr);
    }

    Context->TzReady = TRUE;
    return STATUS_SUCCESS;
}

VOID
FpcDisconnectTrustzone(
    _In_ PDEVICE_CONTEXT Context
    )
{
    PAGED_CODE();

    if (!Context->TzReady) {
        return;
    }

    //
    // Park the sensor path and drop the protocol binding. The trustlet
    // itself stays loaded; its lifecycle belongs to the platform.
    //

    Context->FpcTee.SensorRelease();
    Context->FpcTee.Attach(NULL, 0);
    Context->TzReady = FALSE;
}

//
// I/O dispatch.
//

VOID
EvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    NTSTATUS status;
    ULONG_PTR information = 0;
    PDEVICE_CONTEXT context;

    context = GetDeviceContext(WdfIoQueueGetDevice(Queue));

    switch (IoControlCode) {

    //
    // Mandatory WBDI IOCTLs.
    //

    case IOCTL_BIOMETRIC_GET_ATTRIBUTES:
        status = FpcGetAttributes(Request, OutputBufferLength, &information);
        break;

    case IOCTL_BIOMETRIC_RESET:
        status = FpcReset(Request, OutputBufferLength, context, &information);
        break;

    case IOCTL_BIOMETRIC_CALIBRATE:
        status = FpcCalibrate(Request, OutputBufferLength, &information);
        break;

    case IOCTL_BIOMETRIC_GET_SENSOR_STATUS:
        status = FpcGetSensorStatus(Request, OutputBufferLength, context, &information);
        break;

    case IOCTL_BIOMETRIC_CAPTURE_DATA:
        status = FpcCaptureData(Request,
                                InputBufferLength,
                                OutputBufferLength,
                                context,
                                &information);
        break;

    //
    // Optional WBDI IOCTLs: not offered by this sensor.
    //

    case IOCTL_BIOMETRIC_UPDATE_FIRMWARE:
    case IOCTL_BIOMETRIC_GET_SUPPORTED_ALGORITHMS:
    case IOCTL_BIOMETRIC_GET_INDICATOR:
    case IOCTL_BIOMETRIC_SET_INDICATOR:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;

    default:

        //
        // Vendor range: on-device enroll / identify commands.
        //

        if ((IoControlCode & IOCTL_BIOMETRIC_VENDOR) == IOCTL_BIOMETRIC_VENDOR) {
            status = FpcControlUnit(Request,
                                    IoControlCode,
                                    InputBufferLength,
                                    OutputBufferLength,
                                    context,
                                    &information);
            break;
        }

        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_QUEUE,
                    "%!FUNC! unsupported ioctl 0x%x",
                    IoControlCode);
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, information);
}

//
// IOCTL_BIOMETRIC_GET_ATTRIBUTES.
//

NTSTATUS
FpcGetAttributes(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _Out_ PULONG_PTR Information
    )
{
    PWINBIO_SENSOR_ATTRIBUTES attributes = NULL;
    NTSTATUS status;

    status = WdfRequestRetrieveOutputBuffer(Request,
                                            sizeof(DWORD),
                                            (PVOID *)&attributes,
                                            NULL);
    if (!NT_SUCCESS(status) || attributes == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // A buffer that cannot hold the full structure still receives the
    // required size - that is how WinBio probes the payload size.
    //

    if (OutputBufferLength < sizeof(WINBIO_SENSOR_ATTRIBUTES)) {
        attributes->PayloadSize = (DWORD) sizeof(WINBIO_SENSOR_ATTRIBUTES);
        *Information = sizeof(DWORD);
    return STATUS_SUCCESS;
        return STATUS_SUCCESS;   // already completed
    }

    RtlZeroMemory(attributes, sizeof(WINBIO_SENSOR_ATTRIBUTES));
    attributes->PayloadSize = (DWORD) sizeof(WINBIO_SENSOR_ATTRIBUTES);
    attributes->WinBioHresult = S_OK;
    attributes->WinBioVersion.MajorVersion = WINBIO_WBDI_MAJOR_VERSION;
    attributes->WinBioVersion.MinorVersion = WINBIO_WBDI_MINOR_VERSION;
    attributes->SensorType = WINBIO_TYPE_FINGERPRINT;
    attributes->SensorSubType = WINBIO_FP_SENSOR_SUBTYPE_TOUCH;
    //
    // The sensor and matcher both live inside the trustlet; the HLOS
    // side only ferries frames, so advertise the processing capability
    // for the match-on-device arrangement.
    //
    attributes->Capabilities = WINBIO_CAPABILITY_SENSOR |
                               WINBIO_CAPABILITY_PROCESSING;
    attributes->SupportedFormatEntries = 1;
    attributes->SupportedFormat[0].Owner = WINBIO_ANSI_381_FORMAT_OWNER;
    attributes->SupportedFormat[0].Type = WINBIO_ANSI_381_FORMAT_TYPE;
    RtlCopyMemory(attributes->ManufacturerName,
                  SAMPLE_MANUFACTURER_NAME,
                  (wcslen(SAMPLE_MANUFACTURER_NAME) + 1) * sizeof(WCHAR));
    RtlCopyMemory(attributes->ModelName,
                  SAMPLE_MODEL_NAME,
                  (wcslen(SAMPLE_MODEL_NAME) + 1) * sizeof(WCHAR));
    RtlCopyMemory(attributes->SerialNumber,
                  SAMPLE_SERIAL_NUMBER,
                  (wcslen(SAMPLE_SERIAL_NUMBER) + 1) * sizeof(WCHAR));
    attributes->FirmwareVersion.MajorVersion = 1;
    attributes->FirmwareVersion.MinorVersion = 0;

    *Information = attributes->PayloadSize;
    return STATUS_SUCCESS;
    return STATUS_SUCCESS;
}

//
// IOCTL_BIOMETRIC_RESET.
//

NTSTATUS
FpcReset(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    )
{
    PWINBIO_BLANK_PAYLOAD payload = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(OutputBufferLength);

    status = WdfRequestRetrieveOutputBuffer(Request,
                                            sizeof(WINBIO_BLANK_PAYLOAD),
                                            (PVOID *)&payload,
                                            NULL);
    if (!NT_SUCCESS(status) || payload == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(payload, sizeof(WINBIO_BLANK_PAYLOAD));
    payload->PayloadSize = (DWORD) sizeof(WINBIO_BLANK_PAYLOAD);
    payload->WinBioHresult = S_OK;

    //
    // Recycle the sensor path inside the trustlet. Reset failures
    // surface through the payload HRESULT below.
    //

    if (Context->TzReady) {
        HRESULT tzHr;

        Context->FpcTee.SensorRelease();
        tzHr = Context->FpcTee.SensorInit();

        if (FAILED(tzHr)) {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! trustlet sensor reinit failed %!hresult!",
                        tzHr);
            payload->WinBioHresult = WINBIO_E_SENSOR_UNAVAILABLE;
        }
    }

    *Information = payload->PayloadSize;
    return STATUS_SUCCESS;
    return STATUS_SUCCESS;
}

//
// IOCTL_BIOMETRIC_CALIBRATE.
//

NTSTATUS
FpcCalibrate(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _Out_ PULONG_PTR Information
    )
{
    PWINBIO_CALIBRATION_INFO info = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(OutputBufferLength);

    status = WdfRequestRetrieveOutputBuffer(Request,
                                            sizeof(WINBIO_CALIBRATION_INFO),
                                            (PVOID *)&info,
                                            NULL);
    if (!NT_SUCCESS(status) || info == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Calibration is owned by the trustlet; nothing to report.
    //

    RtlZeroMemory(info, sizeof(WINBIO_CALIBRATION_INFO));
    info->PayloadSize = (DWORD) sizeof(WINBIO_CALIBRATION_INFO);
    info->WinBioHresult = S_OK;

    *Information = info->PayloadSize;
    return STATUS_SUCCESS;
    return STATUS_SUCCESS;
}

//
// IOCTL_BIOMETRIC_GET_SENSOR_STATUS.
//

NTSTATUS
FpcGetSensorStatus(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    )
{
    PWINBIO_DIAGNOSTICS diagnostics = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(OutputBufferLength);

    status = WdfRequestRetrieveOutputBuffer(Request,
                                            sizeof(WINBIO_DIAGNOSTICS),
                                            (PVOID *)&diagnostics,
                                            NULL);
    if (!NT_SUCCESS(status) || diagnostics == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(diagnostics, sizeof(WINBIO_DIAGNOSTICS));
    diagnostics->PayloadSize = (DWORD) sizeof(WINBIO_DIAGNOSTICS);
    diagnostics->WinBioHresult = S_OK;

    //
    // Probe the trustlet with a sensor-info query. A clean reply means
    // the whole chain (channel -> trustlet -> sensor) is alive;
    // anything else reports a sensor failure to WinBio.
    //

    if (Context->TzReady) {
        FPC_SENSOR_INFO sensorInfo;
        HRESULT tzHr = Context->FpcTee.GetSensorInfo(&sensorInfo,
                                                     sizeof(sensorInfo));

        if (SUCCEEDED(tzHr)) {
            TraceEvents(TRACE_LEVEL_INFORMATION,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! trustlet reports sensor %.16s",
                        sensorInfo.SensorName);
            diagnostics->SensorStatus = WINBIO_SENSOR_READY;
        } else {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! trustlet sensor probe failed %!hresult!",
                        tzHr);
            diagnostics->SensorStatus = WINBIO_SENSOR_FAILURE;
            diagnostics->WinBioHresult = WINBIO_E_SENSOR_UNAVAILABLE;
        }
    } else {
        diagnostics->SensorStatus = WINBIO_SENSOR_FAILURE;
        diagnostics->WinBioHresult = WINBIO_E_SENSOR_UNAVAILABLE;
    }

    *Information = diagnostics->PayloadSize;
    return STATUS_SUCCESS;
    return STATUS_SUCCESS;
}

//
// IOCTL_BIOMETRIC_CAPTURE_DATA.
//

NTSTATUS
FpcCaptureData(
    _In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    )
{
    PWINBIO_CAPTURE_PARAMETERS captureParams = NULL;
    PWINBIO_CAPTURE_DATA captureData = NULL;
    NTSTATUS status;

    //
    // Validate the request shape first.
    //

    if (InputBufferLength < sizeof(WINBIO_CAPTURE_PARAMETERS)) {
        return STATUS_INVALID_PARAMETER;
    }

    status = WdfRequestRetrieveInputBuffer(Request,
                                           sizeof(WINBIO_CAPTURE_PARAMETERS),
                                           (PVOID *)&captureParams,
                                           NULL);
    if (!NT_SUCCESS(status) || captureParams == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = WdfRequestRetrieveOutputBuffer(Request,
                                            sizeof(DWORD),
                                            (PVOID *)&captureData,
                                            NULL);
    if (!NT_SUCCESS(status) || captureData == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Size probe: too-small buffers receive the required payload size.
    //

    if (OutputBufferLength < sizeof(WINBIO_CAPTURE_DATA)) {
        captureData->PayloadSize = (DWORD) sizeof(WINBIO_CAPTURE_DATA);
        *Information = sizeof(DWORD);
    return STATUS_SUCCESS;
        return STATUS_SUCCESS;   // already completed
    }

    RtlZeroMemory(captureData, sizeof(WINBIO_CAPTURE_DATA));
    captureData->PayloadSize = (DWORD) sizeof(WINBIO_CAPTURE_DATA);
    captureData->WinBioHresult = WINBIO_E_NO_CAPTURE_DATA;
    captureData->SensorStatus = WINBIO_SENSOR_FAILURE;
    captureData->RejectDetail = 0;
    captureData->CaptureData.Size = 0;

    //
    // Check purpose, format and type.
    //

    if (captureParams->Purpose == WINBIO_NO_PURPOSE_AVAILABLE) {
        captureData->WinBioHresult = WINBIO_E_UNSUPPORTED_PURPOSE;
    } else if ((captureParams->Format.Type != WINBIO_ANSI_381_FORMAT_TYPE) ||
               (captureParams->Format.Owner != WINBIO_ANSI_381_FORMAT_OWNER)) {
        captureData->WinBioHresult = WINBIO_E_UNSUPPORTED_DATA_FORMAT;
    } else if (captureParams->Flags != WINBIO_DATA_FLAG_RAW) {
        captureData->WinBioHresult = WINBIO_E_UNSUPPORTED_DATA_TYPE;
    }

    //
    // Run the capture round trip through the trustlet. The exchange
    // blocks until the trustlet reports a finger event (or an error),
    // which stands in for the interrupt-driven capture flow the
    // Android HAL implements with the kernel GPIO node. The queue runs
    // parallel and WinBio keeps a single capture in flight, so the
    // serialization is acceptable.
    //
    // The matcher lives inside the trustlet, so on success the raw
    // frame is not exposed to the HLOS and the capture payload stays
    // empty.
    //

    if (Context->TzReady &&
        captureData->WinBioHresult == WINBIO_E_NO_CAPTURE_DATA) {

        INT32 trustletStatus = 0;
        HRESULT tzHr = Context->FpcTee.CaptureImage(&trustletStatus);

        if (SUCCEEDED(tzHr)) {
            captureData->WinBioHresult = S_OK;
            captureData->SensorStatus = WINBIO_SENSOR_READY;
        } else {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! trustlet capture failed %!hresult! status %d",
                        tzHr, trustletStatus);
        }
    }

    *Information = captureData->PayloadSize;
    return STATUS_SUCCESS;
    return STATUS_SUCCESS;
}

//
// Vendor IOCTLs: on-device enroll and identify commands issued by the
// WinFPC engine adapter.
//

NTSTATUS
FpcControlUnit(
    _In_ WDFREQUEST Request,
    _In_ ULONG IoControlCode,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    )
{
    PVOID inputBuffer = NULL;
    PVOID outputBuffer = NULL;
    NTSTATUS status;
    HRESULT tzHr;

    if (!Context->TzReady) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! vendor command 0x%x while trustlet is down",
                    IoControlCode);
        return STATUS_DEVICE_NOT_READY;
    }

    if (InputBufferLength > 0) {
        status = WdfRequestRetrieveInputBuffer(Request,
                                               0,
                                               &inputBuffer,
                                               NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }
    if (OutputBufferLength > 0) {
        status = WdfRequestRetrieveOutputBuffer(Request,
                                                0,
                                                &outputBuffer,
                                                NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    switch (IoControlCode) {

    case IOCTL_BFP_GET_SENSOR_INFO: {
        PBFP_SENSOR_INFO info = (PBFP_SENSOR_INFO)outputBuffer;
        FPC_SENSOR_INFO taInfo;

        if (outputBuffer == NULL ||
            OutputBufferLength < sizeof(BFP_SENSOR_INFO)) {
            return STATUS_INVALID_PARAMETER;
        }

        RtlZeroMemory(info, sizeof(*info));
        info->PayloadSize = sizeof(BFP_SENSOR_INFO);
        info->MaxEnrollments = 5;   // FPC1020 class sensors keep five prints

        if (SUCCEEDED(Context->FpcTee.GetSensorInfo(&taInfo,
                                                    sizeof(taInfo)))) {
            info->Width = taInfo.Width;
            info->Height = taInfo.Height;
        }

        *Information = sizeof(BFP_SENSOR_INFO);
    return STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_BEGIN_ENROLL: {
        PBFP_BEGIN_ENROLL begin = (PBFP_BEGIN_ENROLL)inputBuffer;

        if (inputBuffer == NULL ||
            InputBufferLength < sizeof(BFP_BEGIN_ENROLL)) {
            return STATUS_INVALID_PARAMETER;
        }

        UNREFERENCED_PARAMETER(begin);   // subfactor recorded by the engine

        tzHr = Context->FpcTee.BeginEnrol();
        if (FAILED(tzHr)) {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! begin enrol failed %!hresult!",
                        tzHr);
            return HrToNt(tzHr);
        }

        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_UPDATE_ENROLL: {
        PBFP_ENROLL_STATUS enrollStatus = (PBFP_ENROLL_STATUS)outputBuffer;
        INT32 taStatus = 0;
        UINT32 remaining = 0;

        if (outputBuffer == NULL ||
            OutputBufferLength < sizeof(BFP_ENROLL_STATUS)) {
            return STATUS_INVALID_PARAMETER;
        }

        tzHr = Context->FpcTee.Enrol(&taStatus, &remaining);
        if (FAILED(tzHr)) {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! enrol step failed %!hresult! status %d",
                        tzHr, taStatus);
            return HrToNt(tzHr);
        }

        RtlZeroMemory(enrollStatus, sizeof(*enrollStatus));
        enrollStatus->PayloadSize = sizeof(BFP_ENROLL_STATUS);
        enrollStatus->Remaining = remaining;

        *Information = sizeof(BFP_ENROLL_STATUS);
    return STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_COMMIT_ENROLL: {
        PBFP_ENROLL_COMMIT commit = (PBFP_ENROLL_COMMIT)outputBuffer;

        if (outputBuffer == NULL ||
            OutputBufferLength < sizeof(BFP_ENROLL_COMMIT)) {
            return STATUS_INVALID_PARAMETER;
        }

        RtlZeroMemory(commit, sizeof(*commit));
        commit->PayloadSize = sizeof(BFP_ENROLL_COMMIT);

        tzHr = Context->FpcTee.EndEnrol(&commit->TemplateId,
                                        &commit->FingerId);
        if (FAILED(tzHr)) {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! enrol commit failed %!hresult!",
                        tzHr);
            return HrToNt(tzHr);
        }

        TraceEvents(TRACE_LEVEL_INFORMATION,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! enrollment committed, template %u finger %u",
                    commit->TemplateId, commit->FingerId);

        *Information = sizeof(BFP_ENROLL_COMMIT);
    return STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_DISCARD_ENROLL:
        //
        // Nothing is durable before the commit, so dropping the
        // collection is a driver-side state reset only.
        //
        return STATUS_SUCCESS;

    case IOCTL_BFP_IDENTIFY: {
        PBFP_IDENTIFY_RESULT result = (PBFP_IDENTIFY_RESULT)outputBuffer;
        INT32 taStatus = 0;

        if (outputBuffer == NULL ||
            OutputBufferLength < sizeof(BFP_IDENTIFY_RESULT)) {
            return STATUS_INVALID_PARAMETER;
        }

        RtlZeroMemory(result, sizeof(*result));
        result->PayloadSize = sizeof(BFP_IDENTIFY_RESULT);

        tzHr = Context->FpcTee.Identify(&taStatus,
                                        &result->FingerId,
                                        &result->TemplateId);
        if (FAILED(tzHr)) {
            TraceEvents(TRACE_LEVEL_ERROR,
                        BIOMETRIC_TRACE_DEVICE,
                        "%!FUNC! identify failed %!hresult! status %d",
                        tzHr, taStatus);
            return HrToNt(tzHr);
        }

        result->Matched = (result->FingerId != 0) ? 1 : 0;

        *Information = sizeof(BFP_IDENTIFY_RESULT);
    return STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }

    default:
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DEVICE,
                    "%!FUNC! unsupported vendor command 0x%x",
                    IoControlCode);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}
