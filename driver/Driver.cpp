/*++

    Copyright (c) 2026 WinFPC contributors.

Module Name:

    Driver.cpp

Abstract:

    DriverEntry and device creation for the WinFPC WBDI driver.

Environment:

    Windows User-Mode Driver Framework 2.x

--*/

#include "internal.h"
#include "Device.h"

//
// Trustlet registration names. The Windows tree registration uses
// fingerpr; the same vendor image set also carries fpccet, which the
// Android HAL starts on this board. Try both so either registration
// works.
//

extern const PCSTR FpcTrustletNames[];
extern const ULONG FpcTrustletNameCount;

extern "C"
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS status;
    WDF_DRIVER_CONFIG config;

    WPP_INIT_TRACING(DriverObject, RegistryPath);

    TraceEvents(TRACE_LEVEL_INFORMATION,
                BIOMETRIC_TRACE_DRIVER,
                "%!FUNC! entry");

    WDF_DRIVER_CONFIG_INIT(&config, EvtDeviceAdd);

    status = WdfDriverCreate(DriverObject,
                             RegistryPath,
                             WDF_NO_OBJECT_ATTRIBUTES,
                             &config,
                             WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! WdfDriverCreate failed %!STATUS!",
                    status);
        WPP_CLEANUP(DriverObject);
        return status;
    }

    return STATUS_SUCCESS;
}

NTSTATUS
EvtDeviceAdd(
    _In_ WDFDRIVER Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    NTSTATUS status;
    WDFDEVICE device;
    WDF_PNPPOWER_EVENT_CALLBACKS pnpPowerCallbacks;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFQUEUE queue;
    PDEVICE_CONTEXT context;
    UNREFERENCED_PARAMETER(Driver);

    PAGED_CODE();

    //
    // WBDI devices are opened exclusively by the Windows Biometric
    // service; exclusivity comes from the INF (HKR "Exclusive"=1) and
    // the secure-open characteristic from HKR "DeviceCharacteristics".
    // UMDF exposes neither as a device-init API.
    //

    WdfDeviceInitSetIoType(DeviceInit, WdfDeviceIoBuffered);

    //
    // PnP and power notifications: resource arrival drives ACPI
    // validation, D0 transitions bracket the powered window in which
    // the trustlet session lives.
    //

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpPowerCallbacks);
    pnpPowerCallbacks.EvtDevicePrepareHardware = EvtDevicePrepareHardware;
    pnpPowerCallbacks.EvtDeviceReleaseHardware = EvtDeviceReleaseHardware;
    pnpPowerCallbacks.EvtDeviceD0Entry = EvtDeviceD0Entry;
    pnpPowerCallbacks.EvtDeviceD0Exit = EvtDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpPowerCallbacks);

    //
    // Device context carries the trustlet session.
    //

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, DEVICE_CONTEXT);

    status = WdfDeviceCreate(&DeviceInit, &attributes, &device);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! WdfDeviceCreate failed %!STATUS!",
                    status);
        return status;
    }

    context = GetDeviceContext(device);
    RtlZeroMemory(context, sizeof(DEVICE_CONTEXT));

    //
    // Expose the WBDI device interface the biometric service looks for.
    //

    status = WdfDeviceCreateDeviceInterface(device,
                                            &GUID_DEVINTERFACE_BIOMETRIC_READER,
                                            NULL);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! interface create failed %!STATUS!",
                    status);
        return status;
    }

    //
    // Default queue, parallel dispatch: WBDI keeps at most one capture
    // in flight and WinBio serializes the remaining commands.
    //

    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoDeviceControl = EvtIoDeviceControl;

    status = WdfIoQueueCreate(device,
                              &queueConfig,
                              WDF_NO_OBJECT_ATTRIBUTES,
                              &queue);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! queue create failed %!STATUS!",
                    status);
        return status;
    }

    status = WdfDeviceConfigureRequestDispatching(device,
                                                  queue,
                                                  WdfRequestTypeDeviceControl);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! request dispatching failed %!STATUS!",
                    status);
        return status;
    }

    return STATUS_SUCCESS;
}
