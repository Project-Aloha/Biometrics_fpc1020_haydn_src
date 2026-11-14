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
#include <new>
#include <TraceLoggingProvider.h>

TRACELOGGING_DEFINE_PROVIDER(
    g_FpcTraceProvider,
    "WinFPC.Driver",
    (0x45c0544e, 0x8a86, 0x40c6, 0x9a, 0x63, 0x0c, 0xb8, 0x39, 0x30, 0x26, 0x90));

VOID
FpcTraceStatus(_In_z_ PCSTR Stage, _In_ LONG Result, _In_ ULONG Detail)
{
    TraceLoggingWrite(g_FpcTraceProvider, "Status",
        TraceLoggingLevel(4),
        TraceLoggingString(Stage, "Stage"),
        TraceLoggingHexInt32(Result, "Result"),
        TraceLoggingUInt32(Detail, "Detail"));
}

VOID
EvtDriverCleanup(_In_ WDFOBJECT Object)
{
    UNREFERENCED_PARAMETER(Object);
    TraceLoggingUnregister(g_FpcTraceProvider);
}

extern "C"
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS status;
    WDF_DRIVER_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;

    TraceLoggingRegister(g_FpcTraceProvider);
    FpcTraceStatus("DriverEntry", STATUS_SUCCESS);

    TraceEvents(TRACE_LEVEL_INFORMATION,
                BIOMETRIC_TRACE_DRIVER,
                "%!FUNC! entry");

    WDF_DRIVER_CONFIG_INIT(&config, EvtDeviceAdd);
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.EvtCleanupCallback = EvtDriverCleanup;

    status = WdfDriverCreate(DriverObject,
                             RegistryPath,
                             &attributes,
                             &config,
                             WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! WdfDriverCreate failed %!STATUS!",
                    status);
        FpcTraceStatus("WdfDriverCreate", status);
        TraceLoggingUnregister(g_FpcTraceProvider);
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
    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_PNPPOWER_EVENT_CALLBACKS pnpPowerCallbacks;
    WDF_DEVICE_POWER_POLICY_IDLE_SETTINGS idleSettings;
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
    WDF_FILEOBJECT_CONFIG_INIT(&fileConfig, EvtFileCreate,
                               WDF_NO_EVENT_CALLBACK, EvtFileCleanup);
    WdfDeviceInitSetFileObjectConfig(DeviceInit, &fileConfig, WDF_NO_OBJECT_ATTRIBUTES);

    //
    // WDF drives D0/D3; the platform applies the matching PEP resources.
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
    attributes.EvtDestroyCallback = EvtDeviceContextDestroy;
    attributes.SynchronizationScope = WdfSynchronizationScopeNone;
    attributes.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfDeviceCreate(&DeviceInit, &attributes, &device);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! WdfDeviceCreate failed %!STATUS!",
                    status);
            FpcTraceStatus("DeviceCreate", status);
        return status;
    }

    context = GetDeviceContext(device);
    new (context) DEVICE_CONTEXT();
    context->ObjectsConstructed = TRUE;
    WDF_OBJECT_ATTRIBUTES lockAttributes;
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttributes);
    lockAttributes.ParentObject = device;
    status = WdfWaitLockCreate(&lockAttributes, &context->SessionLock);
    if (!NT_SUCCESS(status)) { return status; }
    context->FingerEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    context->CancelEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    context->CancelDoneEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    context->StopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    context->FileClosedEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (context->FingerEvent == NULL || context->CancelEvent == NULL ||
        context->CancelDoneEvent == NULL || context->StopEvent == NULL ||
        context->FileClosedEvent == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WDF_DEVICE_POWER_POLICY_IDLE_SETTINGS_INIT(&idleSettings, IdleCannotWakeFromS0);
    idleSettings.DxState = PowerDeviceD3;
    idleSettings.IdleTimeout = 10000;
    idleSettings.UserControlOfIdleSettings = IdleDoNotAllowUserControl;
    status = WdfDeviceAssignS0IdleSettings(device, &idleSettings);
    FpcTraceStatus("AssignS0IdleSettings", status);
    if (!NT_SUCCESS(status)) {
        return status;
    }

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
            FpcTraceStatus("DeviceInterfaceCreate", status);
        return status;
    }

    //
    // Serialize access to the single trustlet session.
    //

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchSequential);
    queueConfig.PowerManaged = WdfTrue;
    queueConfig.EvtIoDeviceControl = EvtIoDeviceControl;
    queueConfig.EvtIoStop = EvtIoStop;

    status = WdfIoQueueCreate(device,
                              &queueConfig,
                              WDF_NO_OBJECT_ATTRIBUTES,
                              &queue);
    if (!NT_SUCCESS(status)) {
        TraceEvents(TRACE_LEVEL_ERROR,
                    BIOMETRIC_TRACE_DRIVER,
                    "%!FUNC! queue create failed %!STATUS!",
                    status);
            FpcTraceStatus("QueueCreate", status);
        return status;
    }

    FpcTraceStatus("DeviceAdd", STATUS_SUCCESS);
    return STATUS_SUCCESS;
}

VOID
EvtDeviceContextDestroy(
    _In_ WDFOBJECT Object
    )
{
    PDEVICE_CONTEXT context = GetDeviceContext(Object);
    if (context->ObjectsConstructed) {
        if (context->FingerEvent != NULL) { CloseHandle(context->FingerEvent); }
        if (context->CancelEvent != NULL) { CloseHandle(context->CancelEvent); }
        if (context->CancelDoneEvent != NULL) { CloseHandle(context->CancelDoneEvent); }
        if (context->StopEvent != NULL) { CloseHandle(context->StopEvent); }
        if (context->FileClosedEvent != NULL) { CloseHandle(context->FileClosedEvent); }
        context->~DEVICE_CONTEXT();
    }
}
