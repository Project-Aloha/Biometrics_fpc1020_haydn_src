/*++

    Copyright (c) 2026 WinFPC contributors.

Module Name:

    Device.h

Abstract:

    Device context and WBDI request handlers for the WinFPC driver.

Environment:

    Windows User-Mode Driver Framework 2.x

--*/

#pragma once

//
// WinFPC: trustzone session plumbing for the FPC trustlet.
//

#include "FpcTee.h"

//
// Per-device state. The sensor itself is owned by the secure world; the
// HLOS side is a secure-channel session plus the WBDI request surface.
//

typedef struct _DEVICE_CONTEXT {

    //
    // Secure-channel session to the platform secure-channel driver and
    // the fingerpr command layer riding on it.
    //

    TzSecureChannel         SecureChannel;
    FpcTee                  FpcTee;

    //
    // Set once the trustlet session has been established in D0.
    //

    BOOLEAN                 TzReady;

} DEVICE_CONTEXT, *PDEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_CONTEXT, GetDeviceContext)

//
// Driver entry and device-add (Driver.cpp).
//

extern "C"
DRIVER_INITIALIZE
DriverEntry;

EVT_WDF_DRIVER_DEVICE_ADD           EvtDeviceAdd;

//
// PnP / power callbacks (Device.cpp).
//

EVT_WDF_DEVICE_PREPARE_HARDWARE     EvtDevicePrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE     EvtDeviceReleaseHardware;
EVT_WDF_DEVICE_D0_ENTRY             EvtDeviceD0Entry;
EVT_WDF_DEVICE_D0_EXIT              EvtDeviceD0Exit;

//
// I/O dispatch (Device.cpp). The dispatcher is the single completion
// point; handlers report status plus the payload length to return.
//

EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL  EvtIoDeviceControl;

NTSTATUS
FpcGetAttributes(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _Out_ PULONG_PTR Information
    );

NTSTATUS
FpcReset(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    );

NTSTATUS
FpcCalibrate(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _Out_ PULONG_PTR Information
    );

NTSTATUS
FpcGetSensorStatus(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    );

NTSTATUS
FpcCaptureData(
    _In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    );

NTSTATUS
FpcControlUnit(
    _In_ WDFREQUEST Request,
    _In_ ULONG IoControlCode,
    _In_ size_t InputBufferLength,
    _In_ size_t OutputBufferLength,
    _In_ PDEVICE_CONTEXT Context,
    _Out_ PULONG_PTR Information
    );

//
// Trustlet session management (Device.cpp).
//

NTSTATUS
FpcConnectTrustzone(
    _In_ PDEVICE_CONTEXT Context
    );

VOID
FpcDisconnectTrustzone(
    _In_ PDEVICE_CONTEXT Context
    );

//
// Validate the ACPI resource set (_CRS) of FPS1: the finger-down GPIO
// interrupt must be present (the reset pin rides the PEP-F power
// sequence). Missing resources fail device start loudly.
//

NTSTATUS
FpcValidateBoardResources(
    _In_ WDFCMRESLIST ResourcesTranslated
    );
