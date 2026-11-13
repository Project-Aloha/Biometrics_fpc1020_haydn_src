/*++

    THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
    ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO
    THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
    PARTICULAR PURPOSE.

    Copyright (c) Microsoft Corporation. All rights reserved

Module Name:

    Device.h

Abstract:

    This module contains the type definitions of the Biometric
    device driver.

Environment:

    Windows User-Mode Driver Framework (WUDF)

--*/

#pragma once

//
// WinFPC: trustzone session plumbing for the FPC trustlet.
//
#include "FpcTee.h"

//
//
// Class for the Biometric driver.
//

class CBiometricDevice :
    public CComObjectRootEx<CComMultiThreadModel>,
    public IRequestCallbackCancel,
    public IPnpCallback,
    public IPnpCallbackHardware2
{
public:

    DECLARE_NOT_AGGREGATABLE(CBiometricDevice)

    BEGIN_COM_MAP(CBiometricDevice)
        COM_INTERFACE_ENTRY(IPnpCallback)
        COM_INTERFACE_ENTRY(IPnpCallbackHardware2)
        COM_INTERFACE_ENTRY(IRequestCallbackCancel)
    END_COM_MAP()

    CBiometricDevice() :
        m_FxDevice(NULL),
        m_IoQueue(NULL),
        m_PendingRequest(NULL)
    {
        InitializeCriticalSection(&m_RequestLock);
    }

    ~CBiometricDevice()
    {
        DeleteCriticalSection(&m_RequestLock);
    }

//
// Private data members.
//
private:

    //
    // Weak reference to framework device object.
    //
    IWDFDevice *            m_FxDevice;

    //
    // Weak reference to I/O queue
    //
    PCBiometricIoQueue      m_IoQueue;

    //

    // Synchronization for m_PendingRequest
    //

    CRITICAL_SECTION        m_RequestLock;

    //
    // WinFPC: secure-channel session to the FPC trustlet. The channel
    // owns the file handle; m_FpcTee formats the trustlet protocol on
    // top of it once a session is loaded.
    //
    TzSecureChannel         m_SecureChannel;
    FpcTee                  m_FpcTee;
    BOOLEAN                 m_TzReady;

//
// Private methods.
//
private:

    HRESULT
    Initialize(
        _In_ IWDFDriver *FxDriver,
        _In_ IWDFDeviceInitialize *FxDeviceInit
        );

    //
    // WinFPC: bring the fingerprint trustlet up / down. Bring-up
    // resolves the boot-loaded trustlet through the platform secure
    // channel and initializes the sensor path inside it.
    //
    HRESULT
    ConnectTrustzone(
        VOID
        );

    VOID
    DisconnectTrustzone(
        VOID
        );

    //
    // Validate the ACPI resource set (_CRS) of FPS1: the finger-down
    // GPIO interrupt must be present (the reset pin rides the PEP-F
    // power sequence). Missing resources fail device start loudly.
    //
    HRESULT
    ValidateBoardResources(
        _In_ PCM_RESOURCE_LIST ResourcesTranslated
        );

//
// Public methods
//
public:

    //
    // The factory method used to create an instance of this driver.
    //
    
    static
    HRESULT
    CreateInstanceAndInitialize(
        _In_ IWDFDriver *FxDriver,
        _In_ IWDFDeviceInitialize *FxDeviceInit,
        _Out_ CBiometricDevice **Device
        );

    HRESULT
    Configure(
        VOID
        );

//
// COM methods
//
public:

    //
    // IPnpCallbackHardware2 - resource-aware prepare/release. This is
    // where the ACPI resources from FPS1 (_CRS: the finger-down GPIO
    // interrupt and the reset pin connection) get claimed and validated.
    //

    virtual
    HRESULT
    STDMETHODCALLTYPE
    OnPrepareHardware(
            _In_ IWDFDevice3 *FxDevice,
            _In_ WDF_CM_RESOURCE_LIST ResourcesTranslated,
            _In_ WDF_CM_RESOURCE_LIST ResourcesRaw
            );

    virtual
    HRESULT
    STDMETHODCALLTYPE
    OnReleaseHardware(
        _In_ IWDFDevice3 *FxDevice,
        _In_ WDF_CM_RESOURCE_LIST ResourcesRaw
        );

    //
    // IPnpCallback - power state transitions. D0 entry is the point
    // where the PEP-F power resources for FPS1 (sensor rail vote plus
    // reset sequencing) have been applied, so the trustlet session is
    // brought up there; D0 exit parks it before the rail drops.
    //

    virtual
    HRESULT
    STDMETHODCALLTYPE
    OnD0Entry(
        _In_ IWDFDevice *FxDevice,
        _In_ WDF_POWER_DEVICE_STATE PreviousState
        );

    virtual
    HRESULT
    STDMETHODCALLTYPE
    OnD0Exit(
        _In_ IWDFDevice *FxDevice,
        _In_ WDF_POWER_DEVICE_STATE PreviousState
        );

    virtual
    HRESULT
    STDMETHODCALLTYPE
    OnQueryRemove(
        _In_ IWDFDevice *FxDevice
        );

    virtual
    HRESULT
    STDMETHODCALLTYPE
    OnQueryStop(
        _In_ IWDFDevice *FxDevice
        );

    virtual
    VOID
    STDMETHODCALLTYPE
    OnSurpriseRemoval(
        _In_ IWDFDevice *FxDevice
        );

    //
    // IRequestCallbackCancel
    //
    virtual
    VOID
    STDMETHODCALLTYPE
    OnCancel(
        _In_ IWDFIoRequest *pWdfRequest
        );

public:

    //
    // I/O handlers.
    //
    void
    GetIoRequestParams(
        _In_ IWDFIoRequest *FxRequest,
        _Out_ ULONG *MajorControlCode,
        _Outptr_result_bytebuffer_(*InputBufferSizeInBytes) PUCHAR *InputBuffer,
        _Out_ SIZE_T *InputBufferSizeInBytes,
        _Outptr_result_bytebuffer_(*OutputBufferSizeInBytes) PUCHAR *OutputBuffer,
        _Out_ SIZE_T *OutputBufferSizeInBytes
        );

    void
    OnGetAttributes(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnReset(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnCalibrate(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnGetSensorStatus(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnCaptureData(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnUpdateFirmware(
        _Inout_ IWDFIoRequest *FxRequest
        );
 
    void
    OnGetSupportedAlgorithms(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnGetIndicator(
        _Inout_ IWDFIoRequest *FxRequest
        );

    void
    OnSetIndicator(
        _Inout_ IWDFIoRequest *FxRequest
        );
 
    void
    OnControlUnit(
        _Inout_ IWDFIoRequest *FxRequest
        );

    VOID
    CompletePendingRequest(
        HRESULT hr,
        DWORD   information
        );

};


