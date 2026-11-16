/*++

    Copyright (c) 2026 WinFPC contributors.

Module Name:

    Device.cpp

Abstract:

    PnP / power callbacks and WBDI request handling for the WinFPC
    driver. The sensor is owned by the secure world: every capture,
    enroll and identify step requires a lazily established trustlet
    session. ACPI owns the electrical power sequence.

Environment:

    Windows User-Mode Driver Framework 2.x

--*/

#include "internal.h"
#include "Device.h"
#include <objbase.h>
#include <aclapi.h>

//
// Local helpers.
//

namespace
{

HRESULT
CheckAndroidDatabaseAccess(
    _In_ HANDLE File
)
{
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    DWORD error = GetSecurityInfo(
        File, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL,
        &dacl, NULL, &descriptor
    );
    if (error != ERROR_SUCCESS)
    {
        return HRESULT_FROM_WIN32(error);
    }
    UCHAR systemSid[SECURITY_MAX_SID_SIZE] = {};
    UCHAR adminSid[SECURITY_MAX_SID_SIZE] = {};
    UCHAR serviceSid[SECURITY_MAX_SID_SIZE] = {};
    DWORD systemBytes = sizeof(systemSid);
    DWORD adminBytes = sizeof(adminSid);
    DWORD serviceBytes = sizeof(serviceSid);
    HRESULT hr = E_ACCESSDENIED;
    if (CreateWellKnownSid(WinLocalSystemSid, NULL, systemSid, &systemBytes) &&
        CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, adminSid, &adminBytes) &&
        CreateWellKnownSid(WinLocalServiceSid, NULL, serviceSid, &serviceBytes) && owner != NULL &&
        (EqualSid(owner, systemSid) || EqualSid(owner, adminSid)) && dacl != NULL &&
        IsValidAcl(dacl))
    {
        hr = S_OK;
        for (DWORD index = 0; index < dacl->AceCount; ++index)
        {
            PVOID entry = NULL;
            if (!GetAce(dacl, index, &entry))
            {
                hr = E_ACCESSDENIED;
                break;
            }
            const ACE_HEADER *header = (const ACE_HEADER *)entry;
            if (header->AceType == ACCESS_DENIED_ACE_TYPE)
            {
                continue;
            }
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
                header->AceSize < sizeof(ACCESS_ALLOWED_ACE))
            {
                hr = E_ACCESSDENIED;
                break;
            }
            const ACCESS_ALLOWED_ACE *allowed = (const ACCESS_ALLOWED_ACE *)entry;
            PSID principal = (PSID)&allowed->SidStart;
            const DWORD sidOffset = FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart);
            const DWORD readAccess =
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;
            if (header->AceSize < sidOffset + 8 ||
                8u + 4u * ((const UCHAR *)principal)[1] > header->AceSize - sidOffset ||
                !IsValidSid(principal) ||
                (!EqualSid(principal, systemSid) && !EqualSid(principal, adminSid) &&
                 !(EqualSid(principal, serviceSid) && (allowed->Mask & ~readAccess) == 0)))
            {
                hr = E_ACCESSDENIED;
                break;
            }
        }
    }
    LocalFree(descriptor);
    return hr;
}

HRESULT
ReadAndroidEnrollmentDatabase(
    _In_ WDFREQUEST Request,
    _Outptr_result_bytebuffer_(*Bytes) UCHAR **Data,
    _Out_ ULONG *Bytes
)
{
    *Data = NULL;
    *Bytes = 0;
    WDFKEY key = NULL;
    NTSTATUS status = WdfDeviceOpenRegistryKey(
        WdfIoQueueGetDevice(WdfRequestGetIoQueue(Request)), PLUGPLAY_REGKEY_DRIVER, KEY_READ,
        WDF_NO_OBJECT_ATTRIBUTES, &key
    );
    FpcTraceStatus("AndroidConfigOpen", status);
    if (!NT_SUCCESS(status))
    {
        return status == STATUS_OBJECT_NAME_NOT_FOUND ? S_FALSE : HRESULT_FROM_NT(status);
    }
    DECLARE_CONST_UNICODE_STRING(enableName, L"AndroidEnrollment");
    ULONG enabled = 0;
    status = WdfRegistryQueryULong(key, &enableName, &enabled);
    FpcTraceStatus("AndroidConfigEnable", status, enabled);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND || (NT_SUCCESS(status) && enabled == 0))
    {
        WdfRegistryClose(key);
        return S_FALSE;
    }
    if (!NT_SUCCESS(status))
    {
        WdfRegistryClose(key);
        return HRESULT_FROM_NT(status);
    }
    if (enabled != 1)
    {
        WdfRegistryClose(key);
        return HRESULT_FROM_WIN32(ERROR_BAD_CONFIGURATION);
    }
    WDFSTRING path = NULL;
    status = WdfStringCreate(NULL, WDF_NO_OBJECT_ATTRIBUTES, &path);
    if (NT_SUCCESS(status))
    {
        DECLARE_CONST_UNICODE_STRING(pathName, L"AndroidDatabasePath");
        status = WdfRegistryQueryString(key, &pathName, path);
    }
    FpcTraceStatus("AndroidConfigPath", status);
    WdfRegistryClose(key);
    if (!NT_SUCCESS(status))
    {
        if (path != NULL)
        {
            WdfObjectDelete(path);
        }
        return HRESULT_FROM_NT(status);
    }
    UNICODE_STRING name;
    WdfStringGetUnicodeString(path, &name);
    HRESULT hr = HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
    HANDLE file = INVALID_HANDLE_VALUE;
    UCHAR *data = NULL;
    ULONG size = 0;
    do
    {
        if (name.Length < 4 * sizeof(WCHAR) || name.Buffer[1] != L':' || name.Buffer[2] != L'\\' ||
            !((name.Buffer[0] >= L'A' && name.Buffer[0] <= L'Z') ||
              (name.Buffer[0] >= L'a' && name.Buffer[0] <= L'z')))
        {
            break;
        }
        BOOL invalidPath = FALSE;
        for (USHORT index = 3; index < name.Length / sizeof(WCHAR); ++index)
        {
            if (name.Buffer[index] == L':' || name.Buffer[index] == L'\0')
            {
                invalidPath = TRUE;
                break;
            }
        }
        if (invalidPath)
        {
            break;
        }
        WCHAR root[] = {name.Buffer[0], L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_FIXED)
        {
            break;
        }
        file = CreateFileW(
            name.Buffer, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, NULL, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, NULL
        );
        if (file == INVALID_HANDLE_VALUE)
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            break;
        }
        WCHAR finalPath[512] = {};
        DWORD finalChars = GetFinalPathNameByHandleW(
            file, finalPath, ARRAYSIZE(finalPath), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
        );
        if (finalChars == 0)
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            break;
        }
        if (finalChars >= ARRAYSIZE(finalPath) || finalChars < 7 || finalPath[0] != L'\\' ||
            finalPath[1] != L'\\' || finalPath[2] != L'?' || finalPath[3] != L'\\' ||
            finalPath[5] != L':' || finalPath[6] != L'\\')
        {
            break;
        }
        WCHAR finalRoot[] = {finalPath[4], L':', L'\\', L'\0'};
        if (GetDriveTypeW(finalRoot) != DRIVE_FIXED)
        {
            break;
        }
        FILE_ATTRIBUTE_TAG_INFO attributes = {};
        LARGE_INTEGER length = {};
        if (!GetFileInformationByHandleEx(
                file, FileAttributeTagInfo, &attributes, sizeof(attributes)
            ) ||
            !GetFileSizeEx(file, &length))
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            break;
        }
        if ((attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
            ) != 0 ||
            length.QuadPart < sizeof(UINT32) || length.QuadPart > BFP_MAX_DATABASE_BYTES)
        {
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            break;
        }
        hr = CheckAndroidDatabaseAccess(file);
        if (FAILED(hr))
        {
            break;
        }
        size = (ULONG)length.QuadPart;
        data = (UCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
        if (data == NULL)
        {
            hr = E_OUTOFMEMORY;
            break;
        }
        DWORD read = 0;
        if (!ReadFile(file, data, size, &read, NULL))
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            break;
        }
        if (read != size)
        {
            hr = HRESULT_FROM_WIN32(ERROR_HANDLE_EOF);
            break;
        }
        *Data = data;
        *Bytes = size;
        data = NULL;
        hr = S_OK;
    } while (FALSE);
    if (data != NULL)
    {
        SecureZeroMemory(data, size);
        HeapFree(GetProcessHeap(), 0, data);
    }
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }
    WdfObjectDelete(path);
    return hr;
}

class SessionGuard
{
  public:
    explicit SessionGuard(
        WDFWAITLOCK Lock
    )
        : m_Lock(Lock)
    {
        WdfWaitLockAcquire(m_Lock, NULL);
    }
    ~SessionGuard()
    {
        Release();
    }
    VOID
    Release()
    {
        if (m_Lock != NULL)
        {
            WdfWaitLockRelease(m_Lock);
            m_Lock = NULL;
        }
    }
    SessionGuard(const SessionGuard &) = delete;
    SessionGuard &
    operator=(const SessionGuard &) = delete;

  private:
    WDFWAITLOCK m_Lock;
};

NTSTATUS
HrToNt(
    _In_ HRESULT Hr
)
{
    if (SUCCEEDED(Hr))
    {
        return STATUS_SUCCESS;
    }
    return STATUS_UNSUCCESSFUL;
}

DWORD
WaitForCaptureEvent(
    _In_ WDFREQUEST Request,
    _In_ DWORD Count,
    _In_reads_(Count) const HANDLE *Events,
    _In_ DWORD Timeout
)
{
    const DWORD cancelPollMilliseconds = 100;
    const ULONGLONG deadline = GetTickCount64() + Timeout;
    for (;;)
    {
        if (WdfRequestIsCanceled(Request))
        {
            return WAIT_OBJECT_0;
        }
        ULONGLONG now = GetTickCount64();
        if (now >= deadline)
        {
            return WAIT_TIMEOUT;
        }
        ULONGLONG remaining = deadline - now;
        DWORD wait = remaining > cancelPollMilliseconds ? cancelPollMilliseconds : (DWORD)remaining;
        DWORD result = WaitForMultipleObjects(Count, Events, FALSE, wait);
        if (WdfRequestIsCanceled(Request))
        {
            return WAIT_OBJECT_0;
        }
        if (result != WAIT_TIMEOUT)
        {
            return result;
        }
    }
}

} // unnamed namespace

//
// PnP: resource arrival.
//

NTSTATUS
EvtDevicePrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PAGED_CODE();

    //
    // Fail loudly when the ACPI description does not hand us the
    // finger-down interrupt - the port cannot work without it.
    //

    NTSTATUS status = FpcValidateBoardResources(ResourcesTranslated);
    FpcTraceStatus("PrepareHardware", status);
    if (!NT_SUCCESS(status))
    {
        return status;
    }
    PDEVICE_CONTEXT context = GetDeviceContext(Device);
    for (ULONG index = 0; index < WdfCmResourceListGetCount(ResourcesTranslated); ++index)
    {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR translated =
            WdfCmResourceListGetDescriptor(ResourcesTranslated, index);
        if (translated == NULL || translated->Type != CmResourceTypeInterrupt)
        {
            continue;
        }
        WDF_INTERRUPT_CONFIG config;
        WDF_INTERRUPT_CONFIG_INIT(&config, EvtFingerInterrupt, NULL);
        config.InterruptRaw = WdfCmResourceListGetDescriptor(ResourcesRaw, index);
        config.InterruptTranslated = translated;
        config.PassiveHandling = TRUE;
        config.AutomaticSerialization = FALSE;
        status = WdfInterruptCreate(Device, &config, WDF_NO_OBJECT_ATTRIBUTES, &context->Interrupt);
        FpcTraceStatus("InterruptCreate", status);
        return status;
    }
    return STATUS_DEVICE_CONFIGURATION_ERROR;
}

NTSTATUS
EvtDeviceReleaseHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    PAGED_CODE();
    PDEVICE_CONTEXT context = GetDeviceContext(Device);
    SessionGuard guard(context->SessionLock);
    FpcDisconnectTrustzone(context, TRUE);
    if (context->Interrupt != NULL)
    {
        WdfObjectDelete(context->Interrupt);
        context->Interrupt = NULL;
    }
    FpcTraceStatus("ReleaseHardware", STATUS_SUCCESS);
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

    for (i = 0; i < count; i++)
    {

        const CM_PARTIAL_RESOURCE_DESCRIPTOR *desc =
            WdfCmResourceListGetDescriptor(ResourcesTranslated, i);

        if (desc == NULL)
        {
            continue;
        }

        switch (desc->Type)
        {

        case CmResourceTypeInterrupt:
            interruptCount++;
            TraceEvents(
                TRACE_LEVEL_INFORMATION, BIOMETRIC_TRACE_DEVICE,
                "%!FUNC! finger-down interrupt resource (level %u, vector 0x%x)",
                desc->u.Interrupt.Level, desc->u.Interrupt.Vector
            );
            break;

        case CmResourceTypeConnection:
            //
            // Class 1 == GPIO controller connections; the reset pin
            // arrives this way (GpioIo in _CRS).
            //
            if (desc->u.Connection.Class == CM_RESOURCE_CONNECTION_CLASS_GPIO)
            {
                gpioConnections++;
            }
            else
            {
                otherConnections++;
            }
            break;

        default:
            break;
        }
    }

    TraceEvents(
        TRACE_LEVEL_INFORMATION, BIOMETRIC_TRACE_DEVICE,
        "%!FUNC! resources: %u interrupt(s), %u gpio connection(s), %u other connection(s)",
        interruptCount, gpioConnections, otherConnections
    );

    //
    // The interrupt is the one resource the driver cannot work without;
    // the reset pin is owned by the PEP sequence but should still be
    // described.
    //

    if (interruptCount == 0)
    {
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! no interrupt in _CRS - finger-down wake path is dead"
        );
        return STATUS_UNSUCCESSFUL;
    }
    if (gpioConnections == 0)
    {
        TraceEvents(
            TRACE_LEVEL_WARNING, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! no gpio connection in _CRS - reset pin not described for this device"
        );
    }
    return STATUS_SUCCESS;
}

NTSTATUS
EvtDeviceD0Entry(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
)
{
    PDEVICE_CONTEXT context = GetDeviceContext(Device);
    SessionGuard guard(context->SessionLock);
    FpcDisconnectTrustzone(context);
    context->Powered = TRUE;
    ResetEvent(context->StopEvent);
    FpcTraceStatus("D0Entry", STATUS_SUCCESS, PreviousState);
    return STATUS_SUCCESS;
}

NTSTATUS
EvtDeviceD0Exit(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
)
{
    PDEVICE_CONTEXT context = GetDeviceContext(Device);
    SessionGuard guard(context->SessionLock);
    FpcDisconnectTrustzone(context);
    context->Powered = FALSE;
    FpcTraceStatus("D0Exit", STATUS_SUCCESS, TargetState);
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

    PAGED_CODE();

    if (!Context->Powered)
    {
        return STATUS_DEVICE_NOT_READY;
    }
    if (Context->TzReady)
    {
        return STATUS_SUCCESS;
    }
    //
    // The platform owns the trustlet image. Open its registered TrEE
    // service and let TrEE retain its application ID for command sends.
    //

    hr = Context->SecureChannel.Connect();
    FpcTraceStatus("ScmConnect", hr);
    if (FAILED(hr))
    {
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE, "%!FUNC! no secure channel %!hresult!", hr
        );
        return HrToNt(hr);
    }

    hr = Context->FpcTee.Attach(&Context->SecureChannel);
    if (FAILED(hr))
    {
        FpcDisconnectTrustzone(Context, TRUE);
        return HrToNt(hr);
    }

    //
    // Bring the sensor path inside the trustlet up, then the biometric
    // (enroll/identify) layer on top of it.
    //

    hr = Context->FpcTee.SensorInit();
    FpcTraceStatus("SensorInit", hr);
    if (FAILED(hr))
    {
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! trustlet sensor init failed %!hresult!", hr
        );
        FpcDisconnectTrustzone(Context);
        return HrToNt(hr);
    }

    if (!Context->BioInitAttempted)
    {
        hr = Context->FpcTee.BioInit();
        Context->BioInitResult = hr;
        Context->BioInitAttempted = TRUE;
        FpcTraceStatus("BioInit", hr);
    }
    else
    {
        hr = Context->BioInitResult;
        FpcTraceStatus("BioInitReused", hr);
    }
    if (FAILED(hr))
    {
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! trustlet bio init failed %!hresult!", hr
        );
        HRESULT releaseHr = Context->FpcTee.SensorRelease();
        FpcTraceStatus("SensorInitRollback", releaseHr);
        FpcDisconnectTrustzone(Context);
        return HrToNt(hr);
    }

    if (!Context->HardwareAuthReady)
    {
        hr = Context->FpcTee.InitHardwareAuth();
        FpcTraceStatus("HardwareAuthInit", hr);
        if (FAILED(hr))
        {
            HRESULT releaseHr = Context->FpcTee.SensorRelease();
            FpcTraceStatus("HardwareAuthSensorRollback", releaseHr);
            FpcDisconnectTrustzone(Context);
            return HrToNt(hr);
        }
        Context->HardwareAuthReady = TRUE;
    }
    else
    {
        FpcTraceStatus("HardwareAuthReused", S_OK);
    }

    Context->TzReady = TRUE;
    return STATUS_SUCCESS;
}

VOID
FpcDisconnectTrustzone(
    _In_ PDEVICE_CONTEXT Context,
    _In_ BOOLEAN CloseChannel
)
{
    PAGED_CODE();

    //
    // Release the sensor session, not the platform-owned trustlet image.
    //

    if (Context->TzReady)
    {
        HRESULT hr = Context->FpcTee.SensorRelease();
        FpcTraceStatus("SensorRelease", hr);
    }
    Context->FpcTee.Attach(NULL);
    Context->TzReady = FALSE;
    Context->CaptureReady = FALSE;
    Context->NeedFingerUp = FALSE;
    Context->EnrollmentActive = FALSE;
    Context->EnrollmentComplete = FALSE;
    Context->EnrollmentFinalized = FALSE;
    Context->AndroidEnrollment = FALSE;
    Context->AndroidFingerId = 0;
    Context->EnrollmentRemaining = 0;
    SecureZeroMemory(&Context->CaptureToken, sizeof(Context->CaptureToken));
    HRESULT hr = CloseChannel ? Context->SecureChannel.Disconnect()
                              : Context->SecureChannel.ReleaseSharedBuffer();
    if (CloseChannel && SUCCEEDED(hr))
    {
        Context->BioInitAttempted = FALSE;
        Context->BioInitResult = E_NOT_VALID_STATE;
        Context->HardwareAuthReady = FALSE;
    }
    FpcTraceStatus(CloseChannel ? "ScmDisconnect" : "TrustzoneReset", hr);
}

//
// I/O dispatch.
//

BOOLEAN
EvtFingerInterrupt(
    _In_ WDFINTERRUPT Interrupt,
    _In_ ULONG MessageID
)
{
    UNREFERENCED_PARAMETER(MessageID);
    SetEvent(GetDeviceContext(WdfInterruptGetDevice(Interrupt))->FingerEvent);
    return TRUE;
}

VOID
EvtCaptureCancel(
    _In_ WDFREQUEST Request
)
{
    PDEVICE_CONTEXT context = GetDeviceContext(WdfIoQueueGetDevice(WdfRequestGetIoQueue(Request)));
    SetEvent(context->CancelEvent);
    SetEvent(context->CancelDoneEvent);
}

VOID
EvtIoStop(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ ULONG ActionFlags
)
{
    UNREFERENCED_PARAMETER(Request);
    UNREFERENCED_PARAMETER(ActionFlags);
    SetEvent(GetDeviceContext(WdfIoQueueGetDevice(Queue))->StopEvent);
}

VOID
EvtFileCleanup(
    _In_ WDFFILEOBJECT FileObject
)
{
    PDEVICE_CONTEXT context = GetDeviceContext(WdfFileObjectGetDevice(FileObject));
    SetEvent(context->FileClosedEvent);
    SessionGuard guard(context->SessionLock);
    FpcDisconnectTrustzone(context);
    if (InterlockedExchange(&context->OpenIdleReference, 0) != 0)
    {
        WdfDeviceResumeIdle(WdfFileObjectGetDevice(FileObject));
    }
}

VOID
EvtFileCreate(
    _In_ WDFDEVICE Device,
    _In_ WDFREQUEST Request,
    _In_ WDFFILEOBJECT FileObject
)
{
    UNREFERENCED_PARAMETER(FileObject);
    NTSTATUS status = WdfDeviceStopIdle(Device, TRUE);
    if (NT_SUCCESS(status))
    {
        PDEVICE_CONTEXT context = GetDeviceContext(Device);
        SessionGuard guard(context->SessionLock);
        if (InterlockedCompareExchange(&context->OpenIdleReference, 1, 0) != 0)
        {
            WdfDeviceResumeIdle(Device);
            status = STATUS_SHARING_VIOLATION;
        }
        else
        {
            FpcDisconnectTrustzone(context);
            ResetEvent(context->FileClosedEvent);
        }
    }
    FpcTraceStatus("FileCreate", status);
    WdfRequestComplete(Request, status);
}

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
    SessionGuard guard(context->SessionLock);
    if (WaitForSingleObject(context->StopEvent, 0) == WAIT_OBJECT_0 ||
        WaitForSingleObject(context->FileClosedEvent, 0) == WAIT_OBJECT_0)
    {
        guard.Release();
        WdfRequestComplete(Request, STATUS_DEVICE_NOT_READY);
        return;
    }
    if (IoControlCode == IOCTL_BFP_BEGIN_ENROLL)
    {
        FpcDisconnectTrustzone(context);
    }

    if (IoControlCode == IOCTL_BIOMETRIC_GET_SENSOR_STATUS ||
        IoControlCode == IOCTL_BIOMETRIC_CAPTURE_DATA ||
        (IoControlCode >= IOCTL_BFP_GET_SENSOR_INFO && IoControlCode <= IOCTL_BFP_IDENTIFY))
    {
        status = FpcConnectTrustzone(context);
        if (!NT_SUCCESS(status))
        {
            FpcTraceStatus("RequestNotReady", status, IoControlCode);
            guard.Release();
            WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_NOT_READY, 0);
            return;
        }
    }

    switch (IoControlCode)
    {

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
        status =
            FpcCaptureData(Request, InputBufferLength, OutputBufferLength, context, &information);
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

    case IOCTL_BFP_GET_SENSOR_INFO:
    case IOCTL_BFP_BEGIN_ENROLL:
    case IOCTL_BFP_UPDATE_ENROLL:
    case IOCTL_BFP_COMMIT_ENROLL:
    case IOCTL_BFP_DISCARD_ENROLL:
    case IOCTL_BFP_IDENTIFY:
    case IOCTL_BFP_VALIDATE_CAPTURE:
        status = FpcControlUnit(
            Request, IoControlCode, InputBufferLength, OutputBufferLength, context, &information
        );
        break;

    default:
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_QUEUE, "%!FUNC! unsupported ioctl 0x%x",
            IoControlCode
        );
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    FpcTraceStatus("RequestComplete", status, IoControlCode);
    guard.Release();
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

    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(DWORD), (PVOID *)&attributes, NULL);
    if (!NT_SUCCESS(status) || attributes == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // A buffer that cannot hold the full structure still receives the
    // required size - that is how WinBio probes the payload size.
    //

    if (OutputBufferLength < sizeof(WINBIO_SENSOR_ATTRIBUTES))
    {
        attributes->PayloadSize = (DWORD)sizeof(WINBIO_SENSOR_ATTRIBUTES);
        *Information = sizeof(DWORD);
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(attributes, sizeof(WINBIO_SENSOR_ATTRIBUTES));
    attributes->PayloadSize = (DWORD)sizeof(WINBIO_SENSOR_ATTRIBUTES);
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
    attributes->Capabilities = WINBIO_CAPABILITY_SENSOR | WINBIO_CAPABILITY_PROCESSING;
    attributes->SupportedFormatEntries = 1;
    attributes->SupportedFormat[0].Owner = WINBIO_NO_FORMAT_OWNER_AVAILABLE;
    attributes->SupportedFormat[0].Type = WINBIO_NO_FORMAT_TYPE_AVAILABLE;
    RtlCopyMemory(
        attributes->ManufacturerName, SAMPLE_MANUFACTURER_NAME,
        (wcslen(SAMPLE_MANUFACTURER_NAME) + 1) * sizeof(WCHAR)
    );
    RtlCopyMemory(
        attributes->ModelName, SAMPLE_MODEL_NAME, (wcslen(SAMPLE_MODEL_NAME) + 1) * sizeof(WCHAR)
    );
    RtlCopyMemory(
        attributes->SerialNumber, SAMPLE_SERIAL_NUMBER,
        (wcslen(SAMPLE_SERIAL_NUMBER) + 1) * sizeof(WCHAR)
    );
    attributes->FirmwareVersion.MajorVersion = 1;
    attributes->FirmwareVersion.MinorVersion = 0;

    *Information = attributes->PayloadSize;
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

    status = WdfRequestRetrieveOutputBuffer(
        Request, sizeof(WINBIO_BLANK_PAYLOAD), (PVOID *)&payload, NULL
    );
    if (!NT_SUCCESS(status) || payload == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(payload, sizeof(WINBIO_BLANK_PAYLOAD));
    payload->PayloadSize = (DWORD)sizeof(WINBIO_BLANK_PAYLOAD);
    payload->WinBioHresult = S_OK;

    //
    // Reset the local session only; do not change ACPI power or GPIOs.
    //

    FpcDisconnectTrustzone(Context);

    *Information = payload->PayloadSize;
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

    status = WdfRequestRetrieveOutputBuffer(
        Request, sizeof(WINBIO_CALIBRATION_INFO), (PVOID *)&info, NULL
    );
    if (!NT_SUCCESS(status) || info == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // No calibration command has been implemented.
    //

    RtlZeroMemory(info, sizeof(WINBIO_CALIBRATION_INFO));
    info->PayloadSize = (DWORD)sizeof(WINBIO_CALIBRATION_INFO);
    info->WinBioHresult = E_NOTIMPL;

    *Information = info->PayloadSize;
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

    status = WdfRequestRetrieveOutputBuffer(
        Request, sizeof(WINBIO_DIAGNOSTICS), (PVOID *)&diagnostics, NULL
    );
    if (!NT_SUCCESS(status) || diagnostics == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(diagnostics, sizeof(WINBIO_DIAGNOSTICS));
    diagnostics->PayloadSize = (DWORD)sizeof(WINBIO_DIAGNOSTICS);
    diagnostics->WinBioHresult = S_OK;

    //
    // Probe the trustlet with a sensor-info query. A clean reply means
    // the whole chain (channel -> trustlet -> sensor) is alive;
    // anything else reports a sensor failure to WinBio.
    //

    if (Context->TzReady)
    {
        HRESULT tzHr = Context->FpcTee.CheckStatus();

        if (SUCCEEDED(tzHr))
        {
            diagnostics->SensorStatus = WINBIO_SENSOR_READY;
        }
        else
        {
            TraceEvents(
                TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
                "%!FUNC! trustlet sensor probe failed %!hresult!", tzHr
            );
            diagnostics->SensorStatus = WINBIO_SENSOR_FAILURE;
            diagnostics->WinBioHresult = WINBIO_E_SENSOR_UNAVAILABLE;
        }
    }
    else
    {
        diagnostics->SensorStatus = WINBIO_SENSOR_FAILURE;
        diagnostics->WinBioHresult = WINBIO_E_SENSOR_UNAVAILABLE;
    }

    *Information = diagnostics->PayloadSize;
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

    Context->CaptureReady = FALSE;
    SecureZeroMemory(&Context->CaptureToken, sizeof(Context->CaptureToken));
    if (InputBufferLength < sizeof(WINBIO_CAPTURE_PARAMETERS))
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = WdfRequestRetrieveInputBuffer(
        Request, sizeof(WINBIO_CAPTURE_PARAMETERS), (PVOID *)&captureParams, NULL
    );
    if (!NT_SUCCESS(status) || captureParams == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }
    WINBIO_CAPTURE_PARAMETERS parameters = *captureParams;
    captureParams = &parameters;
    if (parameters.PayloadSize != sizeof(parameters))
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(DWORD), (PVOID *)&captureData, NULL);
    if (!NT_SUCCESS(status) || captureData == NULL)
    {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Size probe: too-small buffers receive the required payload size.
    //

    const ULONG required =
        FIELD_OFFSET(WINBIO_CAPTURE_DATA, CaptureData.Data) + sizeof(BFP_CAPTURE_BIR);
    if (OutputBufferLength < required)
    {
        captureData->PayloadSize = required;
        *Information = sizeof(DWORD);
        FpcTraceStatus("CaptureSizeProbe", (LONG)OutputBufferLength, required);
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(captureData, required);
    captureData->PayloadSize = required;
    captureData->WinBioHresult = WINBIO_E_NO_CAPTURE_DATA;
    captureData->SensorStatus = WINBIO_SENSOR_FAILURE;
    captureData->RejectDetail = 0;
    captureData->CaptureData.Size = 0;

    FpcTraceStatus("CaptureParameters", captureParams->Flags, captureParams->Purpose);
    FpcTraceStatus(
        "CaptureFormat", ((ULONG)captureParams->Format.Owner << 16) | captureParams->Format.Type,
        IsEqualGUID(captureParams->VendorFormat, BfpCaptureFormat)
    );

    //
    // Check purpose, format and type.
    //

    if (captureParams->Purpose == WINBIO_NO_PURPOSE_AVAILABLE)
    {
        captureData->WinBioHresult = WINBIO_E_UNSUPPORTED_PURPOSE;
    }
    else if (captureParams->Format.Type != WINBIO_NO_FORMAT_TYPE_AVAILABLE ||
             captureParams->Format.Owner != WINBIO_NO_FORMAT_OWNER_AVAILABLE ||
             !IsEqualGUID(captureParams->VendorFormat, BfpCaptureFormat))
    {
        captureData->WinBioHresult = WINBIO_E_UNSUPPORTED_DATA_FORMAT;
    }
    else if (!BfpIsSupportedCaptureFlags(captureParams->Flags))
    {
        captureData->WinBioHresult = WINBIO_E_UNSUPPORTED_DATA_TYPE;
    }

    //
    // The dispatcher completes only after cancellation has been disarmed.
    //

    if (Context->TzReady && captureData->WinBioHresult == WINBIO_E_NO_CAPTURE_DATA)
    {

        Context->CaptureReady = FALSE;
        ResetEvent(Context->FingerEvent);
        ResetEvent(Context->CancelEvent);
        ResetEvent(Context->CancelDoneEvent);
        HRESULT tzHr = S_OK;
        HANDLE events[] = {
            Context->CancelEvent, Context->StopEvent, Context->FileClosedEvent, Context->FingerEvent
        };
        if (Context->NeedFingerUp)
        {
            BOOLEAN released = FALSE;
            const ULONGLONG deadline = GetTickCount64() + 30000;
            do
            {
                ResetEvent(Context->FingerEvent);
                tzHr = Context->FpcTee.ArmFingerUp();
                if (SUCCEEDED(tzHr))
                {
                    tzHr = Context->FpcTee.CheckFingerUp(&released);
                }
                if (FAILED(tzHr) || released)
                {
                    break;
                }
                ULONGLONG now = GetTickCount64();
                DWORD wait = now >= deadline
                                 ? WAIT_TIMEOUT
                                 : WaitForCaptureEvent(
                                       Request, ARRAYSIZE(events), events, (DWORD)(deadline - now)
                                   );
                if (wait != WAIT_OBJECT_0 + 3)
                {
                    tzHr =
                        HRESULT_FROM_WIN32(wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_CANCELLED);
                    break;
                }
            } while (!released);
            if (SUCCEEDED(tzHr))
            {
                Context->NeedFingerUp = FALSE;
            }
        }
        BOOLEAN fingerPresent = FALSE;
        const ULONGLONG fingerDownDeadline = GetTickCount64() + 30000;
        while (SUCCEEDED(tzHr))
        {
            ResetEvent(Context->FingerEvent);
            tzHr = Context->FpcTee.ArmFingerDown();
            if (FAILED(tzHr))
            {
                break;
            }
            ULONGLONG now = GetTickCount64();
            if (now >= fingerDownDeadline)
            {
                tzHr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                break;
            }
            DWORD wait = WaitForCaptureEvent(
                Request, ARRAYSIZE(events), events, (DWORD)(fingerDownDeadline - now)
            );
            if (wait != WAIT_OBJECT_0 + 3)
            {
                tzHr = HRESULT_FROM_WIN32(wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_CANCELLED);
                break;
            }
            tzHr = Context->FpcTee.QualifyFingerDown(&fingerPresent);
            FpcTraceStatus("FingerDownQualification", tzHr, fingerPresent);
            if (FAILED(tzHr) || fingerPresent)
            {
                break;
            }
        }
        if (fingerPresent && !WdfRequestIsCanceled(Request))
        {
            INT32 trustletStatus = 0;
            Context->NeedFingerUp = TRUE;
            tzHr = Context->FpcTee.CaptureImage(&trustletStatus);
            FpcTraceStatus("CaptureTaResult", trustletStatus, tzHr);
        }
        if (WdfRequestIsCanceled(Request))
        {
            FpcDisconnectTrustzone(Context);
            return STATUS_CANCELLED;
        }
        if (FAILED(tzHr) || WaitForSingleObject(Context->StopEvent, 0) == WAIT_OBJECT_0 ||
            WaitForSingleObject(Context->FileClosedEvent, 0) == WAIT_OBJECT_0)
        {
            if (tzHr != WINBIO_E_BAD_CAPTURE ||
                WaitForSingleObject(Context->StopEvent, 0) == WAIT_OBJECT_0 ||
                WaitForSingleObject(Context->FileClosedEvent, 0) == WAIT_OBJECT_0)
            {
                FpcDisconnectTrustzone(Context);
            }
            captureData->WinBioHresult = FAILED(tzHr) ? tzHr : WINBIO_E_SENSOR_UNAVAILABLE;
            if (tzHr == WINBIO_E_BAD_CAPTURE)
            {
                captureData->SensorStatus = WINBIO_SENSOR_REJECT;
                captureData->RejectDetail = WINBIO_FP_POOR_QUALITY;
            }
        }
        else
        {
            BFP_CAPTURE_BIR bir = {};
            bir.Bir.HeaderBlock.Offset = FIELD_OFFSET(BFP_CAPTURE_BIR, Header);
            bir.Bir.HeaderBlock.Size = sizeof(bir.Header);
            bir.Bir.VendorDataBlock.Offset = FIELD_OFFSET(BFP_CAPTURE_BIR, Token);
            bir.Bir.VendorDataBlock.Size = sizeof(bir.Token);
            bir.Header.HeaderVersion = WINBIO_CBEFF_HEADER_VERSION;
            bir.Header.ValidFields =
                WINBIO_BIR_FIELD_CBEFF_HEADER_VERSION | WINBIO_BIR_FIELD_PATRON_HEADER_VERSION |
                WINBIO_BIR_FIELD_BIOMETRIC_TYPE | WINBIO_BIR_FIELD_BIOMETRIC_SUBTYPE |
                WINBIO_BIR_FIELD_BIOMETRIC_PURPOSE;
            bir.Header.PatronHeaderVersion = WINBIO_PATRON_HEADER_VERSION;
            bir.Header.DataFlags = captureParams->Flags | WINBIO_DATA_FLAG_OPTION_MASK_PRESENT;
            bir.Header.Type = WINBIO_TYPE_FINGERPRINT;
            bir.Header.Purpose = captureParams->Purpose;
            bir.Header.Subtype = WINBIO_SUBTYPE_NO_INFORMATION;
            bir.Token.PayloadSize = sizeof(bir.Token);
            bir.Token.Purpose = captureParams->Purpose;
            HRESULT nonceHr = CoCreateGuid(&bir.Token.Nonce);
            if (FAILED(nonceHr))
            {
                captureData->WinBioHresult = nonceHr;
            }
            else
            {
                Context->CaptureToken = bir.Token;
                Context->CaptureReady = TRUE;
                CopyMemory(captureData->CaptureData.Data, &bir, sizeof(bir));
                captureData->CaptureData.Size = sizeof(bir);
                captureData->WinBioHresult = S_OK;
                captureData->SensorStatus = WINBIO_SENSOR_ACCEPT;
            }
        }
    }

    FpcTraceStatus("CaptureResult", captureData->WinBioHresult, captureData->CaptureData.Size);
    *Information = captureData->PayloadSize;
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

    if (!Context->TzReady)
    {
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
            "%!FUNC! vendor command 0x%x while trustlet is down", IoControlCode
        );
        return STATUS_DEVICE_NOT_READY;
    }

    if (InputBufferLength > 0)
    {
        status = WdfRequestRetrieveInputBuffer(Request, 0, &inputBuffer, NULL);
        if (!NT_SUCCESS(status))
        {
            return status;
        }
    }
    if (OutputBufferLength > 0)
    {
        status = WdfRequestRetrieveOutputBuffer(Request, 0, &outputBuffer, NULL);
        if (!NT_SUCCESS(status))
        {
            return status;
        }
    }

    switch (IoControlCode)
    {

    case IOCTL_BFP_VALIDATE_CAPTURE:
    {
        if (InputBufferLength != sizeof(BFP_CAPTURE_TOKEN) || inputBuffer == NULL ||
            !Context->CaptureReady ||
            memcmp(inputBuffer, &Context->CaptureToken, sizeof(Context->CaptureToken)) != 0)
        {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_GET_SENSOR_INFO:
    {
        PBFP_SENSOR_INFO info = (PBFP_SENSOR_INFO)outputBuffer;
        FPC_SENSOR_INFO taInfo;

        if (outputBuffer == NULL || OutputBufferLength < sizeof(BFP_SENSOR_INFO))
        {
            return STATUS_INVALID_PARAMETER;
        }

        RtlZeroMemory(info, sizeof(*info));
        info->PayloadSize = sizeof(BFP_SENSOR_INFO);
        info->MaxEnrollments = 5; // FPC1020 class sensors keep five prints

        tzHr = Context->FpcTee.GetSensorInfo(&taInfo, sizeof(taInfo));
        if (FAILED(tzHr))
        {
            return HrToNt(tzHr);
        }
        info->Width = taInfo.Width;
        info->Height = taInfo.Height;

        *Information = sizeof(BFP_SENSOR_INFO);
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_BEGIN_ENROLL:
    {
        PBFP_BEGIN_ENROLL begin = (PBFP_BEGIN_ENROLL)inputBuffer;

        if (inputBuffer == NULL || InputBufferLength < sizeof(BFP_BEGIN_ENROLL))
        {
            return STATUS_INVALID_PARAMETER;
        }

        UNREFERENCED_PARAMETER(begin); // subfactor recorded by the engine
        if (Context->EnrollmentActive || begin->PayloadSize != sizeof(*begin))
        {
            return STATUS_INVALID_DEVICE_STATE;
        }
        UCHAR *androidDatabase = NULL;
        ULONG androidBytes = 0;
        tzHr = ReadAndroidEnrollmentDatabase(Request, &androidDatabase, &androidBytes);
        FpcTraceStatus("AndroidDatabaseRead", tzHr, androidBytes);
        Context->AndroidEnrollment = tzHr == S_OK;
        Context->AndroidFingerId = 0;
        if (tzHr == S_OK)
        {
            tzHr = Context->FpcTee.ImportDatabase(androidDatabase, androidBytes);
            FpcTraceStatus("AndroidDatabaseImport", tzHr);
        }
        else if (tzHr == S_FALSE)
        {
            tzHr = Context->FpcTee.LoadEmptyDatabase();
            if (SUCCEEDED(tzHr))
            {
                tzHr = Context->FpcTee.AuthorizeEnrollment();
            }
            if (SUCCEEDED(tzHr))
            {
                tzHr = Context->FpcTee.BeginEnrol();
            }
        }
        if (androidDatabase != NULL)
        {
            SecureZeroMemory(androidDatabase, androidBytes);
            HeapFree(GetProcessHeap(), 0, androidDatabase);
        }
        if (FAILED(tzHr))
        {
            TraceEvents(
                TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE, "%!FUNC! begin enrol failed %!hresult!",
                tzHr
            );
            FpcDisconnectTrustzone(Context);
            return HrToNt(tzHr);
        }

        Context->EnrollmentActive = TRUE;
        Context->EnrollmentComplete = FALSE;
        Context->EnrollmentFinalized = FALSE;
        Context->EnrollmentRemaining = 0;
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_UPDATE_ENROLL:
    {
        PBFP_ENROLL_STATUS enrollStatus = (PBFP_ENROLL_STATUS)outputBuffer;
        INT32 taStatus = 0;
        UINT32 remaining = 0;

        if (outputBuffer == NULL || OutputBufferLength < sizeof(BFP_ENROLL_STATUS))
        {
            return STATUS_INVALID_PARAMETER;
        }
        if (InputBufferLength != sizeof(BFP_CAPTURE_TOKEN) || inputBuffer == NULL ||
            !Context->EnrollmentActive || Context->EnrollmentComplete || !Context->CaptureReady ||
            (Context->CaptureToken.Purpose & WINBIO_PURPOSE_ENROLL) == 0 ||
            memcmp(inputBuffer, &Context->CaptureToken, sizeof(Context->CaptureToken)) != 0)
        {
            return STATUS_INVALID_DEVICE_STATE;
        }
        Context->CaptureReady = FALSE;

        if (Context->AndroidEnrollment)
        {
            UINT32 fingerId = 0;
            UINT32 templateId = 0;
            tzHr = Context->FpcTee.Identify(&taStatus, &fingerId, &templateId);
            FpcTraceStatus("AndroidEnrollmentMatch", tzHr, taStatus);
            if (SUCCEEDED(tzHr) && fingerId == 0)
            {
                tzHr = WINBIO_E_BAD_CAPTURE;
            }
            else if (SUCCEEDED(tzHr) && templateId != fingerId)
            {
                tzHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            else if (SUCCEEDED(tzHr) && Context->AndroidFingerId == 0)
            {
                tzHr = Context->FpcTee.RetainTemplate(fingerId);
                FpcTraceStatus("AndroidEnrollmentRetain", tzHr);
                if (SUCCEEDED(tzHr))
                {
                    Context->AndroidFingerId = fingerId;
                    remaining = 1;
                    taStatus = FPC_STATUS_ENROLL_PROGRESS;
                }
            }
            else if (SUCCEEDED(tzHr))
            {
                if (fingerId != Context->AndroidFingerId)
                {
                    tzHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                else
                {
                    taStatus = FPC_ERROR_NONE;
                }
            }
            if (tzHr == WINBIO_E_BAD_CAPTURE)
            {
                remaining = 1;
            }
            else if (FAILED(tzHr))
            {
                FpcDisconnectTrustzone(Context);
            }
        }
        else
        {
            tzHr = Context->FpcTee.Enrol(&taStatus, &remaining);
        }
        FpcTraceStatus("EnrolTaResult", taStatus, tzHr);
        if (SUCCEEDED(tzHr) && taStatus == FPC_STATUS_ENROLL_TOO_SIMILAR &&
            remaining == Context->EnrollmentRemaining)
        {
            tzHr = WINBIO_E_BAD_CAPTURE;
        }
        if (SUCCEEDED(tzHr) || tzHr == WINBIO_E_BAD_CAPTURE)
        {
            Context->EnrollmentRemaining = remaining;
        }
        if (tzHr == WINBIO_E_BAD_CAPTURE)
        {
            RtlZeroMemory(enrollStatus, sizeof(*enrollStatus));
            enrollStatus->PayloadSize = sizeof(*enrollStatus);
            enrollStatus->WinBioHresult = tzHr;
            *Information = sizeof(*enrollStatus);
            return STATUS_SUCCESS;
        }
        if (FAILED(tzHr))
        {
            TraceEvents(
                TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE,
                "%!FUNC! enrol step failed %!hresult! status %d", tzHr, taStatus
            );
            return HrToNt(tzHr);
        }

        RtlZeroMemory(enrollStatus, sizeof(*enrollStatus));
        enrollStatus->PayloadSize = sizeof(BFP_ENROLL_STATUS);
        enrollStatus->Remaining = remaining;
        Context->EnrollmentComplete = taStatus == FPC_ERROR_NONE;
        FpcTraceStatus("EnrolProgress", S_OK, remaining);

        *Information = sizeof(BFP_ENROLL_STATUS);
        return STATUS_SUCCESS;
    }

    case IOCTL_BFP_COMMIT_ENROLL:
    {
        if (outputBuffer == NULL ||
            OutputBufferLength < sizeof(BFP_ENROLL_COMMIT) + BFP_MAX_DATABASE_BYTES)
        {
            return STATUS_INVALID_PARAMETER;
        }
        if (!Context->EnrollmentActive || !Context->EnrollmentComplete)
        {
            return STATUS_INVALID_DEVICE_STATE;
        }
        BFP_ENROLL_COMMIT commit = {};
        UCHAR *database = NULL;
        ULONG databaseBytes = 0;
        if (Context->AndroidEnrollment)
        {
            commit.TemplateId = Context->AndroidFingerId;
            commit.FingerId = Context->AndroidFingerId;
            tzHr = commit.FingerId == 0 ? E_NOT_VALID_STATE : S_OK;
        }
        else
        {
            tzHr = Context->FpcTee.EndEnrol(&commit.TemplateId, &commit.FingerId);
        }
        if (SUCCEEDED(tzHr))
        {
            tzHr = Context->FpcTee.ExportDatabase(&database, &databaseBytes);
            commit.DatabaseBytes = databaseBytes;
        }
        if (SUCCEEDED(tzHr))
        {
            commit.PayloadSize = sizeof(commit) + commit.DatabaseBytes;
            CopyMemory(outputBuffer, &commit, sizeof(commit));
            CopyMemory((UCHAR *)outputBuffer + sizeof(commit), database, commit.DatabaseBytes);
            *Information = commit.PayloadSize;
        }
        if (database != NULL)
        {
            SecureZeroMemory(database, commit.DatabaseBytes);
            HeapFree(GetProcessHeap(), 0, database);
        }
        if (SUCCEEDED(tzHr))
        {
            Context->EnrollmentActive = FALSE;
            Context->EnrollmentComplete = FALSE;
            Context->EnrollmentFinalized = TRUE;
            Context->CaptureReady = TRUE;
        }
        else
        {
            FpcDisconnectTrustzone(Context);
        }
        return HrToNt(tzHr);
    }

    case IOCTL_BFP_DISCARD_ENROLL:
        FpcDisconnectTrustzone(Context);
        return STATUS_SUCCESS;

    case IOCTL_BFP_IDENTIFY:
    {
        PBFP_IDENTIFY_RESULT result = (PBFP_IDENTIFY_RESULT)outputBuffer;
        INT32 taStatus = 0;

        if (outputBuffer == NULL || OutputBufferLength < sizeof(BFP_IDENTIFY_RESULT))
        {
            return STATUS_INVALID_PARAMETER;
        }
        if (InputBufferLength < sizeof(BFP_MATCH_REQUEST) || inputBuffer == NULL ||
            !Context->CaptureReady ||
            memcmp(inputBuffer, &Context->CaptureToken, sizeof(Context->CaptureToken)) != 0)
        {
            return STATUS_INVALID_DEVICE_STATE;
        }
        BFP_MATCH_REQUEST match;
        CopyMemory(&match, inputBuffer, sizeof(match));
        if (match.CandidateCount == 0 || match.CandidateCount > BFP_MAX_CANDIDATES ||
            InputBufferLength > BFP_MAX_DATABASE_BYTES || Context->EnrollmentActive)
        {
            return STATUS_INVALID_PARAMETER;
        }
        if ((match.Token.Purpose & (WINBIO_PURPOSE_VERIFY | WINBIO_PURPOSE_IDENTIFY)) == 0 &&
            !((match.Token.Purpose & WINBIO_PURPOSE_ENROLL) != 0 && Context->EnrollmentFinalized))
        {
            return STATUS_INVALID_DEVICE_STATE;
        }
        const UCHAR *cursor = (const UCHAR *)inputBuffer + sizeof(match);
        SIZE_T remainingBytes = InputBufferLength - sizeof(match);
        for (ULONG index = 0; index < match.CandidateCount; ++index)
        {
            if (remainingBytes < sizeof(BFP_MATCH_CANDIDATE))
            {
                return STATUS_INVALID_PARAMETER;
            }
            BFP_MATCH_CANDIDATE candidate;
            CopyMemory(&candidate, cursor, sizeof(candidate));
            cursor += sizeof(candidate);
            remainingBytes -= sizeof(candidate);
            if (candidate.FingerId == 0 || candidate.DatabaseBytes == 0 ||
                candidate.DatabaseBytes > remainingBytes)
            {
                return STATUS_INVALID_PARAMETER;
            }
            cursor += candidate.DatabaseBytes;
            remainingBytes -= candidate.DatabaseBytes;
        }
        if (remainingBytes != 0)
        {
            return STATUS_INVALID_PARAMETER;
        }
        Context->CaptureReady = FALSE;
        BFP_IDENTIFY_RESULT identified = {};
        identified.PayloadSize = sizeof(identified);
        cursor = (const UCHAR *)inputBuffer + sizeof(match);
        for (ULONG index = 0; index < match.CandidateCount; ++index)
        {
            if (WaitForSingleObject(Context->StopEvent, 0) == WAIT_OBJECT_0)
            {
                return STATUS_CANCELLED;
            }
            BFP_MATCH_CANDIDATE candidate;
            CopyMemory(&candidate, cursor, sizeof(candidate));
            cursor += sizeof(candidate);
            tzHr = Context->FpcTee.ImportDatabase(cursor, candidate.DatabaseBytes);
            cursor += candidate.DatabaseBytes;
            if (FAILED(tzHr))
            {
                return HrToNt(tzHr);
            }
            UINT32 fingerId = 0;
            UINT32 templateId = 0;
            tzHr = Context->FpcTee.Identify(&taStatus, &fingerId, &templateId);
            if (FAILED(tzHr))
            {
                return HrToNt(tzHr);
            }
            if (fingerId != 0 &&
                (fingerId != candidate.FingerId || templateId != candidate.FingerId))
            {
                return STATUS_DATA_ERROR;
            }
            if (fingerId != 0 && fingerId == candidate.FingerId)
            {
                if (identified.Matched != 0)
                {
                    return STATUS_DATA_ERROR;
                }
                identified.Matched = 1;
                identified.CandidateIndex = index;
                identified.FingerId = fingerId;
                identified.TemplateId = templateId;
            }
        }
        CopyMemory(result, &identified, sizeof(identified));
        *Information = sizeof(BFP_IDENTIFY_RESULT);
        return STATUS_SUCCESS;
    }

    default:
        TraceEvents(
            TRACE_LEVEL_ERROR, BIOMETRIC_TRACE_DEVICE, "%!FUNC! unsupported vendor command 0x%x",
            IoControlCode
        );
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}
