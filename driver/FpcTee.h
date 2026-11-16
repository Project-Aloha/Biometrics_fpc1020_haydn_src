//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     FpcTee.h
//
// Abstract:
//
//     Command layer for the supplied fpccet image, based on its router
//     and the Xiaomi haydn fingerprint.fpc.so HIDL HAL:
//
//       * Group/sub live in a separate shared allocation referenced by
//         QSEECom_send_modified_cmd, not inline in an SCM send payload.
//         SCM SHMBRIDGE supplies the physical and user-mode addresses.
//         Runtime support on the target remains unverified.
//       * Group/sub pairs used here:
//             0x0c/0  check_status           0x0a/0  sensor_init
//             0x0a/3  arm wait_finger_down   0x0a/4  capture_image
//             0x0a/5  sensor_release         0x0b/0  bio_init
//             0x0b/1  begin_enrol            0x0b/2  enrol
//             0x0b/3  end_enrol              0x0b/4  identify
//             0x0b/8  get_finger_ids        0x0b/9  delete_template
//             0x0b/10 set_active_group      0x0c/1  get_build_info
//
//     The Android HAL arms finger-down detection and then waits on the
//     sensor IRQ. The Windows request path also waits on IRQ/cancel events.
//

#pragma once

#include "TzSecureChannel.h"

//
// FPC TA result codes seen in fingerprint.fpc.so (negative ints).
//
#define FPC_ERROR_NONE 0
#define FPC_ERROR_IO (-5)
#define FPC_ERROR_NOSPACE (-6)
#define FPC_ERROR_CANCELED (-7)
#define FPC_ERROR_BAD_PARAMS (-8)
#define FPC_ERROR_NOENTITY (-10)
#define FPC_ERROR_GENERIC (-14)

#define FPC_STATUS_ENROLL_PROGRESS 6
#define FPC_STATUS_ENROLL_LOW_COVERAGE 7
#define FPC_STATUS_ENROLL_TOO_SIMILAR 8
#define FPC_STATUS_ENROLL_LOW_QUALITY 9
#define FPC_STATUS_ENROLL_LOW_MOBILITY 10

//
// Command groups / subcommands (see header comment).
//
#define FPC_TEE_GROUP_SENSOR 0x0a
#define FPC_TEE_GROUP_BIO 0x0b
#define FPC_TEE_GROUP_TA_INFO 0x0c
#define FPC_TEE_GROUP_HW_AUTH 3

//
// Payload sizes follow the Android HAL shared-buffer sizing: the message
// buffer is 0x70 bytes of which 8 are the group/sub header.
//
#define FPC_TEE_MAX_PAYLOAD 0x68
#define FPC_TEE_MAX_DATABASE (16u * 1024u * 1024u)

class FpcTee
{
  public:
    FpcTee();

    HRESULT
    Attach(_In_opt_ TzSecureChannel *Channel);

    //
    // Core bring-up / teardown.
    //
    HRESULT
    SensorInit();
    HRESULT
    SensorRelease();
    HRESULT
    BioInit();
    HRESULT
    InitHardwareAuth();
    HRESULT
    AuthorizeEnrollment();
    HRESULT
    CheckStatus();

    //
    // Sensor queries / capture.
    //
    HRESULT
    GetSensorInfo(_Out_writes_bytes_(OutLen) PVOID Info, _In_ ULONG OutLen);
    HRESULT
    CaptureImage(_Out_opt_ INT32 *TaStatus);
    HRESULT
    ArmFingerDown();
    HRESULT
    ArmFingerUp();
    HRESULT
    QualifyFingerDown(_Out_ BOOLEAN *Present);
    HRESULT
    CheckFingerUp(_Out_ BOOLEAN *Released);
    HRESULT
    LoadEmptyDatabase();
    HRESULT
    ExportDatabase(_Outptr_result_bytebuffer_(*Bytes) UCHAR **Data, _Out_ ULONG *Bytes);
    HRESULT
    ImportDatabase(_In_reads_bytes_(Bytes) const UCHAR *Data, _In_ ULONG Bytes);
    HRESULT
    RetainTemplate(_In_ UINT32 FingerId);

    //
    // Enrollment / identification (match-on-device).
    //
    HRESULT
    BeginEnrol();
    HRESULT
    Enrol(_Out_opt_ INT32 *TaStatus, _Out_opt_ UINT32 *Remaining);
    HRESULT
    EndEnrol(_Out_opt_ UINT32 *TemplateId, _Out_opt_ UINT32 *FingerId);
    HRESULT
    Identify(_Out_opt_ INT32 *TaStatus, _Out_opt_ UINT32 *FingerId, _Out_opt_ UINT32 *TemplateId);

    BOOL
    IsAttached() const
    {
        return m_Channel != NULL;
    }

  private:
    HRESULT
    TransferDatabase(
        _In_ BOOLEAN Import,
        _Inout_updates_bytes_(Bytes) UCHAR *Data,
        _In_ ULONG Bytes
    );
    HRESULT
    Exchange(
        _In_ UINT32 Group,
        _In_ UINT32 Sub,
        _In_reads_bytes_opt_(InLen) const VOID *InPayload,
        _In_ ULONG InLen,
        _Out_writes_bytes_opt_(OutLen) VOID *OutPayload,
        _In_ ULONG OutLen,
        _Out_opt_ INT32 *TaStatus
    );

    TzSecureChannel *m_Channel;
};

//
// HAL fpc_tee_get_sensor_info reads two UINT16 values at shared+8/+10.
//
#pragma pack(push, 1)
typedef struct _FPC_SENSOR_INFO
{
    UINT16 Width;
    UINT16 Height;
} FPC_SENSOR_INFO, *PFPC_SENSOR_INFO;
#pragma pack(pop)
