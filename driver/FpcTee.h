//
// Copyright (c) 2026 WinFPC contributors.
//
// Module Name:
//
//     FpcTee.h
//
// Abstract:
//
//     Command layer for the FPC fingerpr trustlet, as reverse engineered
//     from the Xiaomi haydn fingerprint.fpc.so HIDL HAL:
//
//       * Messages travel through a shared buffer laid out as
//             [u32 group][u32 sub][payload...]
//         with the TA result code as the first u32 of the response
//         payload (FPC_ERROR_* namespace).
//       * Group/sub pairs used here:
//             0x06/2  get_sensor_info        0x0a/0  sensor_init
//             0x0a/3  arm wait_finger_down   0x0a/4  capture_image
//             0x0a/5  sensor_release         0x0b/0  bio_init
//             0x0b/1  begin_enrol            0x0b/2  enrol
//             0x0b/3  end_enrol              0x0b/4  identify
//             0x0b/8  get_finger_ids        0x0b/9  delete_template
//             0x0b/10 set_active_group      0x0c/1  get_build_info
//
//     The Android HAL arms finger-down detection in the TA and then blocks
//     on the sensor IRQ; on Windows the capture path lets the TA block
//     inside the synchronous SCM send instead, so arm/capture collapse
//     into one CaptureImage call.
//

#pragma once

#include "TzSecureChannel.h"

//
// FPC TA result codes seen in fingerprint.fpc.so (negative ints).
//
#define FPC_ERROR_NONE             0
#define FPC_ERROR_IO             (-5)
#define FPC_ERROR_NOSPACE        (-6)
#define FPC_ERROR_CANCELED       (-7)
#define FPC_ERROR_BAD_PARAMS     (-8)
#define FPC_ERROR_NOENTITY       (-10)
#define FPC_ERROR_GENERIC        (-14)

//
// Command groups / subcommands (see header comment).
//
#define FPC_TEE_GROUP_DEBUG_INFO   0x06
#define FPC_TEE_GROUP_SENSOR       0x0a
#define FPC_TEE_GROUP_BIO          0x0b
#define FPC_TEE_GROUP_TA_INFO      0x0c

//
// Payload sizes follow the Android HAL shared-buffer sizing: the message
// buffer is 0x70 bytes of which 8 are the group/sub header.
//
#define FPC_TEE_MAX_PAYLOAD        0x68

class FpcTee
{
public:
    FpcTee();

    HRESULT Attach(_In_ TzSecureChannel *Channel, _In_ UINT32 Session);

    //
    // Session the protocol layer currently rides on (0 when detached).
    //
    UINT32 SessionId() const { return m_Session; }

    //
    // Core bring-up / teardown.
    //
    HRESULT SensorInit();
    HRESULT SensorRelease();
    HRESULT BioInit();

    //
    // Sensor queries / capture.
    //
    HRESULT GetSensorInfo(_Out_writes_bytes_(OutLen) PVOID Info, _In_ ULONG OutLen);
    HRESULT CaptureImage(_Out_opt_ INT32 *TaStatus);

    //
    // Enrollment / identification (match-on-device).
    //
    HRESULT BeginEnrol();
    HRESULT Enrol(_Out_opt_ INT32 *TaStatus, _Out_opt_ UINT32 *Remaining);
    HRESULT EndEnrol(_Out_opt_ UINT32 *TemplateId);
    HRESULT Identify(_Out_opt_ INT32 *TaStatus, _Out_opt_ UINT32 *FingerId);

    BOOL IsAttached() const { return m_Channel != NULL; }

private:
    HRESULT Exchange(
        _In_ UINT32 Group,
        _In_ UINT32 Sub,
        _In_reads_bytes_opt_(InLen) const VOID *InPayload, _In_ ULONG InLen,
        _Out_writes_bytes_opt_(OutLen) VOID *OutPayload, _In_ ULONG OutLen,
        _Out_opt_ INT32 *TaStatus);

    TzSecureChannel *m_Channel;
    UINT32 m_Session;
};

//
// Sensor info block returned by 0x06/2 (layout per fpc_tac shared buffer:
// widths/heights in pixels, plus sensor identifier).
//
#pragma pack(push, 1)
typedef struct _FPC_SENSOR_INFO {
    UINT32 Width;
    UINT32 Height;
    UINT32 Reserved[6];
    CHAR   SensorName[16];
} FPC_SENSOR_INFO, *PFPC_SENSOR_INFO;
#pragma pack(pop)
