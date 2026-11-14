/*++

    Copyright (c) 2026 WinFPC contributors.

Module Name:

    Internal.h

Abstract:

    Common includes, WPP tracing and string definitions for the WinFPC
    WBDI driver chassis (UMDF 2.x).

Environment:

    Windows User-Mode Driver Framework 2.x

--*/

#pragma once

//
// Base headers first: the WDF user-mode headers build on the Win32
// type surface, and the UMDF_DRIVER marker selects the user-mode side
// of the shared WDF API set.
//

#include <windows.h>

#ifndef UMDF_DRIVER
#define UMDF_DRIVER 2
#endif

//
// UMDF 2.x object model.
//

#include <wdf.h>

//
// Use specstrings for in/out annotation of function parameters.
//

#include "specstrings.h"

//
// Get limits on common data types (ULONG_MAX for example)
//

#include "limits.h"

//
// GUID include
//

#include <initguid.h>

//
// Windows IOCTL definitions.
//

#include "winioctl.h"

//
// WinBio includes
//

#include "winbio_types.h"
#include "winbio_err.h"
#include "winbio_ioctl.h"

//
// WinFPC vendor command channel (shared with the engine adapter).
//

#include "inc\FpcVendor.h"

//
// Define the tracing flags.
//
// Tracing GUID defined in WinFpcDriver.ctl - 864936A6-DB79-451e-B764-E720D61A9361
//

#define WPP_CONTROL_GUIDS                                                   \
    WPP_DEFINE_CONTROL_GUID(                                                \
        WinFpcDriverTraceGuid, (864936A6,DB79,451e,B764,E720D61A9361),     \
                                                                            \
        WPP_DEFINE_BIT(MYDRIVER_ALL_INFO)                                   \
        WPP_DEFINE_BIT(BIOMETRIC_TRACE_DRIVER)                              \
        WPP_DEFINE_BIT(BIOMETRIC_TRACE_DEVICE)                              \
        WPP_DEFINE_BIT(BIOMETRIC_TRACE_QUEUE)                               \
        )                              \

#define WPP_FLAG_LEVEL_LOGGER(flag, level)                                  \
    WPP_LEVEL_LOGGER(flag)

#define WPP_FLAG_LEVEL_ENABLED(flag, level)                                 \
    (WPP_LEVEL_ENABLED(flag) &&                                             \
     WPP_CONTROL(WPP_BIT_ ## flag).Level >= level)

#define WPP_LEVEL_FLAGS_LOGGER(lvl,flags) \
           WPP_LEVEL_LOGGER(flags)

#define WPP_LEVEL_FLAGS_ENABLED(lvl, flags) \
           (WPP_LEVEL_ENABLED(flags) && WPP_CONTROL(WPP_BIT_ ## flags).Level >= lvl)

//
// This build does not run the WPP trace task (the WDK user-mode targets
// chain is not wired up on this machine), so tracing compiles to a
// no-op. Call sites keep the WPP shape for the day tracing is enabled.
//

#undef TraceEvents
#define TraceEvents(level, flag, ...)

//
// WPP tracing fixes for UMDF.
//

#define WPP_TRACE_LEVEL_NONE          0
#define WPP_TRACE_LEVEL_FATAL         1
#define WPP_TRACE_LEVEL_ERROR         2
#define WPP_TRACE_LEVEL_WARNING       3
#define WPP_TRACE_LEVEL_INFORMATION   4
#define WPP_TRACE_LEVEL_VERBOSE       5
#define WPP_TRACE_LEVEL_RESERVED6     6
#define WPP_TRACE_LEVEL_RESERVED7     7
#define WPP_TRACE_LEVEL_RESERVED8     8
#define WPP_TRACE_LEVEL_RESERVED9     9

#define MYDRIVER_TRACING_ID      L"WinFPC\\UMDF\\FPC1020 V1.0"

//
// Device identification strings reported through WBDI attributes.
//

#define SAMPLE_MANUFACTURER_NAME L"Fingerprint Cards AB"
#define SAMPLE_MODEL_NAME L"FPC1020"
#define SAMPLE_SERIAL_NUMBER L"000-000-000"

VOID FpcTraceStatus(_In_z_ PCSTR Stage, _In_ LONG Result, _In_ ULONG Detail = 0);

//
// WPP startup/teardown are no-ops in this build (see TraceEvents note).
//

#ifndef WPP_INIT_TRACING
#define WPP_INIT_TRACING(DriverObject, RegistryPath)
#endif

#ifndef WPP_CLEANUP
#define WPP_CLEANUP(DriverObject)
#endif

//
// FILE_DEVICE_SECURE_OPEN (0x100) is not exposed to user-mode headers;
// WBDI devices set it through WdfDeviceInitSetCharacteristics.
//

#ifndef FILE_DEVICE_SECURE_OPEN
#define FILE_DEVICE_SECURE_OPEN 0x00000100
#endif
