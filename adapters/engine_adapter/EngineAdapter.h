/*++
 
    THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
    ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO
    THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
    PARTICULAR PURPOSE.

    Copyright (c) Microsoft Corporation. All rights reserved

Module Name:

    EngineAdapter.h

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
#pragma once

#include "winbio_adapter.h"

///////////////////////////////////////////////////////////////////////////////
//
// The WINIBIO_ENGINE_CONTEXT structure is privately-defined by each
// Engine Adapter. Its purpose is to maintain any information that
// should persist across Engine Adapter API calls. 
//
// The Adapter allocates and initializes one of these structures in its
// 'Attach' routine and saves its address in the Pipeline->EngineContext 
// field.
//
// The Engine Adapter's 'Detach' routine cleans up and deallocates the
// structure and sets the PipelineContext->EngineContext field to NULL.
//
///////////////////////////////////////////////////////////////////////////////
typedef struct _WINIBIO_ENGINE_CONTEXT {

    //
    // WinFPC runs the matcher inside the trustlet, so the engine
    // adapter only tracks the collection state: how many presses the
    // trustlet still wants, which print is being enrolled, and the
    // identifiers handed back when a collection is committed or a
    // frame matches an enrolled print.
    //

    BOOLEAN EnrollmentActive;
    WINBIO_BIOMETRIC_SUBTYPE SubFactor;
    DWORD Remaining;
    DWORD TemplateId;
    DWORD FingerId;
    BOOLEAN SampleReady;
    BFP_CAPTURE_TOKEN CaptureToken;
    PUCHAR EnrollmentBlob;
    ULONG EnrollmentBlobBytes;
    BOOLEAN DuplicateChecked;

    PVOID Reserved1;
    PVOID Reserved2;

} WINIBIO_ENGINE_CONTEXT, *PWINIBIO_ENGINE_CONTEXT;

