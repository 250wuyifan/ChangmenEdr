#ifndef CHANGMEN_VAD_INSPECT_H
#define CHANGMEN_VAD_INSPECT_H

#include "DriverHeader.h"

NTSTATUS InitVadInspect();
VOID UninitVadInspect();
BOOLEAN VadInspectIsSupported();

VOID VadInspectOnProcessCreate(
    _In_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_ PPS_CREATE_NOTIFY_INFO CreateInfo);

VOID VadInspectOnImageLoad(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_opt_ PIMAGE_INFO ImageInfo);

VOID VadInspectOnThreadCreate(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId);

#endif

