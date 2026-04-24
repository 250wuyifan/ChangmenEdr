#ifndef CALLBACK_PROCESS_H
#define CALLBACK_PROCESS_H

#include "DriverHeader.h"

VOID EdrCreateProcessNotifyRoutineEx(_In_ PEPROCESS Process, _In_ HANDLE ProcessId, _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);

NTSTATUS RegisterProcessNotifyRoutine();

NTSTATUS UnregisterProcessNotifyRoutine();

#endif