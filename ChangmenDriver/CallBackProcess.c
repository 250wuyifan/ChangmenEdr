#include "CallBackProcess.h"
#include "EdrEvents.h"
#include "EventBuffer.h"
#include "VadInspect.h"
#include "SyscallTrace.h"

VOID EdrCreateProcessNotifyRoutineEx(
    _In_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    if (CreateInfo != NULL) {
        EDR_PROCESS_CREATE_TELEMETRY tel;
        RtlZeroMemory(&tel, sizeof(tel));
        tel.Source = 1; /* process */
        tel.Action = 1; /* create */
        tel.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
        tel.RelatedId = (ULONG64)(ULONG_PTR)CreateInfo->ParentProcessId;
        tel.CreatorProcessId = (ULONG64)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueProcess;
        if (CreateInfo->ImageFileName != NULL && CreateInfo->ImageFileName->Buffer != NULL &&
            CreateInfo->ImageFileName->Length > 0 &&
            (CreateInfo->ImageFileName->Length & (sizeof(WCHAR) - 1)) == 0) {
            ULONG maxChars = sizeof(tel.ImagePath) / sizeof(WCHAR);
            ULONG nChars = CreateInfo->ImageFileName->Length / sizeof(WCHAR);
            if (nChars > maxChars) {
                nChars = maxChars;
            }
            RtlCopyMemory(
                tel.ImagePath,
                CreateInfo->ImageFileName->Buffer,
                nChars * sizeof(WCHAR));
            tel.ImagePathChars = nChars;
            tel.Flags |= 1;
        }
        if (CreateInfo->CommandLine != NULL && CreateInfo->CommandLine->Buffer != NULL &&
            CreateInfo->CommandLine->Length > 0 &&
            (CreateInfo->CommandLine->Length & (sizeof(WCHAR) - 1)) == 0) {
            ULONG maxChars = sizeof(tel.CommandLine) / sizeof(WCHAR);
            ULONG nChars = CreateInfo->CommandLine->Length / sizeof(WCHAR);
            if (nChars > maxChars) {
                nChars = maxChars;
            }
            RtlCopyMemory(
                tel.CommandLine,
                CreateInfo->CommandLine->Buffer,
                nChars * sizeof(WCHAR));
            tel.CommandLineChars = nChars;
            tel.Flags |= 2;
        }
        PushEvent(&tel, sizeof(tel));
        VadInspectOnProcessCreate(Process, ProcessId, CreateInfo);
        SyscallTraceOnProcessCreate(ProcessId);
        DbgPrint(
            "[CHANGMEN][PROC][ZH] create: ppid=%llu pid=%llu creatorPid=%llu pathChars=%lu cmdChars=%lu\n",
            tel.RelatedId,
            tel.ProcessId,
            tel.CreatorProcessId,
            tel.ImagePathChars,
            tel.CommandLineChars);
    } else {
        EDR_SIMPLE_EVENT evt;
        RtlZeroMemory(&evt, sizeof(evt));
        evt.Source = 1; /* process */
        evt.Action = 2; /* exit */
        evt.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
        evt.RelatedId = 0;
        evt.CreatorProcessId = 0;
        PushEvent(&evt, sizeof(evt));
        DbgPrint("[CHANGMEN][PROC][ZH] exit: pid=%llu\n", evt.ProcessId);
    }
}

NTSTATUS RegisterProcessNotifyRoutine()
{
    return PsSetCreateProcessNotifyRoutineEx(EdrCreateProcessNotifyRoutineEx, FALSE);
}

NTSTATUS UnregisterProcessNotifyRoutine()
{
    return PsSetCreateProcessNotifyRoutineEx(EdrCreateProcessNotifyRoutineEx, TRUE);
}
