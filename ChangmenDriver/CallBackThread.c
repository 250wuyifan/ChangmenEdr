#include "CallBackThread.h"
#include "EdrEvents.h"
#include "EventBuffer.h"
#include "VadInspect.h"
#include "SyscallTrace.h"

static BOOLEAN IsTrustedNoiseProcessPath(_In_ PCUNICODE_STRING imagePath) {
    if (imagePath == NULL || imagePath->Buffer == NULL || imagePath->Length == 0) {
        return FALSE;
    }

    // We only drop known noisy system binaries from trusted system paths.
    // This avoids missing malware that only renames itself but runs outside system dirs.
    static const UNICODE_STRING kNoisePatterns[] = {
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\svchost.exe"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\conhost.exe"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\RuntimeBroker.exe"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\taskhostw.exe"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\dllhost.exe"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\svchost.exe"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\conhost.exe"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\RuntimeBroker.exe"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\taskhostw.exe"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\dllhost.exe"),
    };

    for (ULONG i = 0; i < RTL_NUMBER_OF(kNoisePatterns); ++i) {
        if (FsRtlIsNameInExpression((PUNICODE_STRING)&kNoisePatterns[i], (PUNICODE_STRING)imagePath, TRUE, NULL)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN ShouldDropThreadNoise(_In_ HANDLE processId) {
    // System process is pure noise for this sensor.
    if (processId == (HANDLE)4 || processId == 0) {
        return TRUE;
    }

    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId(processId, &process);
    if (!NT_SUCCESS(status) || process == NULL) {
        return FALSE;
    }

    PUNICODE_STRING imagePath = NULL;
    status = SeLocateProcessImageName(process, &imagePath);
    ObDereferenceObject(process);
    if (!NT_SUCCESS(status) || imagePath == NULL) {
        return FALSE;
    }

    BOOLEAN drop = IsTrustedNoiseProcessPath(imagePath);
    ExFreePool(imagePath);
    return drop;
}

VOID EdrCreateThreadNotifyRoutine(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId,
    _In_ BOOLEAN Create
) {
    if (ShouldDropThreadNoise(ProcessId)) {
        return;
    }

    EDR_SIMPLE_EVENT evt;
    RtlZeroMemory(&evt, sizeof(evt));
    evt.Source = 2; /* thread */
    evt.Action = Create ? 1 : 2;
    evt.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
    evt.RelatedId = (ULONG64)(ULONG_PTR)ThreadId;
    // Heuristic: at thread CREATE, callback runs in the creating thread context,
    // so PsGetCurrentProcessId() approximates the creator process.
    evt.CreatorProcessId = Create ? (ULONG64)(ULONG_PTR)PsGetCurrentProcessId() : 0;
    PushEvent(&evt, sizeof(evt));
    if (Create) {
        // Align with BEOTM path: enable alt-syscall on current process/thread at thread creation.
        SyscallTraceOnProcessCreate(PsGetCurrentProcessId());
        SyscallTraceOnThreadCreate(PsGetCurrentThread());
        VadInspectOnThreadCreate(ProcessId, ThreadId);
    } else {
        SyscallTraceOnThreadExit(PsGetCurrentThread());
    }
    
    if (Create) {
        DbgPrint(
            "[CHANGMEN][THRD][ZH] create: tid=%llu pid=%llu\n",
            ThreadId,
            ProcessId
        );
    }
    else {
        DbgPrint(
            "[CHANGMEN][THRD][ZH] exit: tid=%llu pid=%llu\n",
            ThreadId,
            ProcessId
        );
    }

}

NTSTATUS RegisterThreadNotifyRoutine() {

    return PsSetCreateThreadNotifyRoutine(EdrCreateThreadNotifyRoutine);

}

NTSTATUS UnregisterThreadNotifyRoutine() {

    return PsRemoveCreateThreadNotifyRoutine(EdrCreateThreadNotifyRoutine);

}