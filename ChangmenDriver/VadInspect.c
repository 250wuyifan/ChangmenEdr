#include "VadInspect.h"
#include "EdrEvents.h"
#include "EventBuffer.h"
#include "Offsets.h"

// Not always declared depending on WDK headers / target version.
extern PVOID PsGetProcessSectionBaseAddress(_In_ PEPROCESS Process);
extern PVOID PsGetProcessPeb(_In_ PEPROCESS Process);

// Minimal PEB view: ImageBaseAddress offset is stable on Win10 x64.
typedef struct _CHANGMEN_PEB_MIN {
    UCHAR Reserved1[0x10];
    PVOID ImageBaseAddress;
} CHANGMEN_PEB_MIN, *PCHANGMEN_PEB_MIN;

enum {
    VAD_REASON_NONE = 0,
    VAD_REASON_BUILD_UNSUPPORTED = 1,
    VAD_REASON_PROCESS_BASE_MISSING = 2,
    VAD_REASON_PROCESS_IMAGE_TEMP_PATH = 3,
    VAD_REASON_DLL_LOAD_USER_WRITABLE = 4,
    VAD_REASON_NTDLL_NON_SYSTEM32 = 5,
    VAD_REASON_PEB_IMAGEBASE_MISMATCH = 6,
    VAD_REASON_VADTREE_IMAGEBASE_MISMATCH = 7,
};

static BOOLEAN g_vadInit = FALSE;
static BOOLEAN g_sentUnsupported = FALSE;
static volatile LONG g_lastThreadCheckedPid = 0;
static const ULONG kVadThreadDelayMs1 = 300;
static const ULONG kVadThreadDelayMs2 = 1200;
static volatile LONG g_vadStopping = 0;
static volatile LONG g_vadPendingWorkItems = 0;

// VAD tree walking guard
#define VAD_MAX_DEPTH 64

typedef struct _VAD_WALK_CTX {
    const CHANGMEN_OFFSETS_INFO* Oi;
    ULONG64 PebImageBase;
    HANDLE ProcessId;
    BOOLEAN Found;
    ULONG64 VadBase;
    ULONG64 VadEnd;
} VAD_WALK_CTX;

typedef struct _VAD_DELAY_CHECK_CTX {
    WORK_QUEUE_ITEM WorkItem;
    HANDLE ProcessId;
    ULONG DelayMs;
} VAD_DELAY_CHECK_CTX;

static ULONG64 GetVadStart(_In_ PUCHAR Node, _In_ const CHANGMEN_OFFSETS_INFO* Oi) {
    ULONG lo = *(ULONG*)(Node + Oi->MmvadShortStartVpnOffset);
    UCHAR hi = *(UCHAR*)(Node + Oi->MmvadShortStartVpnHighOffset);
    return (((ULONG64)hi << 32) | (ULONG64)lo) << PAGE_SHIFT;
}

static ULONG64 GetVadEnd(_In_ PUCHAR Node, _In_ const CHANGMEN_OFFSETS_INFO* Oi) {
    ULONG lo = *(ULONG*)(Node + Oi->MmvadShortEndVpnOffset);
    UCHAR hi = *(UCHAR*)(Node + Oi->MmvadShortEndVpnHighOffset);
    // EndingVpn is inclusive; +1 makes it exclusive end.
    return ((((ULONG64)hi << 32) | (ULONG64)lo) + 1ULL) << PAGE_SHIFT;
}

static VOID WalkVadTreeFindImageVad(_In_ PUCHAR Node, _In_ ULONG Depth, _Inout_ VAD_WALK_CTX* Ctx) {
    if (!Node || Depth > VAD_MAX_DEPTH || !Ctx || !Ctx->Oi) return;
    if (!MmIsAddressValid(Node)) return;

    // Left child: RTL_BALANCED_NODE.Left @ +0x000
    __try {
        PUCHAR left = *(PUCHAR*)(Node + 0x000);
        WalkVadTreeFindImageVad(left, Depth + 1, Ctx);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }

    // Current node check
    __try {
        const CHANGMEN_OFFSETS_INFO* Oi = Ctx->Oi;
        PUCHAR subsection = *(PUCHAR*)(Node + Oi->MmvadSubsectionOffset);
        if (subsection && MmIsAddressValid(subsection)) {
            ULONG64 vadBase = GetVadStart(Node, Oi);
            if (!Ctx->Found) {
                // Heuristic: pick the first user-mode mapped range as candidate image VAD.
                if (vadBase >= 0x10000 && vadBase < 0x7FFFFFFFFFFFULL) {
                    Ctx->Found = TRUE;
                    Ctx->VadBase = vadBase;
                    Ctx->VadEnd = GetVadEnd(Node, Oi);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }

    // Right child: RTL_BALANCED_NODE.Right @ +0x008
    __try {
        PUCHAR right = *(PUCHAR*)(Node + 0x008);
        WalkVadTreeFindImageVad(right, Depth + 1, Ctx);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static BOOLEAN VadTreeOffsetsAvailable(_In_opt_ const CHANGMEN_OFFSETS_INFO* oi) {
    if (!oi) return FALSE;
    return (oi->EprocessVadRootOffset != 0 &&
            oi->MmvadSubsectionOffset != 0 &&
            oi->MmvadShortStartVpnOffset != 0 &&
            oi->MmvadShortEndVpnOffset != 0 &&
            oi->MmvadShortStartVpnHighOffset != 0 &&
            oi->MmvadShortEndVpnHighOffset != 0);
}

static BOOLEAN UniContainsI(_In_ PCUNICODE_STRING s, _In_ PCWSTR needle) {
    if (!s || !s->Buffer || s->Length == 0 || !needle) {
        return FALSE;
    }
    UNICODE_STRING pat;
    RtlInitUnicodeString(&pat, needle);
    return FsRtlIsNameInExpression(&pat, (PUNICODE_STRING)s, TRUE, NULL) ? TRUE : FALSE;
}

static VOID CopyUnicodeToFixed(_In_opt_ PCUNICODE_STRING src, _Out_writes_(dstCount) WCHAR* dst, _In_ ULONG dstCount, _Out_ PULONG outChars) {
    *outChars = 0;
    if (!src || !src->Buffer || src->Length == 0 || dstCount == 0) {
        return;
    }
    ULONG n = src->Length / sizeof(WCHAR);
    if (n > dstCount) n = dstCount;
    RtlCopyMemory(dst, src->Buffer, n * sizeof(WCHAR));
    *outChars = n;
}

static VOID PushVadEvent(
    _In_ HANDLE processId,
    _In_ ULONG reasonCode,
    _In_ ULONG action,
    _In_ ULONG flags,
    _In_ ULONG64 expectedBase,
    _In_ ULONG64 vadStart,
    _In_ ULONG64 vadEnd,
    _In_opt_ PCUNICODE_STRING modulePath) {
    EDR_VAD_TELEMETRY tel;
    RtlZeroMemory(&tel, sizeof(tel));
    tel.Source = 6; // VAD
    tel.Action = action;
    tel.ProcessId = (ULONG64)(ULONG_PTR)processId;
    tel.RelatedId = 0;
    tel.CreatorProcessId = 0;
    tel.Flags = flags;
    tel.ReasonCode = reasonCode;
    {
        const CHANGMEN_OFFSETS_INFO* oi = GetOffsetsForCurrentBuild();
        tel.BuildNumber = oi ? oi->BuildNumber : 0;
    }
    tel.ExpectedBase = expectedBase;
    tel.VadStart = vadStart;
    tel.VadEnd = vadEnd;
    CopyUnicodeToFixed(modulePath, tel.ModulePath, RTL_NUMBER_OF(tel.ModulePath), &tel.ModulePathChars);
    PushEvent(&tel, sizeof(tel));
}

static VOID RunVadIntegrityChecksForProcess(
    _In_ PEPROCESS process,
    _In_ HANDLE processId,
    _In_ ULONG action,
    _In_opt_ PCUNICODE_STRING modulePath) {
    const CHANGMEN_OFFSETS_INFO* oi = GetOffsetsForCurrentBuild();
    ULONG64 base = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(process);
    PCHANGMEN_PEB_MIN peb = (PCHANGMEN_PEB_MIN)PsGetProcessPeb(process);
    ULONG64 pebBase = 0;
    if (peb && MmIsAddressValid(peb) && MmIsAddressValid(&peb->ImageBaseAddress)) {
        pebBase = (ULONG64)(ULONG_PTR)peb->ImageBaseAddress;
    }

    if (oi && VadTreeOffsetsAvailable(oi) && pebBase != 0) {
        PUCHAR eproc = (PUCHAR)process;
        PUCHAR vadTree = eproc + oi->EprocessVadRootOffset;
        PUCHAR root = NULL;
        if (vadTree && MmIsAddressValid(vadTree)) {
            root = *(PUCHAR*)vadTree;
        }
        if (root == NULL) {
            DbgPrint("[CHANGMEN][VAD] root is null build=%lu vadRootOff=0x%lx pid=%llu\n",
                     oi->BuildNumber, oi->EprocessVadRootOffset, (ULONG64)(ULONG_PTR)processId);
        }
        if (root && MmIsAddressValid(root)) {
            VAD_WALK_CTX ctx;
            RtlZeroMemory(&ctx, sizeof(ctx));
            ctx.Oi = oi;
            ctx.PebImageBase = pebBase;
            ctx.ProcessId = processId;
            WalkVadTreeFindImageVad(root, 0, &ctx);
            if (ctx.Found && ctx.VadBase != 0 && ctx.VadBase != pebBase) {
                PushVadEvent(processId, VAD_REASON_VADTREE_IMAGEBASE_MISMATCH, action, 1, pebBase, ctx.VadBase, ctx.VadEnd, modulePath);
            }
        }
    }

    if (base != 0 && pebBase != 0 && base != pebBase) {
        PushVadEvent(processId, VAD_REASON_PEB_IMAGEBASE_MISMATCH, action, 1, pebBase, base, base, modulePath);
    }
}

static VOID VadDelayedThreadCheckWorker(_In_ PVOID parameter) {
    VAD_DELAY_CHECK_CTX* ctx = (VAD_DELAY_CHECK_CTX*)parameter;
    if (ctx == NULL) {
        return;
    }

    LARGE_INTEGER delay;
    delay.QuadPart = -((LONGLONG)ctx->DelayMs * 10000LL);
    (VOID)KeDelayExecutionThread(KernelMode, FALSE, &delay);

    if (g_vadInit && VadInspectIsSupported() && InterlockedCompareExchange(&g_vadStopping, 0, 0) == 0) {
        PEPROCESS process = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(ctx->ProcessId, &process)) && process != NULL) {
            __try {
                RunVadIntegrityChecksForProcess(process, ctx->ProcessId, 4, NULL);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
            ObDereferenceObject(process);
        }
    }

    ExFreePoolWithTag(ctx, 'dVaC');
    InterlockedDecrement(&g_vadPendingWorkItems);
}

NTSTATUS InitVadInspect() {
    g_vadInit = TRUE;
    g_sentUnsupported = FALSE;
    g_vadStopping = 0;
    g_vadPendingWorkItems = 0;
    DbgPrint("[CHANGMEN][VAD] init supported=%d\n", IsVadInspectSupportedForCurrentBuild() ? 1 : 0);
    return STATUS_SUCCESS;
}

VOID UninitVadInspect() {
    InterlockedExchange(&g_vadStopping, 1);

    // Wait for queued delayed work items to drain before driver unload.
    for (int i = 0; i < 400; ++i) { // up to ~4s
        if (InterlockedCompareExchange(&g_vadPendingWorkItems, 0, 0) <= 0) {
            break;
        }
        LARGE_INTEGER delay;
        delay.QuadPart = -10 * 1000 * 10; // 10ms
        (VOID)KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }

    g_vadInit = FALSE;
    g_sentUnsupported = FALSE;
    g_lastThreadCheckedPid = 0;
    g_vadStopping = 0;
    g_vadPendingWorkItems = 0;
}

BOOLEAN VadInspectIsSupported() {
    return g_vadInit && IsVadInspectSupportedForCurrentBuild();
}

VOID VadInspectOnProcessCreate(
    _In_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_ PPS_CREATE_NOTIFY_INFO CreateInfo) {
    if (!g_vadInit || !CreateInfo) return;
    if (!VadInspectIsSupported()) {
        if (!g_sentUnsupported) {
            g_sentUnsupported = TRUE;
            PushVadEvent(ProcessId, VAD_REASON_BUILD_UNSUPPORTED, 1, 0, 0, 0, 0, NULL);
        }
        return;
    }

    ULONG64 base = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(Process);
    if (base == 0) {
        PushVadEvent(ProcessId, VAD_REASON_PROCESS_BASE_MISSING, 1, 0, 0, 0, 0, CreateInfo->ImageFileName);
        return;
    }

    __try {
        RunVadIntegrityChecksForProcess(Process, ProcessId, 1, CreateInfo->ImageFileName);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // keep stable
    }

    if (CreateInfo->ImageFileName && CreateInfo->ImageFileName->Buffer) {
        if (UniContainsI(CreateInfo->ImageFileName, L"*\\AppData\\Local\\Temp\\*") ||
            UniContainsI(CreateInfo->ImageFileName, L"*\\Windows\\Temp\\*")) {
            PushVadEvent(ProcessId, VAD_REASON_PROCESS_IMAGE_TEMP_PATH, 1, 1, base, base, base, CreateInfo->ImageFileName);
        }
    }
}

VOID VadInspectOnImageLoad(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_opt_ PIMAGE_INFO ImageInfo) {
    if (!g_vadInit || !FullImageName || !FullImageName->Buffer) return;
    if (!VadInspectIsSupported()) {
        if (!g_sentUnsupported) {
            g_sentUnsupported = TRUE;
            PushVadEvent(ProcessId, VAD_REASON_BUILD_UNSUPPORTED, 2, 0, 0, 0, 0, FullImageName);
        }
        return;
    }

    ULONG64 base = 0;
    ULONG64 end = 0;
    if (ImageInfo) {
        base = (ULONG64)(ULONG_PTR)ImageInfo->ImageBase;
        end = base + (ULONG64)ImageInfo->ImageSize;
    }

    if (UniContainsI(FullImageName, L"*\\*.dll") &&
        (UniContainsI(FullImageName, L"*\\Users\\*") ||
         UniContainsI(FullImageName, L"*\\ProgramData\\*") ||
         UniContainsI(FullImageName, L"*\\Temp\\*"))) {
        PushVadEvent(ProcessId, VAD_REASON_DLL_LOAD_USER_WRITABLE, 2, 1, base, base, end, FullImageName);
    }

    if (UniContainsI(FullImageName, L"*\\ntdll.dll") &&
        !UniContainsI(FullImageName, L"*\\System32\\ntdll.dll")) {
        PushVadEvent(ProcessId, VAD_REASON_NTDLL_NON_SYSTEM32, 2, 1, base, base, end, FullImageName);
    }
}

VOID VadInspectOnThreadCreate(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId) {
    UNREFERENCED_PARAMETER(ThreadId);
    if (!g_vadInit) return;
    if (!VadInspectIsSupported()) {
        if (!g_sentUnsupported) {
            g_sentUnsupported = TRUE;
            PushVadEvent(ProcessId, VAD_REASON_BUILD_UNSUPPORTED, 3, 0, 0, 0, 0, NULL);
        }
        return;
    }

    // Reduce noise: avoid repeatedly checking the same PID on rapid thread bursts.
    LONG pid32 = (LONG)(ULONG_PTR)ProcessId;
    LONG prev = InterlockedExchange(&g_lastThreadCheckedPid, pid32);
    if (prev == pid32) {
        return;
    }

    PEPROCESS process = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &process)) || process == NULL) {
        return;
    }

    __try {
        RunVadIntegrityChecksForProcess(process, ProcessId, 3, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}

    ObDereferenceObject(process);

    {
        VAD_DELAY_CHECK_CTX* ctx1 = (VAD_DELAY_CHECK_CTX*)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(VAD_DELAY_CHECK_CTX), 'dVaC');
        if (ctx1) {
            InterlockedIncrement(&g_vadPendingWorkItems);
            RtlZeroMemory(ctx1, sizeof(*ctx1));
            ctx1->ProcessId = ProcessId;
            ctx1->DelayMs = kVadThreadDelayMs1;
            ExInitializeWorkItem(&ctx1->WorkItem, VadDelayedThreadCheckWorker, ctx1);
            ExQueueWorkItem(&ctx1->WorkItem, DelayedWorkQueue);
        }
        VAD_DELAY_CHECK_CTX* ctx2 = (VAD_DELAY_CHECK_CTX*)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(VAD_DELAY_CHECK_CTX), 'dVaC');
        if (ctx2) {
            InterlockedIncrement(&g_vadPendingWorkItems);
            RtlZeroMemory(ctx2, sizeof(*ctx2));
            ctx2->ProcessId = ProcessId;
            ctx2->DelayMs = kVadThreadDelayMs2;
            ExInitializeWorkItem(&ctx2->WorkItem, VadDelayedThreadCheckWorker, ctx2);
            ExQueueWorkItem(&ctx2->WorkItem, DelayedWorkQueue);
        }
    }
}

