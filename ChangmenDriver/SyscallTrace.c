#include "SyscallTrace.h"
#include "EdrEvents.h"
#include "EventBuffer.h"

typedef struct _CHANGMEN_MEMORY_SECTION_NAME {
    UNICODE_STRING SectionFileName;
    WCHAR NameBuffer[1];
} CHANGMEN_MEMORY_SECTION_NAME, *PCHANGMEN_MEMORY_SECTION_NAME;

typedef NTSTATUS(*PFN_PS_REGISTER_ALT_SYSCALL)(_In_ PVOID Handler, _In_ ULONG Index);
typedef NTSTATUS(*PFN_ZW_SET_INFORMATION_PROCESS)(_In_ HANDLE ProcessHandle, _In_ ULONG ProcessInformationClass, _In_reads_bytes_(ProcessInformationLength) PVOID ProcessInformation, _In_ ULONG ProcessInformationLength);
extern POBJECT_TYPE* PsProcessType;
extern POBJECT_TYPE* PsThreadType;
extern UCHAR* PsGetProcessImageFileName(_In_ PEPROCESS Process);

#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif

static PFN_PS_REGISTER_ALT_SYSCALL g_psRegisterAlt = NULL;
static PFN_ZW_SET_INFORMATION_PROCESS g_zwSetInfoProc = NULL;
static volatile LONG g_enabled = 0;
static volatile LONG g_registered = 0;
static volatile PVOID* g_altHandlersBase = NULL; // points to PsAltSystemCallHandlers array
static const ULONG kProcessAltSystemCallInformation = 0x64;
static const ULONG kSysNtAllocateVirtualMemory = 0x18;
static const ULONG kSysNtWriteVirtualMemory = 0x3A;
static const ULONG kSysNtProtectVirtualMemory = 0x50;
static const ULONG kSysNtReadVirtualMemoryA = 0x3F;
static const ULONG kSysNtReadVirtualMemoryB = 0x54;
static const ULONG kSysNtQueueApcThread = 0x45;
static ULONG g_sysNtQueueApcThreadExId = 0;
static ULONG g_sysNtSetContextThreadId = 0;

// Syscall telemetry flags (EDR_SYSCALL_TELEMETRY.Flags)
#define SYSCALL_FLAG_SOURCE_ANOMALY   0x00000001u
#define SYSCALL_FLAG_REMOTE_HANDLE    0x00000002u
#define SYSCALL_FLAG_RWX_ALLOC        0x00000004u
#define SYSCALL_FLAG_EXEC_PROTECT     0x00000008u
#define SYSCALL_FLAG_TARGET_IS_LSASS  0x00000010u
#define SYSCALL_FLAG_APC_QUEUE        0x00000020u
#define SYSCALL_FLAG_SET_CONTEXT      0x00000040u
#define SYSCALL_FLAG_STACK_RET_ANOMALY 0x00000080u
#define SYSCALL_FLAG_CET_RET_GADGET    0x00000100u
#define SYSCALL_FLAG_LARGE_WRITE       0x00000200u

static ULONGLONG LeakPspAltSystemCallHandlers(_In_ ULONGLONG regApi) {
    if (regApi == 0) {
        return 0;
    }
    for (int i = 0; i < 0x100; ++i) {
        __try {
            UCHAR* p = (UCHAR*)(ULONG_PTR)(regApi + (ULONGLONG)(i * 2));
            if (!MmIsAddressValid(p) || !MmIsAddressValid(p + 6)) {
                continue;
            }
            // Signature used by BEOTM: 4C 8D 35 xx xx xx xx
            if (p[0] == 0x4C && p[1] == 0x8D && p[2] == 0x35) {
                LONG rel = *(LONG*)(p + 3);
                return (ULONGLONG)(ULONG_PTR)(p + 7 + rel);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return 0;
        }
    }
    return 0;
}

static ULONG QueryNtBuildNumber() {
    ULONG major = 0, minor = 0, build = 0;
    PsGetVersion(&major, &minor, &build, NULL);
    UNREFERENCED_PARAMETER(major);
    UNREFERENCED_PARAMETER(minor);
    return build;
}

static VOID InitSyscallIdsByBuild() {
    const ULONG build = QueryNtBuildNumber();
    // Defaults for Win10 19041-19043.
    g_sysNtQueueApcThreadExId = 0x165;
    g_sysNtSetContextThreadId = 0x18B;
    if (build == 18362 || build == 18363) {
        g_sysNtQueueApcThreadExId = 0x15F;
        g_sysNtSetContextThreadId = 0x185;
    } else if (build >= 19044 && build <= 19045) {
        g_sysNtQueueApcThreadExId = 0x166;
        g_sysNtSetContextThreadId = 0x18D;
    }
    DbgPrint("[CHANGMEN][SYSCALL] build=%lu ids: NtQueueApcThreadEx=0x%lx NtSetContextThread=0x%lx\n",
             build,
             g_sysNtQueueApcThreadExId,
             g_sysNtSetContextThreadId);
}

static VOID SetThreadAltSyscallBit(_In_opt_ PETHREAD Thread, _In_ BOOLEAN Enable) {
    if (Thread == NULL) {
        Thread = PsGetCurrentThread();
    }
    if (Thread == NULL) {
        return;
    }

    /*
     * BEOTM V3 notes align with KTHREAD+0x3 header byte carrying AltSyscall bit (0x20).
     * We update only that bit and keep other flags untouched.
     */
    volatile UCHAR* debugActive = (volatile UCHAR*)((PUCHAR)Thread + 0x3);
    UCHAR cur = *debugActive;
    if (Enable) {
        *debugActive = (UCHAR)(cur | 0x20);
    } else {
        *debugActive = (UCHAR)(cur & (UCHAR)~0x20);
    }
}

static BOOLEAN UniContainsI(_In_ PCUNICODE_STRING s, _In_ PCWSTR needle) {
    if (!s || !s->Buffer || s->Length == 0 || !needle) return FALSE;
    UNICODE_STRING pat;
    RtlInitUnicodeString(&pat, needle);
    return FsRtlIsNameInExpression(&pat, (PUNICODE_STRING)s, TRUE, NULL) ? TRUE : FALSE;
}

static VOID PushSyscallEvent(_In_ ULONG syscallId,
                             _In_ ULONG reasonCode,
                             _In_ ULONG flags,
                             _In_ ULONG64 relatedId,
                             _In_ ULONG64 rip,
                             _In_opt_ PUNICODE_STRING sectionName) {
    EDR_SYSCALL_TELEMETRY tel;
    RtlZeroMemory(&tel, sizeof(tel));
    tel.Source = 7;
    tel.Action = 1;
    tel.ProcessId = (ULONG64)(ULONG_PTR)PsGetCurrentProcessId();
    tel.RelatedId = relatedId;
    tel.SyscallId = syscallId;
    tel.ReasonCode = reasonCode;
    tel.Flags = flags;
    tel.Rip = rip;
    if (sectionName && sectionName->Buffer && sectionName->Length > 0) {
        ULONG n = sectionName->Length / sizeof(WCHAR);
        if (n > RTL_NUMBER_OF(tel.ModulePath)) n = RTL_NUMBER_OF(tel.ModulePath);
        RtlCopyMemory(tel.ModulePath, sectionName->Buffer, n * sizeof(WCHAR));
        tel.ModulePathChars = n;
    }
    PushEvent(&tel, sizeof(tel));
}

static BOOLEAN IsExecutableProtect(_In_ ULONG protect) {
    const ULONG base = protect & 0xFFu;
    return (base == PAGE_EXECUTE ||
            base == PAGE_EXECUTE_READ ||
            base == PAGE_EXECUTE_READWRITE ||
            base == PAGE_EXECUTE_WRITECOPY);
}

static BOOLEAN IsWritableAndExecutableProtect(_In_ ULONG protect) {
    const ULONG base = protect & 0xFFu;
    return (base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY);
}

static BOOLEAN SafeReadUchar(_In_ ULONG64 va, _Out_ UCHAR* out) {
    if (!out || va == 0) return FALSE;
    __try {
        *out = *(volatile UCHAR*)(ULONG_PTR)va;
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

static BOOLEAN SafeReadUlonglong(_In_ ULONG64 va, _Out_ ULONGLONG* out) {
    if (!out || va == 0) return FALSE;
    __try {
        *out = *(volatile ULONGLONG*)(ULONG_PTR)va;
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

static BOOLEAN IsNameLsassA(_In_opt_z_ const char* name) {
    if (!name) return FALSE;
    const char ls1[] = "lsass";
    const char ls2[] = "lsass.exe";
    SIZE_T i = 0;
    for (; ls1[i] && name[i]; ++i) {
        char a = name[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (a != ls1[i]) return FALSE;
    }
    if (ls1[i] == '\0' && name[i] == '\0') return TRUE;
    i = 0;
    for (; ls2[i] && name[i]; ++i) {
        char a = name[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (a != ls2[i]) return FALSE;
    }
    return (ls2[i] == '\0' && name[i] == '\0') ? TRUE : FALSE;
}

static BOOLEAN IsNtQueueApcThreadExId(_In_ ULONG id) {
    return (g_sysNtQueueApcThreadExId != 0 && id == g_sysNtQueueApcThreadExId);
}

static BOOLEAN IsNtSetContextThreadId(_In_ ULONG id) {
    return (g_sysNtSetContextThreadId != 0 && id == g_sysNtSetContextThreadId);
}

static ULONG64 ResolveThreadTargetPidByHandle(_In_ HANDLE threadHandle) {
    PETHREAD eth = NULL;
    NTSTATUS stRef = ObReferenceObjectByHandle(
        threadHandle,
        THREAD_SET_CONTEXT,
        *PsThreadType,
        UserMode,
        (PVOID*)&eth,
        NULL);
    if (!NT_SUCCESS(stRef) || eth == NULL) {
        return 0;
    }
    ULONG64 pid = (ULONG64)(ULONG_PTR)PsGetThreadProcessId(eth);
    ObDereferenceObject(eth);
    return pid;
}

static BOOLEAN ShouldAlertRipOutsideNtdll(_In_ ULONG64 rip, _Out_opt_ PUNICODE_STRING outSectionName) {
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got = 0;
    NTSTATUS st = ZwQueryVirtualMemory(ZwCurrentProcess(), (PVOID)(ULONG_PTR)rip, MemoryBasicInformation, &mbi, sizeof(mbi), &got);
    // If we cannot even query basic memory info for RIP, treat as suspicious.
    if (!NT_SUCCESS(st)) return TRUE;

    UCHAR localBuf[1024];
    RtlZeroMemory(localBuf, sizeof(localBuf));
    st = ZwQueryVirtualMemory(
        ZwCurrentProcess(),
        mbi.AllocationBase,
        (MEMORY_INFORMATION_CLASS)2, /* MemorySectionName */
        localBuf,
        sizeof(localBuf),
        &got);
    // No section name is suspicious for syscall origin (anonymous/private mapping).
    if (!NT_SUCCESS(st)) return TRUE;

    PCHANGMEN_MEMORY_SECTION_NAME sec = (PCHANGMEN_MEMORY_SECTION_NAME)localBuf;
    if (!sec->SectionFileName.Buffer || sec->SectionFileName.Length == 0) return TRUE;
    if (outSectionName && outSectionName->Buffer && outSectionName->MaximumLength >= sizeof(WCHAR)) {
        USHORT maxBytes = outSectionName->MaximumLength - sizeof(WCHAR); // reserve space for terminator
        USHORT copyBytes = sec->SectionFileName.Length;
        if (copyBytes > maxBytes) copyBytes = maxBytes;
        if (copyBytes > 0) {
            RtlCopyMemory(outSectionName->Buffer, sec->SectionFileName.Buffer, copyBytes);
        }
        outSectionName->Length = copyBytes;
        outSectionName->Buffer[copyBytes / sizeof(WCHAR)] = L'\0';
    }

    if (UniContainsI(&sec->SectionFileName, L"*\\System32\\ntdll.dll") ||
        UniContainsI(&sec->SectionFileName, L"*\\SysWOW64\\ntdll.dll") ||
        UniContainsI(&sec->SectionFileName, L"*\\KnownDlls\\ntdll.dll") ||
        UniContainsI(&sec->SectionFileName, L"*\\KnownDlls32\\ntdll.dll")) {
        return FALSE;
    }
    return TRUE;
}

static BOOLEAN SyscallHandler(_In_ PKTRAP_FRAME TrapFrame) {
    if (TrapFrame == NULL || InterlockedCompareExchange(&g_enabled, g_enabled, g_enabled) == 0) {
        return TRUE;
    }

    ULONG id = (ULONG)TrapFrame->Rax;
    if (!(id == kSysNtWriteVirtualMemory ||
          id == kSysNtProtectVirtualMemory ||
          id == kSysNtAllocateVirtualMemory ||
          id == kSysNtReadVirtualMemoryA ||
          id == kSysNtReadVirtualMemoryB ||
          id == kSysNtQueueApcThread ||
          IsNtQueueApcThreadExId(id) ||
          IsNtSetContextThreadId(id))) {
        return TRUE;
    }

    ULONG64 relatedId = 0;
    ULONG flags = 0;
    HANDLE targetHandle = (HANDLE)(ULONG_PTR)TrapFrame->Rcx;
    if (targetHandle != (HANDLE)-1 && targetHandle != NULL) {
        flags |= SYSCALL_FLAG_REMOTE_HANDLE;
        relatedId = (ULONG64)(ULONG_PTR)targetHandle;
    }

    if (id == kSysNtAllocateVirtualMemory) {
        PULONGLONG pArg6 = (PULONGLONG)((ULONG_PTR)TrapFrame->Rsp + 0x30);
        ULONG protect = 0;
        if (MmIsAddressValid(pArg6)) {
            protect = (ULONG)(*pArg6);
            if (IsWritableAndExecutableProtect(protect)) {
                flags |= SYSCALL_FLAG_RWX_ALLOC;
                PushSyscallEvent(id, 2, flags, relatedId, (ULONG64)TrapFrame->Rip, NULL);
            }
        }
    }

    if (id == kSysNtWriteVirtualMemory) {
        SIZE_T bytesToWrite = (SIZE_T)TrapFrame->R9;
        if ((flags & SYSCALL_FLAG_REMOTE_HANDLE) != 0 && bytesToWrite >= 4096) {
            flags |= SYSCALL_FLAG_LARGE_WRITE;
            PushSyscallEvent(id, 9, flags, relatedId, (ULONG64)TrapFrame->Rip, NULL);
        }
    }

    if (id == kSysNtProtectVirtualMemory) {
        ULONG newProtect = (ULONG)TrapFrame->R9;
        if (IsExecutableProtect(newProtect)) {
            flags |= SYSCALL_FLAG_EXEC_PROTECT;
            PushSyscallEvent(id, 4, flags, relatedId, (ULONG64)TrapFrame->Rip, NULL);
        }
    }

    if (id == kSysNtReadVirtualMemoryA || id == kSysNtReadVirtualMemoryB) {
        if ((flags & SYSCALL_FLAG_REMOTE_HANDLE) != 0) {
            PEPROCESS targetProc = NULL;
            NTSTATUS stRef = ObReferenceObjectByHandle(
                targetHandle,
                PROCESS_VM_READ,
                *PsProcessType,
                UserMode,
                (PVOID*)&targetProc,
                NULL);
            if (NT_SUCCESS(stRef) && targetProc != NULL) {
                const char* name = PsGetProcessImageFileName(targetProc);
                if (IsNameLsassA(name)) {
                    flags |= SYSCALL_FLAG_TARGET_IS_LSASS;
                    PushSyscallEvent(id, 3, flags, (ULONG64)(ULONG_PTR)PsGetProcessId(targetProc), (ULONG64)TrapFrame->Rip, NULL);
                }
                ObDereferenceObject(targetProc);
            }
        }
    }

    if (id == kSysNtQueueApcThread || IsNtQueueApcThreadExId(id)) {
        flags |= SYSCALL_FLAG_APC_QUEUE;
        if (targetHandle != NULL && targetHandle != (HANDLE)-1) {
            ULONG64 tpid = ResolveThreadTargetPidByHandle(targetHandle);
            if (tpid != 0) relatedId = tpid;
        }
        PushSyscallEvent(id, 5, flags, relatedId, (ULONG64)TrapFrame->Rip, NULL);
    }

    if (IsNtSetContextThreadId(id)) {
        flags |= SYSCALL_FLAG_SET_CONTEXT;
        if (targetHandle != NULL && targetHandle != (HANDLE)-1) {
            ULONG64 tpid = ResolveThreadTargetPidByHandle(targetHandle);
            if (tpid != 0) relatedId = tpid;
        }
        PushSyscallEvent(id, 6, flags, relatedId, (ULONG64)TrapFrame->Rip, NULL);
    }

    if (id == kSysNtWriteVirtualMemory || id == kSysNtProtectVirtualMemory) {
        WCHAR secBuf[221];
        RtlZeroMemory(secBuf, sizeof(secBuf));
        UNICODE_STRING secName;
        secName.Buffer = secBuf;
        secName.Length = 0;
        secName.MaximumLength = sizeof(secBuf) - sizeof(WCHAR);
        if (ShouldAlertRipOutsideNtdll((ULONG64)TrapFrame->Rip, &secName)) {
            flags |= SYSCALL_FLAG_SOURCE_ANOMALY;
            PushSyscallEvent(id, 1, flags, relatedId, (ULONG64)TrapFrame->Rip, &secName);
        }
    } else if (id == kSysNtAllocateVirtualMemory || id == kSysNtReadVirtualMemoryA || id == kSysNtReadVirtualMemoryB) {
        // Keep optional direct-source coverage on more syscalls as low-noise signal.
        if (ShouldAlertRipOutsideNtdll((ULONG64)TrapFrame->Rip, NULL)) {
            flags |= SYSCALL_FLAG_SOURCE_ANOMALY;
            PushSyscallEvent(id, 1, flags, relatedId, (ULONG64)TrapFrame->Rip, NULL);
        }
    }

    // Stack/CET-style heuristics (alert-only):
    // 1) User return address from stack appears outside ntdll mappings.
    // 2) Syscall RIP starts at RET gadget and is outside ntdll mappings.
    {
        ULONGLONG userRet = 0;
        if (SafeReadUlonglong((ULONG64)TrapFrame->Rsp, &userRet) && userRet != 0) {
            if (ShouldAlertRipOutsideNtdll(userRet, NULL)) {
                ULONG f2 = flags | SYSCALL_FLAG_STACK_RET_ANOMALY;
                PushSyscallEvent(id, 7, f2, relatedId, userRet, NULL);
            }
        }
    }
    {
        UCHAR op0 = 0;
        if (SafeReadUchar((ULONG64)TrapFrame->Rip, &op0) && op0 == 0xC3) {
            if (ShouldAlertRipOutsideNtdll((ULONG64)TrapFrame->Rip, NULL)) {
                ULONG f3 = flags | SYSCALL_FLAG_CET_RET_GADGET;
                PushSyscallEvent(id, 8, f3, relatedId, (ULONG64)TrapFrame->Rip, NULL);
            }
        }
    }
    return TRUE;
}

VOID SyscallTraceOnProcessCreate(_In_ HANDLE ProcessId) {
    if (InterlockedCompareExchange(&g_enabled, g_enabled, g_enabled) == 0) {
        return;
    }
    if (g_zwSetInfoProc == NULL || ProcessId == NULL) return;
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    HANDLE hProc = NULL;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    cid.UniqueProcess = ProcessId;
    cid.UniqueThread = 0;
    if (!NT_SUCCESS(ZwOpenProcess(&hProc, PROCESS_ALL_ACCESS, &oa, &cid)) || hProc == NULL) {
        DbgPrint("[CHANGMEN][SYSCALL] ZwOpenProcess failed for pid=%llu\n", (ULONG64)(ULONG_PTR)ProcessId);
        return;
    }

    /* Alt-syscall opt-in (BEOTM-style payload/length). */
    NTSTATUS st = STATUS_UNSUCCESSFUL;
    HANDLE markerPid = ProcessId;
    // BEOTM-style process opt-in payload.
    st = g_zwSetInfoProc(hProc, kProcessAltSystemCallInformation, &markerPid, 1);

    if (!NT_SUCCESS(st)) {
        DbgPrint("[CHANGMEN][SYSCALL] ZwSetInformationProcess(0x64) failed pid=%llu st=0x%08X\n",
                 (ULONG64)(ULONG_PTR)ProcessId,
                 st);
    } else {
        DbgPrint("[CHANGMEN][SYSCALL] alt-syscall opt-in success pid=%llu\n",
                 (ULONG64)(ULONG_PTR)ProcessId);
    }
    ZwClose(hProc);
}

VOID SyscallTraceOnThreadCreate(_In_opt_ PETHREAD Thread) {
    if (InterlockedCompareExchange(&g_enabled, g_enabled, g_enabled) == 0) {
        return;
    }
    SetThreadAltSyscallBit(Thread, TRUE);
}

VOID SyscallTraceOnThreadExit(_In_opt_ PETHREAD Thread) {
    if (InterlockedCompareExchange(&g_enabled, g_enabled, g_enabled) == 0) {
        return;
    }
    SetThreadAltSyscallBit(Thread, FALSE);
}

NTSTATUS InitSyscallTrace() {
    InitSyscallIdsByBuild();
    UNICODE_STRING fn1;
    RtlInitUnicodeString(&fn1, L"PsRegisterAltSystemCallHandler");
    g_psRegisterAlt = (PFN_PS_REGISTER_ALT_SYSCALL)MmGetSystemRoutineAddress(&fn1);
    UNICODE_STRING fn2;
    RtlInitUnicodeString(&fn2, L"ZwSetInformationProcess");
    g_zwSetInfoProc = (PFN_ZW_SET_INFORMATION_PROCESS)MmGetSystemRoutineAddress(&fn2);
    if (g_psRegisterAlt == NULL) {
        DbgPrint("[CHANGMEN][SYSCALL] alt syscall API unavailable\n");
        return STATUS_NOT_SUPPORTED;
    }

    // Prevent bugcheck 0x1E0 on re-registration when slot[1] is already occupied.
    ULONGLONG handlers = LeakPspAltSystemCallHandlers((ULONGLONG)(ULONG_PTR)g_psRegisterAlt);
    if (handlers != 0) {
        LONGLONG* pAlt = (LONGLONG*)(ULONG_PTR)handlers;
        __try {
            if (pAlt[1] != 0) {
                DbgPrint("[CHANGMEN][SYSCALL] alt handler slot[1] already occupied: %p, skip register\n", (PVOID)(ULONG_PTR)pAlt[1]);
                InterlockedExchange(&g_enabled, 0);
                return STATUS_ALREADY_REGISTERED;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[CHANGMEN][SYSCALL] alt handler slot probe fault, skip register\n");
            InterlockedExchange(&g_enabled, 0);
            return STATUS_UNSUCCESSFUL;
        }
    } else {
        DbgPrint("[CHANGMEN][SYSCALL] unable to locate PsAltSystemCallHandlers, skip register for safety\n");
        InterlockedExchange(&g_enabled, 0);
        return STATUS_NOT_SUPPORTED;
    }

    NTSTATUS st = g_psRegisterAlt((PVOID)SyscallHandler, 1);
    if (NT_SUCCESS(st)) {
        g_altHandlersBase = (volatile PVOID*)(ULONG_PTR)handlers;
        InterlockedExchange(&g_registered, 1);
        InterlockedExchange(&g_enabled, 1);
        DbgPrint("[CHANGMEN][SYSCALL] alt syscall handler registered\n");
    } else {
        DbgPrint("[CHANGMEN][SYSCALL] register failed: 0x%08X\n", st);
    }
    return st;
}

VOID UninitSyscallTrace() {
    InterlockedExchange(&g_enabled, 0);
    if (InterlockedCompareExchange(&g_registered, 0, 0) != 0 && g_altHandlersBase != NULL) {
        __try {
            // Defensive unload path: clear slot[1] to avoid dispatching into unloaded image.
            volatile PVOID* slot1 = &g_altHandlersBase[1];
            PVOID old = InterlockedExchangePointer((PVOID volatile*)slot1, NULL);
            DbgPrint("[CHANGMEN][SYSCALL] alt syscall handler cleared on unload old=%p\n", old);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[CHANGMEN][SYSCALL] failed to clear alt handler slot on unload\n");
        }
    }
    g_altHandlersBase = NULL;
    InterlockedExchange(&g_registered, 0);
}
