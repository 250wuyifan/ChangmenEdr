#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef VOID (NTAPI *PPS_APC_ROUTINE)(PVOID, PVOID, PVOID);

typedef NTSTATUS (NTAPI *PFN_NtQueueApcThread)(
    HANDLE ThreadHandle,
    PPS_APC_ROUTINE ApcRoutine,
    PVOID ApcArgument1,
    PVOID ApcArgument2,
    PVOID ApcArgument3
);

typedef NTSTATUS (NTAPI *PFN_NtSetContextThread)(
    HANDLE ThreadHandle,
    PCONTEXT ThreadContext
);

static int GetSyscallIdFromNtdll(const char* name, DWORD* outId) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;
    unsigned char* p = (unsigned char*)GetProcAddress(ntdll, name);
    if (!p) return 0;
    if (!(p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)) return 0;
    *outId = *(DWORD*)(p + 4);
    return 1;
}

static int BuildDirectSyscallStub(DWORD syscallId, void** outFn) {
    unsigned char stub[11] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    *(DWORD*)(&stub[4]) = syscallId;
    void* execMem = VirtualAlloc(NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!execMem) return 0;
    memcpy(execMem, stub, sizeof(stub));
    *outFn = execMem;
    return 1;
}

int main(void) {
    DWORD selfPid = GetCurrentProcessId();
    printf("[+] self pid: %lu\n", (unsigned long)selfPid);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    char cmdLine[] = "C:\\Windows\\System32\\notepad.exe";
    if (!CreateProcessA(
            NULL,
            cmdLine,
            NULL,
            NULL,
            FALSE,
            CREATE_SUSPENDED,
            NULL,
            NULL,
            &si,
            &pi)) {
        printf("[-] CreateProcess(CREATE_SUSPENDED) failed, gle=%lu\n", GetLastError());
        return 1;
    }

    printf("[+] target pid=%lu tid=%lu (suspended)\n",
           (unsigned long)pi.dwProcessId,
           (unsigned long)pi.dwThreadId);

    DWORD apcId = 0, setCtxId = 0;
    if (!GetSyscallIdFromNtdll("NtQueueApcThread", &apcId)) {
        printf("[-] parse NtQueueApcThread id failed.\n");
        TerminateProcess(pi.hProcess, 0);
        return 1;
    }
    if (!GetSyscallIdFromNtdll("NtSetContextThread", &setCtxId)) {
        printf("[-] parse NtSetContextThread id failed.\n");
        TerminateProcess(pi.hProcess, 0);
        return 1;
    }
    printf("[+] NtQueueApcThread id=0x%X, NtSetContextThread id=0x%X\n", apcId, setCtxId);

    void* apcFn = NULL;
    void* setCtxFn = NULL;
    if (!BuildDirectSyscallStub(apcId, &apcFn) || !BuildDirectSyscallStub(setCtxId, &setCtxFn)) {
        printf("[-] build direct syscall stubs failed.\n");
        TerminateProcess(pi.hProcess, 0);
        return 1;
    }

    PFN_NtQueueApcThread DirectNtQueueApcThread = (PFN_NtQueueApcThread)apcFn;
    PFN_NtSetContextThread DirectNtSetContextThread = (PFN_NtSetContextThread)setCtxFn;

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    FARPROC rtlExitThread = ntdll ? GetProcAddress(ntdll, "RtlExitUserThread") : NULL;

    NTSTATUS stApc = DirectNtQueueApcThread(
        pi.hThread,
        (PPS_APC_ROUTINE)rtlExitThread,
        NULL,
        NULL,
        NULL
    );

    CONTEXT ctx;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    NTSTATUS stSetCtx = DirectNtSetContextThread(pi.hThread, &ctx);

    printf("[+] NtQueueApcThread => NTSTATUS=0x%08lX\n", (unsigned long)stApc);
    printf("[+] NtSetContextThread => NTSTATUS=0x%08lX\n", (unsigned long)stSetCtx);
    printf("[*] expect findings: APC queue syscall primitive + Thread context tampering syscall\n");
    printf("[*] keep process alive for 12s to correlate pid in findings...\n");
    Sleep(12000);

    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
