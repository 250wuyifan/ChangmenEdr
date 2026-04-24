#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;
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

int main(void) {
    DWORD selfPid = GetCurrentProcessId();
    DWORD syscallId = 0;
    printf("[+] self pid: %lu\n", (unsigned long)selfPid);
    if (!GetSyscallIdFromNtdll("NtSetContextThread", &syscallId)) {
        printf("[-] failed to parse NtSetContextThread syscall id.\n");
        return 1;
    }
    printf("[+] NtSetContextThread syscall id: 0x%X\n", syscallId);

    unsigned char stub[11] = { 0x4C,0x8B,0xD1,0xB8,0,0,0,0,0x0F,0x05,0xC3 };
    *(DWORD*)(&stub[4]) = syscallId;
    void* execMem = VirtualAlloc(NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!execMem) return 1;
    memcpy(execMem, stub, sizeof(stub));
    PFN_NtSetContextThread DirectNtSetContext = (PFN_NtSetContextThread)execMem;

    CONTEXT ctx;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    HANDLE selfThread = GetCurrentThread();
    NTSTATUS st = DirectNtSetContext(selfThread, &ctx);
    printf("[+] direct syscall returned NTSTATUS=0x%08lX\n", (unsigned long)st);
    printf("[*] expect finding: Thread context tampering syscall (NtSetContextThread)\n");
    printf("[*] keep process alive for 10s to correlate pid in findings...\n");
    Sleep(10000);
    return 0;
}
