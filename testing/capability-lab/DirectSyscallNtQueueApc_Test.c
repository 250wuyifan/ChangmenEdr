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

static VOID NTAPI DummyApc(PVOID a1, PVOID a2, PVOID a3) {
    UNREFERENCED_PARAMETER(a1);
    UNREFERENCED_PARAMETER(a2);
    UNREFERENCED_PARAMETER(a3);
}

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
    if (!GetSyscallIdFromNtdll("NtQueueApcThread", &syscallId)) {
        printf("[-] failed to parse NtQueueApcThread syscall id.\n");
        return 1;
    }
    printf("[+] NtQueueApcThread syscall id: 0x%X\n", syscallId);

    unsigned char stub[11] = { 0x4C,0x8B,0xD1,0xB8,0,0,0,0,0x0F,0x05,0xC3 };
    *(DWORD*)(&stub[4]) = syscallId;
    void* execMem = VirtualAlloc(NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!execMem) return 1;
    memcpy(execMem, stub, sizeof(stub));
    PFN_NtQueueApcThread DirectNtQueueApc = (PFN_NtQueueApcThread)execMem;

    HANDLE selfThread = GetCurrentThread();
    NTSTATUS st = DirectNtQueueApc(selfThread, DummyApc, NULL, NULL, NULL);
    printf("[+] direct syscall returned NTSTATUS=0x%08lX\n", (unsigned long)st);
    printf("[*] expect finding: APC queue syscall primitive (NtQueueApcThread/Ex)\n");
    printf("[*] keep process alive for 10s to correlate pid in findings...\n");
    Sleep(10000);
    return 0;
}
