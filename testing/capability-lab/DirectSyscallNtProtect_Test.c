#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;

typedef NTSTATUS (NTAPI *PFN_NtProtectVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect
);

static int GetSyscallIdFromNtdll(const char* name, DWORD* outId) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;

    unsigned char* p = (unsigned char*)GetProcAddress(ntdll, name);
    if (!p) return 0;

    if (!(p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)) {
        return 0;
    }

    *outId = *(DWORD*)(p + 4);
    return 1;
}

int main(void) {
    DWORD syscallId = 0;
    NTSTATUS st = 0;
    DWORD selfPid = GetCurrentProcessId();
    printf("[+] self pid: %lu\n", (unsigned long)selfPid);

    if (!GetSyscallIdFromNtdll("NtProtectVirtualMemory", &syscallId)) {
        printf("[-] failed to parse syscall id from ntdll stub.\n");
        return 1;
    }

    printf("[+] NtProtectVirtualMemory syscall id: 0x%X\n", syscallId);
    if (syscallId != 0x50) {
        printf("[!] driver currently hardcodes monitor IDs 0x3A/0x50; this build may not hit.\n");
    }

    unsigned char stub[11] = {
        0x4C, 0x8B, 0xD1, 0xB8,
        0x00, 0x00, 0x00, 0x00,
        0x0F, 0x05, 0xC3
    };
    *(DWORD*)(&stub[4]) = syscallId;

    void* execMem = VirtualAlloc(NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!execMem) {
        printf("[-] VirtualAlloc for syscall stub failed, gle=%lu\n", GetLastError());
        return 1;
    }
    memcpy(execMem, stub, sizeof(stub));

    PFN_NtProtectVirtualMemory DirectNtProtect = (PFN_NtProtectVirtualMemory)execMem;

    SIZE_T regionSize = 0x1000;
    PVOID regionBase = VirtualAlloc(NULL, regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!regionBase) {
        printf("[-] VirtualAlloc(region) failed, gle=%lu\n", GetLastError());
        return 1;
    }

    ULONG oldProtect = 0;
    st = DirectNtProtect(
        (HANDLE)-1, /* NtCurrentProcess */
        &regionBase,
        &regionSize,
        PAGE_EXECUTE_READ,
        &oldProtect
    );

    printf("[+] direct syscall returned NTSTATUS=0x%08lX, oldProtect=0x%lX\n",
           (unsigned long)st,
           (unsigned long)oldProtect);
    printf("[*] check CHANGMEN TUI/log for: Direct syscall source anomaly (RIP out of ntdll)\n");
    printf("[*] keep process alive for 10s to correlate pid in findings...\n");
    Sleep(10000);

    return 0;
}
