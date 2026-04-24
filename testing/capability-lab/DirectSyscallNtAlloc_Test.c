#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;

typedef NTSTATUS (NTAPI *PFN_NtAllocateVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect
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
    DWORD syscallId = 0;
    DWORD selfPid = GetCurrentProcessId();
    printf("[+] self pid: %lu\n", (unsigned long)selfPid);

    if (!GetSyscallIdFromNtdll("NtAllocateVirtualMemory", &syscallId)) {
        printf("[-] failed to parse NtAllocateVirtualMemory syscall id.\n");
        return 1;
    }
    printf("[+] NtAllocateVirtualMemory syscall id: 0x%X\n", syscallId);

    unsigned char stub[11] = {
        0x4C, 0x8B, 0xD1, 0xB8,
        0x00, 0x00, 0x00, 0x00,
        0x0F, 0x05, 0xC3
    };
    *(DWORD*)(&stub[4]) = syscallId;

    void* execMem = VirtualAlloc(NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!execMem) {
        printf("[-] VirtualAlloc(stub) failed, gle=%lu\n", GetLastError());
        return 1;
    }
    memcpy(execMem, stub, sizeof(stub));

    PFN_NtAllocateVirtualMemory DirectNtAlloc = (PFN_NtAllocateVirtualMemory)execMem;

    PVOID base = NULL;
    SIZE_T regionSize = 0x2000;
    NTSTATUS st = DirectNtAlloc(
        (HANDLE)-1,
        &base,
        0,
        &regionSize,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );

    printf("[+] direct syscall returned NTSTATUS=0x%08lX, base=%p, size=%zu\n",
           (unsigned long)st,
           base,
           regionSize);
    printf("[*] expect finding: Executable writable memory allocation via syscall\n");
    printf("[*] keep process alive for 10s to correlate pid in findings...\n");
    Sleep(10000);
    return 0;
}
