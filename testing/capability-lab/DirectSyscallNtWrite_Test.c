#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;

typedef NTSTATUS (NTAPI *PFN_NtWriteVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T NumberOfBytesToWrite,
    PSIZE_T NumberOfBytesWritten
);

static int GetSyscallIdFromNtdll(const char* name, DWORD* outId) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;

    unsigned char* p = (unsigned char*)GetProcAddress(ntdll, name);
    if (!p) return 0;

    /* x64 常见 stub:
       4C 8B D1          mov r10, rcx
       B8 xx xx xx xx    mov eax, syscall_id
       0F 05             syscall
       C3                ret
    */
    if (!(p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)) {
        return 0;
    }

    *outId = *(DWORD*)(p + 4);
    return 1;
}

int main(void) {
    DWORD syscallId = 0;
    SIZE_T bytesWritten = 0;
    NTSTATUS st = 0;

    DWORD selfPid = GetCurrentProcessId();
    printf("[+] self pid: %lu\n", (unsigned long)selfPid);

    if (!GetSyscallIdFromNtdll("NtWriteVirtualMemory", &syscallId)) {
        printf("[-] failed to parse syscall id from ntdll stub.\n");
        return 1;
    }

    printf("[+] NtWriteVirtualMemory syscall id: 0x%X\n", syscallId);
    if (syscallId != 0x3A) {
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

    PFN_NtWriteVirtualMemory DirectNtWrite = (PFN_NtWriteVirtualMemory)execMem;

    unsigned long long targetValue = 0x1122334455667788ULL;
    unsigned int src = 0x41414141;

    st = DirectNtWrite(
        (HANDLE)-1,               /* NtCurrentProcess */
        &targetValue,
        &src,
        sizeof(src),
        &bytesWritten
    );

    printf("[+] direct syscall returned NTSTATUS=0x%08lX, bytesWritten=%zu\n", (unsigned long)st, bytesWritten);
    printf("[+] targetValue now: 0x%016llX\n", targetValue);
    printf("[*] check CHANGMEN TUI for: Direct syscall source anomaly (RIP out of ntdll)\n");
    printf("[*] keep process alive for 10s to correlate pid in findings...\n");
    Sleep(10000);

    return 0;
}
