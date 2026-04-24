#include <windows.h>
#include <stdio.h>

int wmain(void) {
    wchar_t path[MAX_PATH];
    UINT n = GetSystemDirectoryW(path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        printf("[-] GetSystemDirectoryW failed, gle=%lu\n", GetLastError());
        return 1;
    }
    wcscat_s(path, MAX_PATH, L"\\version.dll");

    HMODULE h = LoadLibraryW(path);
    if (!h) {
        printf("[-] LoadLibraryW failed: %ls, gle=%lu\n", path, GetLastError());
        return 1;
    }

    printf("[+] Loaded normal System32 DLL: %ls\n", path);
    FreeLibrary(h);
    return 0;
}
