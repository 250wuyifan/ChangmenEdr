#include <windows.h>
#include <stdio.h>

int wmain(void) {
    wchar_t src[MAX_PATH], tmp[MAX_PATH], dst[MAX_PATH];
    UINT n = GetSystemDirectoryW(src, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        printf("[-] GetSystemDirectoryW failed, gle=%lu\n", GetLastError());
        return 1;
    }
    wcscat_s(src, MAX_PATH, L"\\version.dll");

    n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n >= MAX_PATH) {
        printf("[-] GetTempPathW failed, gle=%lu\n", GetLastError());
        return 1;
    }
    swprintf_s(dst, MAX_PATH, L"%schangmen-dll-lab-version.dll", tmp);

    if (!CopyFileW(src, dst, FALSE)) {
        printf("[-] CopyFileW failed, gle=%lu\n", GetLastError());
        return 1;
    }

    HMODULE h = LoadLibraryW(dst);
    if (!h) {
        printf("[-] LoadLibraryW failed: %ls, gle=%lu\n", dst, GetLastError());
        return 1;
    }

    printf("[+] Sideload-like load success: %ls\n", dst);
    FreeLibrary(h);
    return 0;
}
