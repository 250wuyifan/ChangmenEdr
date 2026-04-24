#include <windows.h>
#include <stdio.h>

int wmain(int argc, wchar_t** argv) {
    const wchar_t* path = (argc >= 2) ? argv[1] : L"wininet.dll";

    HANDLE hFile = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        wprintf(L"[-] CreateFileW failed: %ls, gle=%lu\n", path, GetLastError());
        return 1;
    }

    HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    if (hMap == NULL) {
        printf("[-] CreateFileMappingW(SEC_IMAGE) failed, gle=%lu\n", GetLastError());
        CloseHandle(hFile);
        return 1;
    }

    LPVOID base = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (base == NULL) {
        printf("[-] MapViewOfFile failed, gle=%lu\n", GetLastError());
        CloseHandle(hMap);
        CloseHandle(hFile);
        return 1;
    }

    wprintf(L"[+] Section sync path triggered (SEC_IMAGE map): %ls\n", path);
    UnmapViewOfFile(base);
    CloseHandle(hMap);
    CloseHandle(hFile);
    return 0;
}
