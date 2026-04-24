#include <windows.h>
#include <stdio.h>

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        wprintf(L"Usage: %ls <no_export_dll_full_path>\n", argv[0]);
        wprintf(L"Example: %ls C:\\temp\\wininet.dll\n", argv[0]);
        return 1;
    }

    const wchar_t* path = argv[1];
    HMODULE h = LoadLibraryW(path);
    if (!h) {
        printf("[-] LoadLibraryW failed: gle=%lu\n", GetLastError());
        return 1;
    }

    wprintf(L"[+] Loaded disguised/no-export candidate DLL: %ls\n", path);
    FreeLibrary(h);
    return 0;
}
