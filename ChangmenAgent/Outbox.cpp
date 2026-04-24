#include "Outbox.h"

#include <windows.h>

#include <cstdio>
#include <vector>

namespace changmen {

std::wstring Outbox::DefaultPath() {
    wchar_t base[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, static_cast<DWORD>(std::size(base)));
    if (n == 0 || n >= std::size(base)) {
        return L"changmen_outbox.ndjson";
    }
    std::wstring p(base);
    p += L"\\CHANGMEN";
    CreateDirectoryW(p.c_str(), nullptr);
    p += L"\\outbox.ndjson";
    return p;
}

Outbox::Outbox(std::wstring path) : path_(std::move(path)) {}

void Outbox::AppendLines(const std::vector<std::string>& lines) {
    if (lines.empty()) {
        return;
    }
    FILE* fp = nullptr;
    _wfopen_s(&fp, path_.c_str(), L"ab");
    if (!fp) {
        return;
    }
    for (const auto& l : lines) {
        fwrite(l.data(), 1, l.size(), fp);
        fputc('\n', fp);
    }
    fclose(fp);
}

void Outbox::LoadInto(std::deque<std::string>& out, bool truncate) {
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path_.c_str(), L"rb") != 0 || !fp) {
        return;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz <= 0) {
        fclose(fp);
        if (truncate) {
            FILE* tr = nullptr;
            if (_wfopen_s(&tr, path_.c_str(), L"wb") == 0 && tr) {
                fclose(tr);
            }
        }
        return;
    }
    fseek(fp, 0, SEEK_SET);
    std::vector<char> buf(static_cast<size_t>(sz));
    fread(buf.data(), 1, buf.size(), fp);
    fclose(fp);

    std::string all(buf.begin(), buf.end());
    size_t start = 0;
    while (start < all.size()) {
        size_t nl = all.find('\n', start);
        std::string line = (nl == std::string::npos) ? all.substr(start) : all.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (!line.empty()) {
            out.push_back(std::move(line));
        }
        if (nl == std::string::npos) {
            break;
        }
        start = nl + 1;
    }
    if (truncate) {
        FILE* tr = nullptr;
        if (_wfopen_s(&tr, path_.c_str(), L"wb") == 0 && tr) {
            fclose(tr);
        }
    }
}

} // namespace changmen
