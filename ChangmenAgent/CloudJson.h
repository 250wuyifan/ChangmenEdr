#pragma once

#include <cstdio>
#include <string>
#include <string_view>

#include <windows.h>

namespace changmen::jsonutil {

inline std::string Utf8FromWide(const std::wstring& w) {
    if (w.empty()) {
        return {};
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

// Fixed wchar buffer from kernel: never scan past maxElements (even if NUL missing).
inline std::string Utf8FromWideN(const wchar_t* p, size_t maxElements) {
    if (!p || maxElements == 0) {
        return {};
    }
    size_t len = 0;
    while (len < maxElements && p[len] != L'\0') {
        ++len;
    }
    if (len == 0) {
        return {};
    }
    return Utf8FromWide(std::wstring(p, len));
}

// Append JSON string escaping into an existing buffer (avoids extra std::string temporaries).
inline void AppendJsonEscaped(std::string& out, std::string_view s) {
    out.reserve(out.size() + s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            out += static_cast<char>(c);
            break;
        }
    }
}

inline void AppendJsonEscaped(std::string& out, const char* s) {
    if (!s) {
        return;
    }
    AppendJsonEscaped(out, std::string_view(s));
}

inline void AppendJsonEscaped(std::string& out, const std::string& s) {
    AppendJsonEscaped(out, std::string_view(s));
}

inline std::string JsonEscape(const std::string& s) {
    std::string o;
    AppendJsonEscaped(o, std::string_view(s));
    return o;
}

inline void AppendIso8601UtcNow(std::string& out) {
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    SYSTEMTIME utc{};
    FileTimeToSystemTime(&ft, &utc);
    char buf[32];
    sprintf_s(buf, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute,
        utc.wSecond, utc.wMilliseconds);
    out.append(buf);
}

inline std::string Iso8601UtcNow() {
    std::string s;
    AppendIso8601UtcNow(s);
    return s;
}

inline std::string UrlEncodeUtf8(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~') {
            o += static_cast<char>(c);
        } else {
            char buf[8];
            sprintf_s(buf, "%%%02X", c);
            o += buf;
        }
    }
    return o;
}

inline std::wstring WidenUtf8(const std::string& s) {
    if (s.empty()) {
        return {};
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

} // namespace changmen::jsonutil
