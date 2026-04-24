#include "ChangmenEdr.h"
#include "ChangmenIngestConstants.h"
#include "CommandParser.h"
#include "CloudJson.h"
#include "DriverClient.h"
#include "FilterPortReader.h"
#include "WfpTelemetryReader.h"
#include "HttpTransport.h"
#include "Outbox.h"
#include "LocalFindings.h"
#include "LocalPolicy.h"
#include "SleepMaskScanner.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstdio>
#include <cstdint>
#include <deque>
#include <exception>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <windows.h>
#include <DbgHelp.h>

#include <rpc.h>

#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Dbghelp.lib")

namespace {

    // Win32 CRITICAL_SECTION: no C++ dynamic init — must call InitializeCriticalSection in wmain before any log.
    // Avoids MSVC + /GL (LTCG) static init ordering where std::recursive_mutex was used before construction.
    CRITICAL_SECTION g_csLog;

    void AgentInitLogCs() {
        InitializeCriticalSection(&g_csLog);
    }

    void AgentShutdownLogCs() {
        DeleteCriticalSection(&g_csLog);
    }

    struct AgentLogCsLock {
        explicit AgentLogCsLock(CRITICAL_SECTION* cs) : cs_(cs) {
            EnterCriticalSection(cs_);
        }
        ~AgentLogCsLock() {
            LeaveCriticalSection(cs_);
        }
        AgentLogCsLock(const AgentLogCsLock&) = delete;
        AgentLogCsLock& operator=(const AgentLogCsLock&) = delete;
        CRITICAL_SECTION* cs_;
    };

    std::atomic<bool> g_stop{ false };
    std::atomic<std::uint64_t> g_pendingDropped{ 0 };
    std::atomic<bool> g_loggedPendingCap{ false };

    // In-memory pending cap. When hit, we spill to outbox (disk) instead of dropping.
    constexpr std::size_t kMaxPendingEvents = 50000;
    /** WFP flows use a separate queue so EDR backlog cannot starve network telemetry. */
    constexpr std::size_t kMaxWfpPendingEvents = 8192;
    /** Max WFP JSON objects merged into each ingest batch (before EDR fills the rest). */
    constexpr std::size_t kWfpIngestBudgetPerBatch = 80;
    constexpr std::size_t kIngestBatchSize = 200;
    // Drain driver faster to avoid kernel queue overflow (stats.TotalDropped).
constexpr int kReadRoundsPerTick = 64;
constexpr DWORD kReaderSleepMs = 50;
    constexpr DWORD kMaxEventPrintPerTick = 2;
constexpr const wchar_t* kAgentBuildTag = L"agent-build-2026-04-18-r3";

void AgentWriteStderrA(std::string line);

LONG WINAPI AgentUnhandledExceptionFilter(EXCEPTION_POINTERS* ep) {
    wchar_t dumpPath[MAX_PATH]{};
    SYSTEMTIME st{};
    GetLocalTime(&st);
    swprintf_s(dumpPath, L"ChangmenAgent_crash_%04u%02u%02u_%02u%02u%02u.dmp", st.wYear, st.wMonth, st.wDay, st.wHour,
               st.wMinute, st.wSecond);

    HANDLE hFile = CreateFileW(dumpPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD createErr = (hFile == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    BOOL dumpOk = FALSE;
    DWORD dumpErr = 0;
    if (hFile != INVALID_HANDLE_VALUE && ep) {
        MINIDUMP_EXCEPTION_INFORMATION mei{};
        mei.ThreadId = GetCurrentThreadId();
        mei.ExceptionPointers = ep;
        mei.ClientPointers = FALSE;
        dumpOk = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hFile, MiniDumpNormal, &mei, nullptr, nullptr);
        if (!dumpOk) {
            dumpErr = GetLastError();
        }
        FlushFileBuffers(hFile);
        CloseHandle(hFile);
    }

    DWORD code = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 0;
    void* addr = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionAddress : nullptr;
    HMODULE mod = nullptr;
    char modPathA[MAX_PATH]{};
    uintptr_t modBase = 0;
    uintptr_t modOff = 0;
    if (addr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            mod = static_cast<HMODULE>(mbi.AllocationBase);
            modBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
            modOff = reinterpret_cast<uintptr_t>(addr) - modBase;
            wchar_t modPathW[MAX_PATH]{};
            if (mod && GetModuleFileNameW(mod, modPathW, static_cast<DWORD>(std::size(modPathW))) > 0) {
                std::string mp = changmen::jsonutil::Utf8FromWide(modPathW);
                strncpy_s(modPathA, mp.c_str(), _TRUNCATE);
            }
        }
    }
    const std::string dumpUtf8 = changmen::jsonutil::Utf8FromWide(dumpPath);
    char fatal[2048]{};
    sprintf_s(fatal,
        "[CHANGMEN][FATAL] unhandled exception code=0x%08lX addr=%p module=%s +0x%llX dump=%s dumpOk=%d createErr=%lu "
        "dumpErr=%lu",
        static_cast<unsigned long>(code), addr, modPathA[0] ? modPathA : "<unknown>",
        static_cast<unsigned long long>(modOff), dumpUtf8.c_str(), dumpOk ? 1 : 0,
        static_cast<unsigned long>(createErr), static_cast<unsigned long>(dumpErr));
    AgentWriteStderrA(fatal);
    return EXCEPTION_EXECUTE_HANDLER;
}

    // Thread-safe logging without iostream (concurrent cout/wcout can AV 0xC0000005 on Windows).
    void AgentWriteStdoutW(std::wstring line) {
        if (line.empty()) {
            return;
        }
        if (line.back() != L'\n') {
            line.push_back(L'\n');
        }
        AgentLogCsLock lk(&g_csLog);
        OutputDebugStringW(line.c_str());
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!h || h == INVALID_HANDLE_VALUE) {
            return;
        }
        DWORD conMode = 0;
        if (GetConsoleMode(h, &conMode)) {
            DWORD written = 0;
            WriteConsoleW(h, line.c_str(), static_cast<DWORD>(line.size()), &written, nullptr);
            return;
        }
        int n = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), nullptr, 0, nullptr, nullptr);
        if (n <= 0) {
            return;
        }
        std::vector<char> buf(static_cast<size_t>(n));
        WideCharToMultiByte(CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), buf.data(), n, nullptr, nullptr);
        DWORD written = 0;
        WriteFile(h, buf.data(), static_cast<DWORD>(buf.size()), &written, nullptr);
    }

    void AgentWriteStderrA(std::string line) {
        if (line.empty()) {
            return;
        }
        if (line.back() != '\n') {
            line.push_back('\n');
        }
        AgentLogCsLock lk(&g_csLog);
        OutputDebugStringA(line.c_str());
        HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
        if (!h || h == INVALID_HANDLE_VALUE) {
            return;
        }
        DWORD written = 0;
        WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }

    BOOL WINAPI ConsoleHandler(DWORD) {
        g_stop = true;
        return TRUE;
    }

    std::wstring TrimTrailingSlash(std::wstring s) {
        while (!s.empty() && (s.back() == L'/' || s.back() == L'\\')) {
            s.pop_back();
        }
        return s;
    }

    std::wstring EnvBaseUrl() {
        wchar_t b[4096]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_CLOUD_BASE_URL", b, static_cast<DWORD>(std::size(b))) == 0) {
            return {};
        }
        return TrimTrailingSlash(b);
    }

    bool EnvDisablePoller() {
        // Default ON for stability: polling thread has triggered intermittent AV in MSVCP140 on some VMs.
        // Set CHANGMEN_DISABLE_POLLER=0 to re-enable command polling.
        wchar_t b[32]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_DISABLE_POLLER", b, static_cast<DWORD>(std::size(b))) == 0) {
            return true;
        }
        if (wcscmp(b, L"0") == 0 || _wcsicmp(b, L"false") == 0 || _wcsicmp(b, L"off") == 0) {
            return false;
        }
        return true;
    }

    bool EnvVerboseConsole() {
        // When cloud is enabled, default to quiet console: use Web UI for browsing events.
        // Set CHANGMEN_VERBOSE=1 to print per-tick MON/EVT/IOCTL summaries.
        wchar_t b[32]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_VERBOSE", b, static_cast<DWORD>(std::size(b))) == 0) {
            return false;
        }
        return (wcscmp(b, L"1") == 0 || _wcsicmp(b, L"true") == 0 || _wcsicmp(b, L"on") == 0);
    }

    bool EnvVarTruthy(const wchar_t* name, bool defaultValue) {
        wchar_t b[32]{};
        if (GetEnvironmentVariableW(name, b, static_cast<DWORD>(std::size(b))) == 0) {
            return defaultValue;
        }
        if (wcscmp(b, L"0") == 0 || _wcsicmp(b, L"false") == 0 || _wcsicmp(b, L"off") == 0) {
            return false;
        }
        return true;
    }

    std::string EnvApiKeyUtf8() {
        wchar_t b[4096]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_API_KEY", b, static_cast<DWORD>(std::size(b))) == 0) {
            return {};
        }
        return changmen::jsonutil::Utf8FromWide(b);
    }

    std::wstring AgentIdFilePath() {
        wchar_t base[MAX_PATH]{};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", base, static_cast<DWORD>(std::size(base))) == 0) {
            return L"";
        }
        std::wstring p(base);
        p += L"\\CHANGMEN";
        CreateDirectoryW(p.c_str(), nullptr);
        p += L"\\agent_id.txt";
        return p;
    }

    // Avoid std::wifstream/wofstream: they pull MSVCP140 locale/codecvt into the process and have been
    // observed to correlate with 0xC0000005 faults in MSVCP140.dll during later std::string work.
    bool ReadUtf8TextFileTrimmed(const std::wstring& path, std::string& outUtf8) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return false;
        }
        char raw[4096]{};
        DWORD got = 0;
        if (!ReadFile(h, raw, static_cast<DWORD>(sizeof(raw) - 1), &got, nullptr)) {
            CloseHandle(h);
            return false;
        }
        CloseHandle(h);
        if (got == 0) {
            return false;
        }
        // UTF-16 LE BOM (legacy writes)
        if (got >= 2 && static_cast<unsigned char>(raw[0]) == 0xFF && static_cast<unsigned char>(raw[1]) == 0xFE) {
            const size_t wcharBytes = got - 2;
            if (wcharBytes < sizeof(wchar_t) || wcharBytes % sizeof(wchar_t) != 0) {
                return false;
            }
            const size_t n = wcharBytes / sizeof(wchar_t);
            const wchar_t* wp = reinterpret_cast<const wchar_t*>(raw + 2);
            size_t len = n;
            while (len > 0 && (wp[len - 1] == L'\r' || wp[len - 1] == L'\n')) {
                --len;
            }
            if (len == 0) {
                return false;
            }
            std::wstring ws(wp, len);
            outUtf8 = changmen::jsonutil::Utf8FromWide(ws);
            return !outUtf8.empty();
        }
        size_t start = 0;
        if (got >= 3 && static_cast<unsigned char>(raw[0]) == 0xEF && static_cast<unsigned char>(raw[1]) == 0xBB &&
            static_cast<unsigned char>(raw[2]) == 0xBF) {
            start = 3;
        }
        while (start < got && (raw[start] == '\r' || raw[start] == '\n' || raw[start] == ' ' || raw[start] == '\t')) {
            ++start;
        }
        size_t end = got;
        while (end > start && (raw[end - 1] == '\r' || raw[end - 1] == '\n')) {
            --end;
        }
        outUtf8.assign(raw + start, raw + end);
        return !outUtf8.empty();
    }

    bool WriteUtf8TextFile(const std::wstring& path, const std::string& utf8) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return false;
        }
        DWORD wr = 0;
        const BOOL ok =
            WriteFile(h, utf8.data(), static_cast<DWORD>(utf8.size()), &wr, nullptr) && wr == utf8.size();
        CloseHandle(h);
        return ok != FALSE;
    }

    std::string LoadOrCreateAgentId() {
        wchar_t env[4096]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_AGENT_ID", env, static_cast<DWORD>(std::size(env))) > 0 && wcslen(env) > 0) {
            return changmen::jsonutil::Utf8FromWide(env);
        }

        std::wstring path = AgentIdFilePath();
        if (!path.empty()) {
            std::string line;
            if (ReadUtf8TextFileTrimmed(path, line) && !line.empty()) {
                return line;
            }
        }

        UUID u{};
        UuidCreate(&u);
        RPC_WSTR s = nullptr;
        if (UuidToStringW(&u, &s) != RPC_S_OK || s == nullptr) {
            return "changmen-agent-id-error";
        }
        std::wstring ws(reinterpret_cast<wchar_t*>(s));
        RpcStringFreeW(&s);
        s = nullptr;
        std::string id = changmen::jsonutil::Utf8FromWide(ws);
        if (!path.empty()) {
            WriteUtf8TextFile(path, id);
        }
        return id;
    }

    std::wstring OutboxPathFromEnv() {
        wchar_t b[4096]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_OUTBOX_PATH", b, static_cast<DWORD>(std::size(b))) > 0 && wcslen(b) > 0) {
            return b;
        }
        return changmen::Outbox::DefaultPath();
    }

    std::wstring EnvFindingsPath() {
        wchar_t b[4096]{};
        if (GetEnvironmentVariableW(L"CHANGMEN_FINDINGS_PATH", b, static_cast<DWORD>(std::size(b))) > 0 && wcslen(b) > 0) {
            return b;
        }
        return L"changmen_findings.jsonl";
    }

    std::wstring CursorFilePath() {
        wchar_t base[MAX_PATH]{};
        if (GetEnvironmentVariableW(L"LOCALAPPDATA", base, static_cast<DWORD>(std::size(base))) == 0) {
            return L"changmen_cursor.txt";
        }
        std::wstring p(base);
        p += L"\\CHANGMEN";
        CreateDirectoryW(p.c_str(), nullptr);
        p += L"\\command_cursor.txt";
        return p;
    }

    int64_t LoadCommandCursor() {
        std::wstring path = CursorFilePath();
        std::string line;
        if (!ReadUtf8TextFileTrimmed(path, line) || line.empty()) {
            return 0;
        }
        return _strtoi64(line.c_str(), nullptr, 10);
    }

    void SaveCommandCursor(int64_t v) {
        std::wstring path = CursorFilePath();
        char buf[32]{};
        sprintf_s(buf, "%lld", v);
        WriteUtf8TextFile(path, buf);
    }

    std::string ComputerNameUtf8() {
        wchar_t name[256]{};
        DWORD n = static_cast<DWORD>(std::size(name));
        if (!GetComputerNameW(name, &n)) {
            return "unknown";
        }
        return changmen::jsonutil::Utf8FromWide(name);
    }

    const char* SourceToText(ULONG source) {
        switch (source) {
        case 1:
            return "PROCESS";
        case 2:
            return "THREAD";
        case 3:
            return "IMAGE";
        case 4:
            return "REGISTRY";
        case 5:
            return "OBJECT";
        case 6:
            return "VAD";
        case 7:
            return "SYSCALL";
        case 8:
            return "DLL_HIJACK";
        default:
            return "UNKNOWN";
        }
    }

    const char* ActionToText(ULONG source, ULONG action) {
        if (source == 1 || source == 2) {
            if (action == 1) {
                return "CREATE";
            }
            if (action == 2) {
                return "EXIT";
            }
            return "UNKNOWN";
        }
        if (source == 3) {
            return "LOAD";
        }
        if (source == 6) {
            return "CHECK";
        }
        if (source == 7) {
            return "TRACE";
        }
        if (source == 8) {
            return "EVAL";
        }
        return "EVENT";
    }

    void LogCloudHealthProbe(const std::wstring& baseUrl) {
        changmen::HttpTransport http;
        const std::wstring url = baseUrl + L"/health";
        DWORD st = 0;
        std::string resp;
        const bool netOk = http.GetAnonymous(url, st, resp);
        if (netOk && st == 200) {
            AgentWriteStdoutW(L"[CHANGMEN][INFO] 云端探测成功: GET /health HTTP=200（API 进程可达，网络与 URL 基本正确）");
        }
        else if (netOk) {
            wchar_t w[256]{};
            swprintf_s(w, L"[CHANGMEN][WARN] 云端探测异常: GET /health HTTP=%lu（服务端在跑但 /health 非 200，可忽略或检查反代）",
                static_cast<unsigned long>(st));
            AgentWriteStdoutW(w);
        }
        else {
            wchar_t w[256]{};
            swprintf_s(w, L"[CHANGMEN][WARN] 云端探测失败: 无法完成 GET /health（HTTP=%lu）。请检查 CHANGMEN_CLOUD_BASE_URL、端口、防火墙与是否已 node server.js",
                static_cast<unsigned long>(st));
            AgentWriteStdoutW(w);
        }
    }

    std::string BuildEventJson(const std::string& agentId, const std::string& host, const changmen::edr::EdrSimpleEvent& evt,
        ULONG seq, const std::string& imagePathUtf8, const std::string& commandLineUtf8,
        const std::string& vadModulePathUtf8, ULONG vadReasonCode, ULONG vadBuildNumber, ULONG64 vadExpectedBase,
        ULONG64 vadStart, ULONG64 vadEnd,
        ULONG syscallId, ULONG syscallFlags, ULONG syscallReasonCode, ULONG64 syscallRip,
        const std::string& syscallModulePathUtf8,
        const std::string& dllBaseNameUtf8, ULONG dllFlags, ULONG dllReasonBits, ULONG dllConfidenceScore,
        ULONG dllSignatureLevel, ULONG dllSignatureType) {
        std::string j;
        j.reserve(1024);
        j += "{\"product\":\"";
        changmen::jsonutil::AppendJsonEscaped(j, changmen::ingest::kProduct);
        j += "\",\"sensor\":\"";
        changmen::jsonutil::AppendJsonEscaped(j, changmen::ingest::kSensorEdr);
        j += "\",\"schemaVersion\":";
        {
            char b[16];
            sprintf_s(b, "%d", changmen::ingest::kSchemaVersion);
            j += b;
        }
        j += ",\"agentId\":\"";
        changmen::jsonutil::AppendJsonEscaped(j, agentId);
        j += "\",\"host\":\"";
        changmen::jsonutil::AppendJsonEscaped(j, host);
        j += "\",\"ts\":\"";
        changmen::jsonutil::AppendIso8601UtcNow(j);
        j += "\",\"source\":\"";
        j += SourceToText(evt.Source);
        j += "\",\"action\":\"";
        j += ActionToText(evt.Source, evt.Action);
        j += "\",\"pid\":";
        {
            char b[24];
            sprintf_s(b, "%llu", static_cast<unsigned long long>(evt.ProcessId));
            j += b;
        }
        j += ",\"related\":";
        {
            char b[24];
            sprintf_s(b, "%llu", static_cast<unsigned long long>(evt.RelatedId));
            j += b;
        }
        j += ",\"creatorPid\":";
        {
            char b[24];
            sprintf_s(b, "%llu", static_cast<unsigned long long>(evt.CreatorProcessId));
            j += b;
        }
        j += ",\"seq\":";
        {
            char b[24];
            sprintf_s(b, "%llu", static_cast<unsigned long long>(seq));
            j += b;
        }
        if (!imagePathUtf8.empty()) {
            j += ",\"imagePath\":\"";
            changmen::jsonutil::AppendJsonEscaped(j, imagePathUtf8);
            j += '\"';
        }
        if (!commandLineUtf8.empty()) {
            j += ",\"commandLine\":\"";
            changmen::jsonutil::AppendJsonEscaped(j, commandLineUtf8);
            j += '\"';
        }
        if (vadReasonCode > 0) {
            char b[32];
            j += ",\"vadReasonCode\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(vadReasonCode));
            j += b;
            j += ",\"vadBuildNumber\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(vadBuildNumber));
            j += b;
            j += ",\"expectedBase\":";
            sprintf_s(b, "%llu", static_cast<unsigned long long>(vadExpectedBase));
            j += b;
            j += ",\"vadStart\":";
            sprintf_s(b, "%llu", static_cast<unsigned long long>(vadStart));
            j += b;
            j += ",\"vadEnd\":";
            sprintf_s(b, "%llu", static_cast<unsigned long long>(vadEnd));
            j += b;
        }
        if (!vadModulePathUtf8.empty()) {
            j += ",\"modulePath\":\"";
            changmen::jsonutil::AppendJsonEscaped(j, vadModulePathUtf8);
            j += '\"';
        }
        if (evt.Source == 7) {
            char b[32];
            j += ",\"syscallId\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(syscallId));
            j += b;
            j += ",\"syscallFlags\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(syscallFlags));
            j += b;
            j += ",\"syscallReasonCode\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(syscallReasonCode));
            j += b;
            j += ",\"rip\":";
            sprintf_s(b, "%llu", static_cast<unsigned long long>(syscallRip));
            j += b;
            if (!syscallModulePathUtf8.empty()) {
                j += ",\"sectionPath\":\"";
                changmen::jsonutil::AppendJsonEscaped(j, syscallModulePathUtf8);
                j += '\"';
            }
        }
        if (evt.Source == 8) {
            char b[32];
            j += ",\"dllFlags\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(dllFlags));
            j += b;
            j += ",\"dllReasonBits\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(dllReasonBits));
            j += b;
            j += ",\"dllConfidenceScore\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(dllConfidenceScore));
            j += b;
            j += ",\"dllSignatureLevel\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(dllSignatureLevel));
            j += b;
            j += ",\"dllSignatureType\":";
            sprintf_s(b, "%lu", static_cast<unsigned long>(dllSignatureType));
            j += b;
            if (!dllBaseNameUtf8.empty()) {
                j += ",\"dllBaseName\":\"";
                changmen::jsonutil::AppendJsonEscaped(j, dllBaseNameUtf8);
                j += '\"';
            }
        }
        j += '}';
        return j;
    }

    void RunShipper(std::mutex& mu, std::deque<std::string>& pending, const std::wstring& baseUrl, const std::string& apiKey,
        changmen::Outbox& outbox, bool quietCloudConsole) {
        using namespace std::chrono_literals;
        try {
            try {
                if (!quietCloudConsole) {
                    LogCloudHealthProbe(baseUrl);
                }
            }
            catch (const std::exception& ex) {
                AgentWriteStderrA(std::string("[CHANGMEN][WARN] health probe exception: ") + ex.what());
            }
            catch (...) {
                AgentWriteStderrA("[CHANGMEN][WARN] health probe unknown exception");
            }

            changmen::HttpTransport http;
            int backoffMs = 1000;
            std::atomic<bool> loggedFirstIngestOk{ false };
            std::atomic<bool> loggedFirstIngestFail{ false };
            while (!g_stop) {
                std::vector<std::string> batch;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    while (batch.size() < kIngestBatchSize && !pending.empty()) {
                        batch.push_back(std::move(pending.front()));
                        pending.pop_front();
                    }
                }
                if (batch.empty()) {
                    Sleep(200);
                    continue;
                }

                // Build request body with a single allocation (best-effort).
                size_t reserveBytes = 32;
                for (const auto& s : batch) {
                    reserveBytes += s.size() + 1;
                }
                std::string body;
                body.reserve(reserveBytes);
                body += "{\"events\":[";
                for (size_t i = 0; i < batch.size(); ++i) {
                    if (i) {
                        body += ',';
                    }
                    body += batch[i];
                }
                body += "]}";

                std::wstring url = baseUrl + L"/v1/ingest/batch";
                DWORD st = 0;
                std::string resp;
                if (http.PostJson(url, apiKey, body, st, resp) && st == 200) {
                    if (!quietCloudConsole && !loggedFirstIngestOk.exchange(true)) {
                        AgentWriteStdoutW(
                            L"[CHANGMEN][INFO] 事件上报已打通: POST /v1/ingest/batch HTTP=200（API Key 与 ingest 路由正常）");
                    }
                    if (quietCloudConsole) {
                        loggedFirstIngestOk.store(true);
                    }
                    loggedFirstIngestFail.store(false);
                    backoffMs = 1000;
                    // If there's more backlog, keep draining aggressively (no sleep here).
                    continue;
                }
                if (!loggedFirstIngestFail.exchange(true)) {
                    wchar_t w[192]{};
                    swprintf_s(w, L"[CHANGMEN][WARN] 事件上报失败: POST /v1/ingest/batch HTTP=%lu"
                        L"（常见: 401=密钥不对；404=URL 路径错；0=连不上服务端）",
                        static_cast<unsigned long>(st));
                    AgentWriteStdoutW(w);
                }
                outbox.AppendLines(batch);
                Sleep(static_cast<DWORD>(backoffMs));
                backoffMs = (std::min)(backoffMs * 2, 60000);
            }
        }
        catch (const std::exception& ex) {
            AgentWriteStderrA(std::string("[CHANGMEN][ERR] shipper std::exception: ") + ex.what());
        }
        catch (...) {
            AgentWriteStderrA("[CHANGMEN][ERR] shipper unknown exception");
        }
    }

    void RunPoller(const std::wstring& baseUrl, const std::string& apiKey, const std::string& agentId,
        bool quietCloudConsole) {
        using namespace std::chrono_literals;
        try {
            // Let the main reader thread print a few lines before the first network poll (reduces console interleaving).
            Sleep(1500);
            changmen::HttpTransport http;
            int64_t since = LoadCommandCursor();
            while (!g_stop) {
                if (!baseUrl.empty() && !apiKey.empty()) {
                    std::wstring url = baseUrl + L"/v1/commands?agentId=" +
                        changmen::jsonutil::WidenUtf8(changmen::jsonutil::UrlEncodeUtf8(agentId)) + L"&since=";
                    {
                        wchar_t n[32]{};
                        swprintf_s(n, L"%lld", static_cast<long long>(since));
                        url += n;
                    }
                    DWORD st = 0;
                    std::string resp;
                    const bool cmdNetOk = http.Get(url, apiKey, st, resp);
                    if (cmdNetOk && st == 200) {
                        const int64_t sinceBefore = since;
                        int64_t nextCursor = since;
                        std::vector<changmen::CloudCommand> cmds;
                        changmen::ParseCommandsJson(resp, nextCursor, cmds);
                        for (const auto& c : cmds) {
                            if (c.type != "REFRESH_POLICY") {
                                continue;
                            }
                            if (!quietCloudConsole) {
                                wchar_t line[512]{};
                                if (!c.policyUrl.empty()) {
                                    swprintf_s(line, L"[CHANGMEN][CMD] REFRESH_POLICY id=%lld policyUrl=%s",
                                        static_cast<long long>(c.id),
                                        changmen::jsonutil::WidenUtf8(c.policyUrl).c_str());
                                }
                                else {
                                    swprintf_s(line, L"[CHANGMEN][CMD] REFRESH_POLICY id=%lld",
                                        static_cast<long long>(c.id));
                                }
                                AgentWriteStdoutW(line);
                            }
                            else {
                                wchar_t line[128]{};
                                swprintf_s(line, L"[CHANGMEN][CMD] REFRESH_POLICY id=%lld（详情: CHANGMEN_VERBOSE=1）",
                                    static_cast<long long>(c.id));
                                AgentWriteStdoutW(line);
                            }
                            if (!c.policyUrl.empty()) {
                                std::wstring policyW = changmen::jsonutil::WidenUtf8(c.policyUrl);
                                DWORD pst = 0;
                                std::string body;
                                if (http.GetAnonymous(policyW, pst, body)) {
                                    if (!quietCloudConsole) {
                                        wchar_t hdr[160]{};
                                        swprintf_s(hdr, L"[CHANGMEN][CMD] policy fetch_http=%lu bytes=%zu\n",
                                            static_cast<unsigned long>(pst), body.size());
                                        AgentWriteStdoutW(hdr);
                                        if (body.size() > 200) {
                                            AgentWriteStdoutW(L"[CHANGMEN][POLICY_PREVIEW] " +
                                                changmen::jsonutil::WidenUtf8(body.substr(0, 200)) + L"...");
                                        }
                                        else {
                                            AgentWriteStdoutW(L"[CHANGMEN][POLICY_PREVIEW] " +
                                                changmen::jsonutil::WidenUtf8(body));
                                        }
                                    }
                                }
                                else {
                                    AgentWriteStdoutW(L"[CHANGMEN][CMD] policy fetch_failed");
                                }
                            }
                            else {
                                AgentWriteStdoutW(L"[CHANGMEN][CMD] REFRESH_POLICY (no policyUrl)");
                            }
                            wchar_t cmdId[32]{};
                            swprintf_s(cmdId, L"%lld", static_cast<long long>(c.id));
                            std::wstring ackUrl = baseUrl + L"/v1/commands/" + cmdId + L"/ack";
                            std::string ackBody = R"({"status":"ok"})";
                            DWORD ast = 0;
                            std::string aresp;
                            if (http.PostJson(ackUrl, apiKey, ackBody, ast, aresp)) {
                                if (!quietCloudConsole) {
                                    wchar_t al[96]{};
                                    swprintf_s(al, L"[CHANGMEN][CMD] ack http=%lu", static_cast<unsigned long>(ast));
                                    AgentWriteStdoutW(al);
                                }
                            }
                        }
                        since = nextCursor;
                        SaveCommandCursor(since);
                        if (!quietCloudConsole) {
                            wchar_t pi[320]{};
                            swprintf_s(pi,
                                L"[CHANGMEN][INFO] 指令轮询: GET /v1/commands HTTP=200, sinceWas=%lld, nextCursor=%lld, "
                                L"commandsInBatch=%zu",
                                static_cast<long long>(sinceBefore), static_cast<long long>(since), cmds.size());
                            AgentWriteStdoutW(pi);
                        }
                    }
                    else {
                        wchar_t pe[192]{};
                        swprintf_s(pe, L"[CHANGMEN][WARN] 指令轮询失败: GET /v1/commands HTTP=%lu"
                            L"（401=API Key 错；404=路由错；0=网络/URL 不可达）",
                            static_cast<unsigned long>(st));
                        AgentWriteStdoutW(pe);
                    }
                }
                for (int i = 0; i < 300 && !g_stop; ++i) {
                    Sleep(100);
                }
            }
        }
        catch (const std::exception& ex) {
            AgentWriteStderrA(std::string("[CHANGMEN][ERR] poller std::exception: ") + ex.what());
        }
        catch (...) {
            AgentWriteStderrA("[CHANGMEN][ERR] poller unknown exception");
        }
    }

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    AgentInitLogCs();
    SetUnhandledExceptionFilter(AgentUnhandledExceptionFilter);
    struct LogCsShutdownGuard {
        ~LogCsShutdownGuard() {
            AgentShutdownLogCs();
        }
    } logCsGuard;
    OutputDebugStringA("[CHANGMEN] wmain enter\n");
    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    bool localOnly = false;
    bool tuiMode = false;
    bool wfpPolicyMode = false;
    bool wfpEnable = false;
    bool wfpRemoveOne = false;
    bool wfpListRules = false;
    std::wstring wfpRemoteIp = L"*";
    USHORT wfpRemotePort = 0;
    bool killMode = false;
    unsigned long long killPid = 0;
    bool clearLocalWhitelist = false;
    std::vector<std::wstring> positional;
    for (int i = 1; i < argc; ++i) {
        if (!argv[i]) {
            continue;
        }
        if (wcscmp(argv[i], L"--local-only") == 0) {
            localOnly = true;
        } else if (wcscmp(argv[i], L"--tui") == 0) {
            tuiMode = true;
        } else if (wcscmp(argv[i], L"--kill-pid") == 0 && (i + 1) < argc) {
            killMode = true;
            killPid = _wcstoui64(argv[++i], nullptr, 10);
        } else if (wcscmp(argv[i], L"--clear-local-whitelist") == 0) {
            clearLocalWhitelist = true;
        } else if (wcscmp(argv[i], L"--wfp-block") == 0 && (i + 2) < argc) {
            wfpPolicyMode = true;
            wfpEnable = true;
            wfpRemoteIp = argv[++i];
            wfpRemotePort = static_cast<USHORT>(_wtoi(argv[++i]));
        } else if (wcscmp(argv[i], L"--wfp-unblock-all") == 0) {
            wfpPolicyMode = true;
            wfpEnable = false;
            wfpRemoteIp = L"*";
            wfpRemotePort = 0;
        } else if (wcscmp(argv[i], L"--wfp-unblock") == 0 && (i + 2) < argc) {
            wfpPolicyMode = true;
            wfpRemoveOne = true;
            wfpRemoteIp = argv[++i];
            wfpRemotePort = static_cast<USHORT>(_wtoi(argv[++i]));
        } else if (wcscmp(argv[i], L"--wfp-list-block") == 0) {
            wfpPolicyMode = true;
            wfpListRules = true;
        }
        else {
            positional.push_back(argv[i]);
        }
    }

    std::wstring serviceName = L"ChangmenDriver";
    std::wstring devicePath = L"\\\\.\\ChangmenEDR";
    if (wfpPolicyMode) {
        devicePath = L"\\\\.\\MY_WFP_SYM_NAME";
    }
    if (positional.size() >= 1) {
        serviceName = positional[0];
    }
    if (positional.size() >= 2) {
        devicePath = positional[1];
    }

    if (wfpPolicyMode) {
        HANDLE hPolicyDevice = changmen::DriverClient::OpenDevice(devicePath);
        if (hPolicyDevice == INVALID_HANDLE_VALUE) {
            AgentWriteStdoutW(L"[CHANGMEN][ERR] 打开WFP设备失败: " + devicePath);
            return 2;
        }

        bool ok = false;
        if (wfpListRules) {
            std::vector<WFP_BLOCK_RULE_ITEM> rules;
            ok = changmen::DriverClient::ListWfpBlockRules(hPolicyDevice, rules);
            if (ok) {
                wchar_t line[128]{};
                swprintf_s(line, L"[CHANGMEN][OK] WFP block rules: %zu", rules.size());
                AgentWriteStdoutW(line);
                for (const auto& r : rules) {
                    wchar_t one[128]{};
                    swprintf_s(one, L"  - %u.%u.%u.%u:%u",
                               (r.RemoteIp >> 24) & 0xFF, (r.RemoteIp >> 16) & 0xFF, (r.RemoteIp >> 8) & 0xFF,
                               r.RemoteIp & 0xFF, static_cast<unsigned>(r.RemotePort));
                    AgentWriteStdoutW(one);
                }
            }
        } else if (wfpRemoveOne) {
            ok = changmen::DriverClient::RemoveWfpBlockRule(hPolicyDevice, wfpRemoteIp, wfpRemotePort);
        } else {
            ok = changmen::DriverClient::SetWfpBlockRule(hPolicyDevice, wfpEnable, wfpRemoteIp, wfpRemotePort);
        }
        changmen::DriverClient::CloseDevice(hPolicyDevice);

        if (!ok) {
            AgentWriteStdoutW(L"[CHANGMEN][ERR] 下发WFP阻断策略失败");
            return 3;
        }

        if (wfpListRules) {
            // already printed above
        } else if (wfpRemoveOne) {
            wchar_t wf[256]{};
            swprintf_s(wf, L"[CHANGMEN][OK] 已删除WFP阻断规则 remoteIp=%ls remotePort=%u", wfpRemoteIp.c_str(),
                       static_cast<unsigned>(wfpRemotePort));
            AgentWriteStdoutW(wf);
        } else if (wfpEnable) {
            wchar_t wf[256]{};
            swprintf_s(wf, L"[CHANGMEN][OK] 已下发WFP阻断策略 remoteIp=%ls remotePort=%u", wfpRemoteIp.c_str(),
                static_cast<unsigned>(wfpRemotePort));
            AgentWriteStdoutW(wf);
        } else {
            AgentWriteStdoutW(L"[CHANGMEN][OK] 已关闭WFP阻断策略");
        }
        return 0;
    }

    std::wstring baseUrl = EnvBaseUrl();
    std::string apiKey = EnvApiKeyUtf8();
    std::string agentId = LoadOrCreateAgentId();
    std::string host = ComputerNameUtf8();
    const bool disablePoller = EnvDisablePoller();

    const bool cloudEnabled = !localOnly && !baseUrl.empty() && !apiKey.empty();
    const bool verboseConsole = EnvVerboseConsole();
    const bool quietCloudConsole = cloudEnabled && !verboseConsole;
    const bool localDetectEnabled = EnvVarTruthy(L"CHANGMEN_LOCAL_DETECT", !cloudEnabled);
    const bool tuiInteractive = false;
    const bool runtimeVerboseConsole = verboseConsole && !tuiInteractive;

    changmen::local_detect::LocalFindingsSink localSink;
    changmen::sleepmask::SleepMaskScanner sleepMaskScanner;
    if (localDetectEnabled) {
        localSink.ConfigurePath(EnvFindingsPath());
        changmen::local_detect::LocalDetectInit();
        sleepMaskScanner.Start([&localSink](const changmen::sleepmask::ScanEvidence& e) {
            changmen::local_detect::OnSleepMaskStackSignal(
                localSink, e.pid, e.tid, e.rip, e.rsp, e.ret, e.protect, e.memType, e.ripExec, e.ripImage, e.retExec, e.retImage);
        });
    }
    localSink.SetConsoleHintEnabled(false);

    AgentWriteStdoutW(L"=== CHANGMEN Agent ===");
    AgentWriteStdoutW(std::wstring(L"[CHANGMEN][INFO] BuildTag: ") + kAgentBuildTag + L" | compiled: " +
                      changmen::jsonutil::WidenUtf8(std::string(__DATE__ " " __TIME__)));
    if ((verboseConsole || !cloudEnabled) && !tuiInteractive) {
        wchar_t tun[192]{};
        swprintf_s(tun, L"[CHANGMEN][INFO] Tunables: ingestBatch=%llu, readRounds=%d, readerSleepMs=%lu",
            static_cast<unsigned long long>(kIngestBatchSize), static_cast<int>(kReadRoundsPerTick),
            static_cast<unsigned long>(kReaderSleepMs));
        AgentWriteStdoutW(tun);
    } else {
        if (!cloudEnabled) {
            AgentWriteStdoutW(L"[CHANGMEN][INFO] Console: quiet（本地检测启用）");
        } else {
            AgentWriteStdoutW(L"[CHANGMEN][INFO] Console: quiet（事件请用 cloud/web 浏览）；设置 CHANGMEN_VERBOSE=1 打印 MON/EVT 明细");
        }
    }
    AgentWriteStdoutW(L"[CHANGMEN][INFO] Device: " + devicePath);
    AgentWriteStdoutW(std::wstring(L"[CHANGMEN][INFO] Cloud: ") + (cloudEnabled ? L"enabled" : L"disabled"));
    AgentWriteStdoutW(std::wstring(L"[CHANGMEN][INFO] LocalDetect: ") + (localDetectEnabled ? L"enabled" : L"disabled"));
    AgentWriteStdoutW(std::wstring(L"[CHANGMEN][INFO] Poller: ") + (disablePoller ? L"disabled" : L"enabled"));
    if (localDetectEnabled) {
        AgentWriteStdoutW(L"[CHANGMEN][INFO] LocalPolicy: " + changmen::local_policy::LocalPolicy::DefaultPolicyPath());
    }

    if (clearLocalWhitelist && localDetectEnabled) {
        changmen::local_detect::LocalDetectClearPersistentWhitelist();
        AgentWriteStdoutW(L"[CHANGMEN][OK] 已清空本地持久化白名单（local_whitelist.jsonl）");
    }

    // 明确展示WFP驱动可见性，避免误以为已自动联动
    if ((verboseConsole || !cloudEnabled) && !tuiInteractive) {
        HANDLE hWfpProbe = changmen::DriverClient::OpenDevice(L"\\\\.\\MY_WFP_SYM_NAME");
        if (hWfpProbe != INVALID_HANDLE_VALUE) {
            AgentWriteStdoutW(L"[CHANGMEN][INFO] WFP device detected: \\\\.\\MY_WFP_SYM_NAME");
            changmen::DriverClient::CloseDevice(hWfpProbe);
        } else {
            AgentWriteStdoutW(L"[CHANGMEN][WARN] WFP device not detected: \\\\.\\MY_WFP_SYM_NAME");
        }
        AgentWriteStdoutW(
            L"[CHANGMEN][INFO] WFP policy cmd: --wfp-block <ip|*> <port> | --wfp-unblock <ip|*> <port> | --wfp-unblock-all | "
            L"--wfp-list-block");
    }

    HANDLE hDevice = changmen::DriverClient::OpenDevice(devicePath);
    if (hDevice == INVALID_HANDLE_VALUE) {
        AgentWriteStdoutW(L"[CHANGMEN][ERR] CreateFile failed");
        return 1;
    }

    if (killMode) {
        const unsigned long long selfPid = static_cast<unsigned long long>(GetCurrentProcessId());
        if (killPid == 0 || killPid == 4) {
            AgentWriteStdoutW(L"[CHANGMEN][ERR] 拒绝关闭关键PID（0/4）");
            changmen::DriverClient::CloseDevice(hDevice);
            return 10;
        }
        if (killPid == selfPid) {
            AgentWriteStdoutW(L"[CHANGMEN][ERR] 拒绝关闭自身进程（请直接 Ctrl+C 退出）");
            changmen::DriverClient::CloseDevice(hDevice);
            return 10;
        }
        LONG ntStatus = 0;
        const bool ok = changmen::DriverClient::TerminateProcessByPid(hDevice, static_cast<ULONG64>(killPid), ntStatus);
        changmen::DriverClient::CloseDevice(hDevice);
        if (!ok) {
            const DWORD le = GetLastError();
            wchar_t err[160]{};
            swprintf_s(err, L"[CHANGMEN][ERR] 关闭进程失败: DeviceIoControl 调用失败 lastError=%lu", le);
            AgentWriteStdoutW(err);
            return 11;
        }
        if (ntStatus < 0) {
            wchar_t buf[128]{};
            swprintf_s(buf, L"[CHANGMEN][ERR] 关闭进程失败: NtStatus=0x%08lX", static_cast<unsigned long>(ntStatus));
            AgentWriteStdoutW(buf);
            return 12;
        }
        wchar_t okKill[128]{};
        swprintf_s(okKill, L"[CHANGMEN][OK] 已请求内核结束进程 pid=%llu NtStatus=0",
            static_cast<unsigned long long>(killPid));
        AgentWriteStdoutW(okKill);
        return 0;
    }

    std::deque<std::string> pending;
    std::mutex pendingMu;
    std::deque<std::string> pendingWfp;
    std::mutex pendingWfpMu;
    changmen::Outbox outbox(OutboxPathFromEnv());
    outbox.LoadInto(pending, true);

    std::thread poller;
    changmen::HttpTransport inlineHttp;
    int inlineBackoffMs = 1000;
    bool loggedFirstIngestOk = false;
    bool loggedFirstIngestFail = false;
    if (cloudEnabled) {
        if (quietCloudConsole) {
            AgentWriteStdoutW(L"[CHANGMEN][INFO] Cloud: baseUrl=" + baseUrl + L" | AgentId=" +
                              changmen::jsonutil::WidenUtf8(agentId) + L" | poller=" +
                              (disablePoller ? L"off" : L"on(~30s)") + L" | CHANGMEN_VERBOSE=1 打印网络/指令明细");
        } else {
            AgentWriteStdoutW(L"[CHANGMEN][INFO] Cloud baseUrl: " + baseUrl);
            AgentWriteStdoutW(L"[CHANGMEN][INFO] AgentId: " + changmen::jsonutil::WidenUtf8(agentId));
            AgentWriteStdoutW(L"[CHANGMEN][INFO] health probe runs in main thread (GET /health)");
            LogCloudHealthProbe(baseUrl);
            if (disablePoller) {
                AgentWriteStdoutW(L"[CHANGMEN][INFO] 使用主线程同步上报（poller 已禁用，可设置 CHANGMEN_DISABLE_POLLER=0 开启）");
            } else {
                AgentWriteStdoutW(L"[CHANGMEN][INFO] 使用主线程同步上报 + 指令轮询线程（约每 30s 拉一次 /v1/commands）");
            }
        }
        if (!disablePoller) {
            poller = std::thread(RunPoller, std::cref(baseUrl), std::cref(apiKey), std::cref(agentId), quietCloudConsole);
        }
        // Defer minifilter ingest thread until after the first main-loop tick so FltLib/CRT init
        // does not race with the first EDR IOCTL batch (avoids intermittent MSVCP140 AVs).
    }

    // Keep buffer moderately large to balance throughput and stability.
    std::vector<UCHAR> eventBuffer(sizeof(changmen::edr::EdrEventRecord) * 1024);

    UINT64 mainLoopTick = 0;
    bool filterIngestStarted = false;
    bool wfpTelemetryStarted = false;
    auto AgentLoop = [&]() {
      while (!g_stop) {
        if ((cloudEnabled || localDetectEnabled) && mainLoopTick > 0) {
            if (!filterIngestStarted) {
                changmen::filter_ingest::StartFilterIngestThread(g_stop, cloudEnabled, localDetectEnabled, agentId, host, pending,
                    pendingMu, kMaxPendingEvents, localDetectEnabled ? &localSink : nullptr);
                filterIngestStarted = true;
            }
            if (!wfpTelemetryStarted) {
                changmen::wfp_telemetry::StartWfpTelemetryThread(g_stop, cloudEnabled, localDetectEnabled, runtimeVerboseConsole, agentId,
                    host, pendingWfp, pendingWfpMu, kMaxWfpPendingEvents, localDetectEnabled ? &localSink : nullptr);
                wfpTelemetryStarted = true;
            }
        }
        changmen::edr::EdrPingResponse ping{};
        changmen::edr::EdrStatistics stats{};
        DWORD returned = 0;
        if ((verboseConsole || !cloudEnabled) && !tuiInteractive) {
            const bool gotPing = changmen::DriverClient::Ping(hDevice, ping);
            const bool gotStats = changmen::DriverClient::GetStats(hDevice, stats);
            if (gotPing || gotStats) {
                wchar_t mon[512]{};
                if (gotPing && gotStats) {
                    swprintf_s(mon, L"\n[CHANGMEN][MON] queueDepth=%lu pushed=%lu drained=%lu dropped=%lu",
                               ping.QueueDepth, stats.TotalPushed, stats.TotalDrained, stats.TotalDropped);
                } else if (gotPing) {
                    swprintf_s(mon, L"\n[CHANGMEN][MON] queueDepth=%lu", ping.QueueDepth);
                } else {
                    swprintf_s(mon, L"\n[CHANGMEN][MON] pushed=%lu drained=%lu dropped=%lu",
                               stats.TotalPushed, stats.TotalDrained, stats.TotalDropped);
                }
                AgentWriteStdoutW(mon);
            }
        } else {
            // Still call Ping/Stats internally if we later add quiet telemetry counters.
            (void)changmen::DriverClient::Ping(hDevice, ping);
            (void)changmen::DriverClient::GetStats(hDevice, stats);
        }

        int rounds = 0;
        DWORD totalBytes = 0;
        DWORD totalCount = 0;
        DWORD printed = 0;

        while (rounds < kReadRoundsPerTick) {
            returned = 0;
            if (!changmen::DriverClient::ReadEvents(hDevice, eventBuffer, returned)) {
                break;
            }
            if (returned == 0) {
                break;
            }
            if (returned > static_cast<DWORD>(eventBuffer.size())) {
                AgentWriteStderrA("[CHANGMEN][WARN] IOCTL returned more bytes than buffer; clamping to buffer size");
                returned = static_cast<DWORD>(eventBuffer.size());
            }
            totalBytes += returned;
            const size_t recordSize = sizeof(changmen::edr::EdrEventRecord);
            totalCount += returned / static_cast<DWORD>(recordSize);
            rounds++;

            try {
                changmen::DriverClient::ForEachSimpleEvent(eventBuffer, returned,
                    [&](const UCHAR* eventData, ULONG dataSize, ULONG seq) {
                        if (dataSize < sizeof(changmen::edr::EdrSimpleEvent)) {
                            return;
                        }
                        const auto* evt = reinterpret_cast<const changmen::edr::EdrSimpleEvent*>(eventData);
                        std::string imagePathUtf8;
                        std::string imageLoadPathUtf8;
                        std::string commandLineUtf8;
                        std::string registryPathUtf8;
                        std::string vadModulePathUtf8;
                        ULONG objectFlags = 0;
                        ULONG objectType = 0;
                        ULONG objectDesiredAccess = 0;
                        ULONG objectOriginalDesiredAccess = 0;
                        ULONG syscallId = 0;
                        ULONG syscallFlags = 0;
                        ULONG syscallReasonCode = 0;
                        ULONG64 syscallRip = 0;
                        std::string syscallModulePathUtf8;
                        ULONG dllFlags = 0;
                        ULONG dllReasonBits = 0;
                        ULONG dllConfidenceScore = 0;
                        ULONG dllSignatureLevel = 0;
                        ULONG dllSignatureType = 0;
                        std::string dllBaseNameUtf8;
                        ULONG vadReasonCode = 0;
                        ULONG vadBuildNumber = 0;
                        ULONG64 vadExpectedBase = 0;
                        ULONG64 vadStart = 0;
                        ULONG64 vadEnd = 0;
                        if (dataSize >= 512) {
                            // Both PROCESS CREATE and IMAGE LOAD extensions are 512 bytes with same tail layout.
                            const auto* tel = reinterpret_cast<const changmen::edr::EdrProcessCreateTelemetry*>(eventData);
                            if (tel->ImagePathChars > 0 && tel->ImagePathChars <= 150) {
                                const std::wstring pathW(tel->ImagePath, tel->ImagePathChars);
                                if (evt->Source == 1) {
                                    imagePathUtf8 = changmen::jsonutil::Utf8FromWide(pathW);
                                } else if (evt->Source == 3 || evt->Source == 8) {
                                    imageLoadPathUtf8 = changmen::jsonutil::Utf8FromWide(pathW);
                                }
                            }
                            if (evt->Source == 1 && tel->CommandLineChars > 0 && tel->CommandLineChars <= 84) {
                                const std::wstring cmdW(tel->CommandLine, tel->CommandLineChars);
                                commandLineUtf8 = changmen::jsonutil::Utf8FromWide(cmdW);
                            }
                            if (evt->Source == 4) {
                                const auto* reg = reinterpret_cast<const changmen::edr::EdrRegistryTelemetry*>(eventData);
                                if (reg->RegistryPathChars > 0 && reg->RegistryPathChars <= 236) {
                                    const std::wstring regW(reg->RegistryPath, reg->RegistryPathChars);
                                    registryPathUtf8 = changmen::jsonutil::Utf8FromWide(regW);
                                }
                            } else if (evt->Source == 6) {
                                const auto* vad = reinterpret_cast<const changmen::edr::EdrVadTelemetry*>(eventData);
                                vadReasonCode = vad->ReasonCode;
                                vadBuildNumber = vad->BuildNumber;
                                vadExpectedBase = vad->ExpectedBase;
                                vadStart = vad->VadStart;
                                vadEnd = vad->VadEnd;
                                if (vad->ModulePathChars > 0 && vad->ModulePathChars <= 218) {
                                    const std::wstring modW(vad->ModulePath, vad->ModulePathChars);
                                    vadModulePathUtf8 = changmen::jsonutil::Utf8FromWide(modW);
                                }
                            } else if (evt->Source == 5) {
                                const auto* obj = reinterpret_cast<const changmen::edr::EdrObjectTelemetry*>(eventData);
                                objectFlags = obj->Flags;
                                objectType = obj->ObjectType;
                                objectDesiredAccess = obj->DesiredAccess;
                                objectOriginalDesiredAccess = obj->OriginalDesiredAccess;
                            } else if (evt->Source == 7) {
                                const auto* sc = reinterpret_cast<const changmen::edr::EdrSyscallTelemetry*>(eventData);
                                syscallId = sc->SyscallId;
                                syscallFlags = sc->Flags;
                                syscallReasonCode = sc->ReasonCode;
                                syscallRip = sc->Rip;
                                if (sc->ModulePathChars > 0 && sc->ModulePathChars <= 220) {
                                    const std::wstring secW(sc->ModulePath, sc->ModulePathChars);
                                    syscallModulePathUtf8 = changmen::jsonutil::Utf8FromWide(secW);
                                }
                            } else if (evt->Source == 8) {
                                const auto* dll = reinterpret_cast<const changmen::edr::EdrDllHijackTelemetry*>(eventData);
                                dllFlags = dll->Flags;
                                dllReasonBits = dll->ReasonBits;
                                dllConfidenceScore = dll->ConfidenceScore;
                                dllSignatureLevel = dll->SignatureLevel;
                                dllSignatureType = dll->SignatureType;
                                if (dll->BaseNameChars > 0 && dll->BaseNameChars <= 32) {
                                    const std::wstring bnW(dll->BaseName, dll->BaseNameChars);
                                    dllBaseNameUtf8 = changmen::jsonutil::Utf8FromWide(bnW);
                                }
                            }
                        }
                        if (localDetectEnabled && evt->Source == 1 && evt->Action == 1) {
                            changmen::local_detect::OnEdrProcessCreate(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                static_cast<unsigned long long>(evt->RelatedId),
                                static_cast<unsigned long long>(evt->CreatorProcessId),
                                imagePathUtf8);
                            changmen::local_detect::OnEdrProcessCreateCommandLine(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                commandLineUtf8,
                                imagePathUtf8);
                        }
                        if (localDetectEnabled && evt->Source == 3 && evt->Action == 1) {
                            changmen::local_detect::OnEdrImageLoad(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                imageLoadPathUtf8);
                        }
                        if (localDetectEnabled && evt->Source == 4) {
                            changmen::local_detect::OnRegistryWrite(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                static_cast<unsigned long long>(evt->Action),
                                registryPathUtf8);
                        }
                        if (localDetectEnabled && evt->Source == 2 && evt->Action == 1) {
                            changmen::local_detect::OnRemoteThreadCreate(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                static_cast<unsigned long long>(evt->CreatorProcessId),
                                static_cast<unsigned long long>(evt->RelatedId));
                        }
                        if (localDetectEnabled && evt->Source == 6) {
                            changmen::local_detect::OnVadSignal(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                static_cast<unsigned long long>(vadReasonCode),
                                static_cast<unsigned long long>(evt->Action),
                                static_cast<unsigned long long>(vadBuildNumber),
                                static_cast<unsigned long long>(vadExpectedBase),
                                static_cast<unsigned long long>(vadStart),
                                static_cast<unsigned long long>(vadEnd),
                                vadModulePathUtf8);
                        }
                        if (localDetectEnabled && evt->Source == 5) {
                            changmen::local_detect::OnObjectProcessAccess(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                static_cast<unsigned long long>(evt->RelatedId),
                                static_cast<unsigned long long>(objectType),
                                static_cast<unsigned long long>(objectDesiredAccess),
                                static_cast<unsigned long long>(objectOriginalDesiredAccess),
                                static_cast<unsigned long long>(objectFlags));
                        }
                        if (localDetectEnabled && evt->Source == 7) {
                            changmen::local_detect::OnSyscallSignal(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                static_cast<unsigned long long>(evt->RelatedId),
                                static_cast<unsigned long long>(syscallId),
                                static_cast<unsigned long long>(syscallReasonCode),
                                static_cast<unsigned long long>(syscallFlags),
                                static_cast<unsigned long long>(syscallRip),
                                syscallModulePathUtf8);
                            if (syscallReasonCode == 4 || syscallReasonCode == 5 || syscallReasonCode == 6 ||
                                syscallReasonCode == 7 || syscallReasonCode == 8 || syscallReasonCode == 9) {
                                sleepMaskScanner.NotifySuspiciousPid(static_cast<unsigned long long>(evt->ProcessId));
                                if (evt->RelatedId != 0) {
                                    sleepMaskScanner.NotifySuspiciousPid(static_cast<unsigned long long>(evt->RelatedId));
                                }
                            }
                        }
                        if (localDetectEnabled && evt->Source == 8) {
                            changmen::local_detect::OnDllHijackSignal(
                                localSink,
                                static_cast<unsigned long long>(evt->ProcessId),
                                imageLoadPathUtf8,
                                dllBaseNameUtf8,
                                static_cast<unsigned long long>(dllSignatureLevel),
                                static_cast<unsigned long long>(dllSignatureType),
                                static_cast<unsigned long long>(dllFlags),
                                static_cast<unsigned long long>(dllReasonBits),
                                static_cast<unsigned long long>(dllConfidenceScore));
                        }
                        // Logging is expensive; keep it tiny when cloud is enabled.
                        const DWORD printBudget = cloudEnabled ? kMaxEventPrintPerTick : 20;
                        const bool allowPrint = (runtimeVerboseConsole || !cloudEnabled) && !tuiInteractive;
                        if (allowPrint && (evt->Source == 1 || printed < printBudget)) {
                            wchar_t ev[512]{};
                            swprintf_s(ev, L"  [CHANGMEN][EVT] %hs %hs pid=%llu related=%llu",
                                       SourceToText(evt->Source), ActionToText(evt->Source, evt->Action),
                                       static_cast<unsigned long long>(evt->ProcessId),
                                       static_cast<unsigned long long>(evt->RelatedId));
                            AgentWriteStdoutW(ev);
                            printed++;
                        }
                        if (!cloudEnabled) {
                            return;
                        }
                        try {
                            std::string j = BuildEventJson(agentId, host, *evt, seq, imagePathUtf8, commandLineUtf8,
                                vadModulePathUtf8, vadReasonCode, vadBuildNumber, vadExpectedBase, vadStart, vadEnd,
                                syscallId, syscallFlags, syscallReasonCode, syscallRip, syscallModulePathUtf8,
                                dllBaseNameUtf8, dllFlags, dllReasonBits, dllConfidenceScore, dllSignatureLevel, dllSignatureType);
                            std::lock_guard<std::mutex> lk(pendingMu);
                            if (pending.size() >= kMaxPendingEvents) {
                                g_pendingDropped.fetch_add(1, std::memory_order_relaxed);
                                if (!g_loggedPendingCap.exchange(true)) {
                                    wchar_t capW[192]{};
                                    swprintf_s(capW, L"[CHANGMEN][WARN] pending queue cap hit (%llu); dropping events until shipper drains",
                                        static_cast<unsigned long long>(kMaxPendingEvents));
                                    AgentWriteStdoutW(capW);
                                }
                                return;
                            }
                            pending.push_back(std::move(j));
                        }
                        catch (const std::bad_alloc&) {
                            AgentWriteStderrA(
                                "[CHANGMEN][ERR] bad_alloc while enqueueing event JSON");
                        }
                        catch (const std::exception& ex) {
                            AgentWriteStderrA(std::string("[CHANGMEN][ERR] enqueue exception: ") +
                                ex.what());
                        }
                        catch (...) {
                            AgentWriteStderrA("[CHANGMEN][ERR] enqueue unknown exception");
                        }
                    });
            }
            catch (const std::exception& ex) {
                AgentWriteStderrA(std::string("[CHANGMEN][ERR] event parse loop std::exception: ") + ex.what());
            }
            catch (...) {
                AgentWriteStderrA("[CHANGMEN][ERR] event parse loop unknown exception");
            }
        }

        if ((verboseConsole || !cloudEnabled) && !tuiInteractive) {
            wchar_t sumBuf[160]{};
            swprintf_s(sumBuf, L"[CHANGMEN][OK] IOCTL EVENTS: bytes=%lu, count=%lu, rounds=%d", totalBytes, totalCount,
                static_cast<int>(rounds));
            AgentWriteStdoutW(sumBuf);
        }

        if (cloudEnabled) {
            std::vector<std::string> batch;
            {
                std::lock_guard<std::mutex> lkWfp(pendingWfpMu);
                std::lock_guard<std::mutex> lk(pendingMu);
                std::size_t wfpBudget = 0;
                while (batch.size() < kIngestBatchSize && wfpBudget < kWfpIngestBudgetPerBatch && !pendingWfp.empty()) {
                    batch.push_back(std::move(pendingWfp.front()));
                    pendingWfp.pop_front();
                    ++wfpBudget;
                }
                while (batch.size() < kIngestBatchSize && !pending.empty()) {
                    batch.push_back(std::move(pending.front()));
                    pending.pop_front();
                }
            }
            if (!batch.empty()) {
            std::string body = "{\"events\":[";
            for (size_t i = 0; i < batch.size(); ++i) {
                if (i) {
                    body += ',';
                }
                body += batch[i];
            }
            body += "]}";

            DWORD st = 0;
            std::string resp;
            const std::wstring url = baseUrl + L"/v1/ingest/batch";
            if (inlineHttp.PostJson(url, apiKey, body, st, resp) && st == 200) {
                if (!loggedFirstIngestOk) {
                    if (!quietCloudConsole) {
                        AgentWriteStdoutW(
                            L"[CHANGMEN][INFO] 事件上报已打通: POST /v1/ingest/batch HTTP=200（主线程同步上报）");
                    }
                    loggedFirstIngestOk = true;
                }
                loggedFirstIngestFail = false;
                inlineBackoffMs = 1000;
            } else {
                if (!loggedFirstIngestFail) {
                    wchar_t w[160]{};
                    swprintf_s(w, L"[CHANGMEN][WARN] 事件上报失败: POST /v1/ingest/batch HTTP=%lu",
                        static_cast<unsigned long>(st));
                    AgentWriteStdoutW(w);
                    loggedFirstIngestFail = true;
                }
                outbox.AppendLines(batch);
                Sleep(static_cast<DWORD>(inlineBackoffMs));
                inlineBackoffMs = (std::min)(inlineBackoffMs * 2, 60000);
            }
            }
        }

        mainLoopTick++;
        Sleep(kReaderSleepMs);
      }
    };

    if (tuiMode) {
        AgentWriteStdoutW(L"[CHANGMEN][WARN] --tui 已禁用（TUI 依赖已移除），自动使用普通控制台模式");
    }
    AgentLoop();

    changmen::wfp_telemetry::JoinWfpTelemetryThread();
    changmen::filter_ingest::JoinFilterIngestThread();
    sleepMaskScanner.Stop();
    changmen::DriverClient::CloseDevice(hDevice);
    if (localDetectEnabled) {
        changmen::local_detect::LocalDetectShutdown();
    }
    g_stop = true;
    if (poller.joinable()) {
        poller.join();
    }
    return 0;
}
