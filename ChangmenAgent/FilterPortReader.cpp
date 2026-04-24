#include "FilterPortReader.h"
#include "ChangmenFilterEdrEvents.h"
#include "ChangmenIngestConstants.h"
#include "CloudJson.h"
#include "LocalFindings.h"

#include <fltUser.h>
#include <atomic>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>

namespace {

void AppendJsonI32(std::string& j, int v) {
    char b[16];
    sprintf_s(b, "%d", v);
    j += b;
}

void AppendJsonU64(std::string& j, unsigned long long v) {
    char b[24];
    sprintf_s(b, "%llu", v);
    j += b;
}

} // namespace

#pragma comment(lib, "FltLib.lib")

namespace changmen::filter_ingest {

namespace {

std::mutex g_filterStartMu;
std::thread g_filterThread;

std::mutex g_filterPortMu;
HANDLE g_filterPortForShutdown = INVALID_HANDLE_VALUE;

static void RegisterFilterPortHandle(HANDLE port) {
    std::lock_guard<std::mutex> lk(g_filterPortMu);
    g_filterPortForShutdown = port;
}

static void ClearFilterPortHandle(HANDLE port) {
    std::lock_guard<std::mutex> lk(g_filterPortMu);
    if (g_filterPortForShutdown == port) {
        g_filterPortForShutdown = INVALID_HANDLE_VALUE;
    }
}

static void CloseFilterPortForShutdown() {
    HANDLE h = INVALID_HANDLE_VALUE;
    {
        std::lock_guard<std::mutex> lk(g_filterPortMu);
        h = g_filterPortForShutdown;
        g_filterPortForShutdown = INVALID_HANDLE_VALUE;
    }
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }
}

bool EnvVarTruthy(const wchar_t* name) {
    wchar_t b[32]{};
    if (GetEnvironmentVariableW(name, b, static_cast<DWORD>(std::size(b))) == 0) {
        return true;
    }
    if (wcscmp(b, L"0") == 0 || _wcsicmp(b, L"false") == 0 || _wcsicmp(b, L"off") == 0) {
        return false;
    }
    return true;
}

const char* FileEventTypeToString(ULONG t) {
    switch (t) {
    case EdrEventFileCreate:
        return "FileCreate";
    case EdrEventFileWrite:
        return "FileWrite";
    case EdrEventFileDelete:
        return "FileDelete";
    case EdrEventFileRename:
        return "FileRename";
    case EdrEventFileClose:
        return "FileClose";
    default:
        return "FileUnknown";
    }
}

std::string Iso8601FromKernelTimestamp(const LARGE_INTEGER& ts) {
    FILETIME ft{};
    ft.dwLowDateTime = ts.LowPart;
    ft.dwHighDateTime = static_cast<DWORD>(ts.HighPart);
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) {
        return changmen::jsonutil::Iso8601UtcNow();
    }
    char buf[32];
    sprintf_s(buf, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
        st.wSecond, st.wMilliseconds);
    return buf;
}

std::string BuildMinifilterIngestJson(const std::string& agentId, const std::string& host, const EDR_FILE_EVENT& fe) {
    const EDR_EVENT_HEADER& h = fe.Header;
    std::string j;
    j.reserve(768);
    j += "{\"product\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::ingest::kProduct);
    j += "\",\"sensor\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::ingest::kSensorMinifilter);
    j += "\",\"schemaVersion\":";
    AppendJsonI32(j, changmen::ingest::kSchemaVersion);
    j += ",\"agentId\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, agentId);
    j += "\",\"host\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, host);
    j += "\",\"ts\":\"";
    j += Iso8601FromKernelTimestamp(h.Timestamp);
    j += "\",\"eventType\":\"";
    j += FileEventTypeToString(static_cast<ULONG>(h.EventType));
    j += "\",\"pid\":";
    AppendJsonU64(j, static_cast<unsigned long long>(h.ProcessId));
    j += ",\"related\":";
    AppendJsonU64(j, static_cast<unsigned long long>(h.ThreadId));
    j += ",\"seq\":";
    AppendJsonU64(j, static_cast<unsigned long long>(h.SequenceNumber));
    j += ",\"filePath\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::jsonutil::Utf8FromWideN(fe.FilePath, EDR_MAX_PATH));
    j += "\",\"newFilePath\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::jsonutil::Utf8FromWideN(fe.NewFilePath, EDR_MAX_PATH));
    j += "\",\"processImagePath\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::jsonutil::Utf8FromWideN(fe.ProcessImagePath, EDR_MAX_PATH));
    j += "\",\"detectionFlags\":";
    AppendJsonU64(j, static_cast<unsigned long long>(fe.DetectionFlags));
    j += ",\"detectionScore\":";
    AppendJsonU64(j, static_cast<unsigned long long>(fe.DetectionScore));
    j += ",\"detectionReason\":";
    AppendJsonU64(j, static_cast<unsigned long long>(fe.DetectionReason));
    j += "}";
    return j;
}

struct FilterThreadCtx {
    std::atomic<bool>* stopFlag = nullptr;
    bool cloudEnabled = false;
    bool localDetectEnabled = false;
    std::string agentId;
    std::string host;
    std::deque<std::string>* pending = nullptr;
    std::mutex* pendingMu = nullptr;
    std::size_t maxPending = 0;
    changmen::local_detect::LocalFindingsSink* localSink = nullptr;
};

static void FilterPortThreadProc(FilterThreadCtx ctx) {
    HANDLE port = INVALID_HANDLE_VALUE;
    constexpr DWORD kMsgBytes = static_cast<DWORD>(sizeof(FILTER_MESSAGE_HEADER) + sizeof(EDR_FILE_EVENT));
    alignas(FILTER_MESSAGE_HEADER) BYTE msgBuf[kMsgBytes]{};

    while (!ctx.stopFlag->load(std::memory_order_acquire)) {
        if (!ctx.cloudEnabled && !ctx.localDetectEnabled) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            continue;
        }

        if (port == INVALID_HANDLE_VALUE) {
            HRESULT hr = FilterConnectCommunicationPort(EDR_FILTER_PORT_NAME, 0, nullptr, 0, nullptr, &port);
            if (FAILED(hr) || port == INVALID_HANDLE_VALUE) {
                std::this_thread::sleep_for(std::chrono::seconds(5));
                continue;
            }
            RegisterFilterPortHandle(port);
        }

        auto* msgHeader = reinterpret_cast<FILTER_MESSAGE_HEADER*>(msgBuf);
        ZeroMemory(msgBuf, sizeof(msgBuf));
        HRESULT hr = FilterGetMessage(port, msgHeader, kMsgBytes, nullptr);
        if (FAILED(hr)) {
            if (hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED)) {
                ClearFilterPortHandle(port);
                port = INVALID_HANDLE_VALUE;
                continue;
            }
            if (hr == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)) {
                ClearFilterPortHandle(port);
                CloseHandle(port);
                port = INVALID_HANDLE_VALUE;
            }
            continue;
        }

        auto* fileEvent = reinterpret_cast<EDR_FILE_EVENT*>(msgBuf + sizeof(FILTER_MESSAGE_HEADER));
        std::string json;
        try {
            json = BuildMinifilterIngestJson(ctx.agentId, ctx.host, *fileEvent);
        }
        catch (...) {
            json.clear();
        }

        FILTER_REPLY_HEADER reply{};
        reply.Status = static_cast<NTSTATUS>(0); // STATUS_SUCCESS
        reply.MessageId = msgHeader->MessageId;
        // Win10 26100+ SDK: FILTER_REPLY_HEADER has no ReplyLength; FilterReplyMessage(h, buf, cb) is 3-arg.
        (void)FilterReplyMessage(port, &reply, static_cast<DWORD>(sizeof(reply)));

        if (json.empty()) {
            continue;
        }

        if (ctx.localDetectEnabled && ctx.localSink) {
            const EDR_EVENT_HEADER& h = fileEvent->Header;
            changmen::local_detect::OnMinifilterFile(
                *ctx.localSink,
                FileEventTypeToString(static_cast<ULONG>(h.EventType)),
                static_cast<unsigned long long>(h.ProcessId),
                changmen::jsonutil::Utf8FromWideN(fileEvent->FilePath, EDR_MAX_PATH),
                changmen::jsonutil::Utf8FromWideN(fileEvent->ProcessImagePath, EDR_MAX_PATH),
                static_cast<unsigned long long>(fileEvent->DetectionFlags),
                static_cast<unsigned long long>(fileEvent->DetectionScore),
                static_cast<unsigned long long>(fileEvent->DetectionReason));
        }

        if (ctx.cloudEnabled && ctx.pending && ctx.pendingMu) {
            std::lock_guard<std::mutex> lk(*ctx.pendingMu);
            if (ctx.pending->size() >= ctx.maxPending) {
                continue;
            }
            ctx.pending->push_back(std::move(json));
        }
    }

    if (port != INVALID_HANDLE_VALUE) {
        ClearFilterPortHandle(port);
        CloseHandle(port);
    }
}

} // namespace

bool EnvFilterIngestEnabled() {
    return EnvVarTruthy(L"CHANGMEN_ENABLE_FILTER");
}

void StartFilterIngestThread(std::atomic<bool>& stopFlag, bool cloudEnabled, bool localDetectEnabled, const std::string& agentId,
    const std::string& host, std::deque<std::string>& pending, std::mutex& pendingMu, std::size_t maxPending,
    changmen::local_detect::LocalFindingsSink* localSink) {
    if ((!cloudEnabled && !localDetectEnabled) || !EnvFilterIngestEnabled()) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_filterStartMu);
    if (g_filterThread.joinable()) {
        return;
    }
    FilterThreadCtx ctx;
    ctx.stopFlag = &stopFlag;
    ctx.cloudEnabled = cloudEnabled;
    ctx.localDetectEnabled = localDetectEnabled;
    ctx.agentId = agentId;
    ctx.host = host;
    ctx.pending = &pending;
    ctx.pendingMu = &pendingMu;
    ctx.maxPending = maxPending;
    ctx.localSink = localSink;
    g_filterThread = std::thread(FilterPortThreadProc, std::move(ctx));
}

void JoinFilterIngestThread() {
    CloseFilterPortForShutdown();
    std::lock_guard<std::mutex> lk(g_filterStartMu);
    if (g_filterThread.joinable()) {
        g_filterThread.join();
    }
}

} // namespace changmen::filter_ingest
