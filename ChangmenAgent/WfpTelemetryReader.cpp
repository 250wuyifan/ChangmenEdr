#include "WfpTelemetryReader.h"
#include "ChangmenIngestConstants.h"
#include "ChangmenWfpTelemetry.h"
#include "CloudJson.h"
#include "DriverClient.h"
#include "LocalFindings.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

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

void AppendIpv4HostOrder(std::string& j, ULONG hostOrder) {
    char b[48];
    sprintf_s(b, "%u.%u.%u.%u", (hostOrder >> 24) & 0xFFu, (hostOrder >> 16) & 0xFFu, (hostOrder >> 8) & 0xFFu,
        hostOrder & 0xFFu);
    j += b;
}

std::string BuildWfpFlowJson(const std::string& agentId, const std::string& host, const WFP_FLOW_RECORD& r) {
    if (r.Version != WFP_FLOW_RECORD_VERSION) {
        return {};
    }
    std::string j;
    j.reserve(768);
    j += "{\"product\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::ingest::kProduct);
    j += "\",\"sensor\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::ingest::kSensorWfp);
    j += "\",\"schemaVersion\":";
    AppendJsonI32(j, changmen::ingest::kSchemaVersion);
    j += ",\"agentId\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, agentId);
    j += "\",\"host\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, host);
    j += "\",\"ts\":\"";
    j += changmen::jsonutil::Iso8601UtcNow();
    j += "\",\"direction\":\"";
    j += (r.Direction == 1) ? "inbound" : "outbound";
    j += "\",\"protocol\":";
    AppendJsonI32(j, static_cast<int>(r.Protocol));
    j += ",\"localAddr\":\"";
    AppendIpv4HostOrder(j, r.LocalIpv4HostOrder);
    j += "\",\"remoteAddr\":\"";
    AppendIpv4HostOrder(j, r.RemoteIpv4HostOrder);
    j += "\",\"localPort\":";
    AppendJsonI32(j, static_cast<int>(r.LocalPort));
    j += ",\"remotePort\":";
    AppendJsonI32(j, static_cast<int>(r.RemotePort));
    j += ",\"pid\":";
    AppendJsonU64(j, static_cast<unsigned long long>(r.ProcessId));
    j += ",\"seq\":";
    AppendJsonU64(j, static_cast<unsigned long long>(r.Sequence));
    j += ",\"blocked\":";
    j += (r.Blocked != 0) ? "true" : "false";
    j += ",\"processPath\":\"";
    changmen::jsonutil::AppendJsonEscaped(j, changmen::jsonutil::Utf8FromWideN(r.ProcessPath, WFP_MAX_PATH));
    j += "\"}";
    return j;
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

} // namespace

namespace changmen::wfp_telemetry {

namespace {

std::mutex g_wfpStartMu;
std::thread g_wfpThread;

struct WfpThreadCtx {
    std::atomic<bool>* stopFlag = nullptr;
    bool cloudEnabled = false;
    bool localDetectEnabled = false;
    bool verboseConsole = false;
    std::string agentId;
    std::string host;
    std::deque<std::string>* pendingWfp = nullptr;
    std::mutex* pendingWfpMu = nullptr;
    std::size_t maxWfpPending = 0;
    changmen::local_detect::LocalFindingsSink* localSink = nullptr;
};

static void WfpTelemetryThreadProc(WfpThreadCtx ctx) {
    constexpr DWORD kBufBytes =
        static_cast<DWORD>(sizeof(WFP_READ_EVENTS_HEADER) + sizeof(WFP_FLOW_RECORD) * WFP_TELEMETRY_RING_CAPACITY);
    std::vector<UCHAR> buf(kBufBytes);
    HANDLE hWfp = INVALID_HANDLE_VALUE;

    while (!ctx.stopFlag->load(std::memory_order_acquire)) {
        if (!ctx.cloudEnabled && !ctx.localDetectEnabled) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            continue;
        }

        if (hWfp == INVALID_HANDLE_VALUE) {
            hWfp = changmen::DriverClient::OpenDevice(L"\\\\.\\MY_WFP_SYM_NAME");
            if (hWfp == INVALID_HANDLE_VALUE) {
                std::this_thread::sleep_for(std::chrono::seconds(5));
                continue;
            }
        }

        DWORD returned = 0;
        if (!changmen::DriverClient::ReadWfpTelemetry(hWfp, buf, returned)) {
            changmen::DriverClient::CloseDevice(hWfp);
            hWfp = INVALID_HANDLE_VALUE;
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        if (returned < sizeof(WFP_READ_EVENTS_HEADER)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }

        const auto* hdr = reinterpret_cast<const WFP_READ_EVENTS_HEADER*>(buf.data());
        if (hdr->Version != WFP_READ_HEADER_VERSION) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }

        const ULONG n = hdr->RecordCount;
        const size_t expected = sizeof(WFP_READ_EVENTS_HEADER) + static_cast<size_t>(n) * sizeof(WFP_FLOW_RECORD);
        if (returned < expected) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }

        if (n > 0) {
            static std::atomic<bool> loggedFirstWfpBurst{ false };
            if (!loggedFirstWfpBurst.exchange(true)) {
                printf("[CHANGMEN][INFO] WFP: driver returned flow records (ICMP ping often skips ALE TCP layers; "
                       "try: curl http://example.com)\n");
                fflush(stdout);
            }
            if (ctx.verboseConsole) {
                using namespace std::chrono_literals;
                static std::chrono::steady_clock::time_point lastBurstLog{};
                const auto now = std::chrono::steady_clock::now();
                if (now - lastBurstLog > 2s) {
                    lastBurstLog = now;
                    printf("[CHANGMEN][WFP] burst records=%lu ring_lost_since_read=%lu\n",
                        static_cast<unsigned long>(n), static_cast<unsigned long>(hdr->LostSinceLastRead));
                    fflush(stdout);
                }
            }
        }

        const auto* firstRec =
            reinterpret_cast<const WFP_FLOW_RECORD*>(buf.data() + sizeof(WFP_READ_EVENTS_HEADER));
        for (ULONG i = 0; i < n; ++i) {
            const WFP_FLOW_RECORD& rec = firstRec[i];
            if (ctx.localDetectEnabled && ctx.localSink) {
                // Remote address text (host order).
                char ip[48];
                sprintf_s(ip, "%u.%u.%u.%u", (rec.RemoteIpv4HostOrder >> 24) & 0xFFu, (rec.RemoteIpv4HostOrder >> 16) & 0xFFu,
                          (rec.RemoteIpv4HostOrder >> 8) & 0xFFu, rec.RemoteIpv4HostOrder & 0xFFu);
                changmen::local_detect::OnWfpFlow(
                    *ctx.localSink,
                    rec.Blocked != 0,
                    static_cast<unsigned long long>(rec.ProcessId),
                    changmen::jsonutil::Utf8FromWideN(rec.ProcessPath, WFP_MAX_PATH),
                    std::string(ip),
                    static_cast<int>(rec.RemotePort));
            }
            std::string json;
            try {
                json = BuildWfpFlowJson(ctx.agentId, ctx.host, rec);
            }
            catch (...) {
                json.clear();
            }
            if (json.empty()) {
                continue;
            }
            if (ctx.cloudEnabled && ctx.pendingWfp && ctx.pendingWfpMu) {
                std::lock_guard<std::mutex> lk(*ctx.pendingWfpMu);
                if (ctx.pendingWfp->size() >= ctx.maxWfpPending) {
                    continue;
                }
                ctx.pendingWfp->push_back(std::move(json));
            }
        }

        if (n == 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    if (hWfp != INVALID_HANDLE_VALUE) {
        changmen::DriverClient::CloseDevice(hWfp);
    }
}

} // namespace

bool EnvWfpTelemetryEnabled() {
    return EnvVarTruthy(L"CHANGMEN_ENABLE_WFP_TELEMETRY");
}

void StartWfpTelemetryThread(std::atomic<bool>& stopFlag, bool cloudEnabled, bool localDetectEnabled, bool verboseConsole,
    const std::string& agentId, const std::string& host, std::deque<std::string>& pendingWfp, std::mutex& pendingWfpMu,
    std::size_t maxWfpPending, changmen::local_detect::LocalFindingsSink* localSink) {
    if ((!cloudEnabled && !localDetectEnabled) || !EnvWfpTelemetryEnabled()) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_wfpStartMu);
    if (g_wfpThread.joinable()) {
        return;
    }
    WfpThreadCtx ctx;
    ctx.stopFlag = &stopFlag;
    ctx.cloudEnabled = cloudEnabled;
    ctx.localDetectEnabled = localDetectEnabled;
    ctx.verboseConsole = verboseConsole;
    ctx.agentId = agentId;
    ctx.host = host;
    ctx.pendingWfp = &pendingWfp;
    ctx.pendingWfpMu = &pendingWfpMu;
    ctx.maxWfpPending = maxWfpPending;
    ctx.localSink = localSink;
    g_wfpThread = std::thread(WfpTelemetryThreadProc, std::move(ctx));
}

void JoinWfpTelemetryThread() {
    std::lock_guard<std::mutex> lk(g_wfpStartMu);
    if (g_wfpThread.joinable()) {
        g_wfpThread.join();
    }
}

} // namespace changmen::wfp_telemetry
