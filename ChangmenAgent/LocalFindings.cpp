#include "LocalFindings.h"
#include "LocalPolicy.h"
#include "SignatureTrust.h"

#include <cstdio>
#include <fstream>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <windows.h>

namespace changmen::local_detect {

namespace {
struct ProcessProfile {
    unsigned long long ppid = 0;
    unsigned long long creatorPid = 0;
    unsigned long long sessionId = 0;
    unsigned long long startTimeEpochMs = 0;
    bool isWow64 = false;
    bool isSystem = false;
    std::string imagePath;
    std::string commandLine;
    // Lazy-enriched signature reputation (cached; filled on demand).
    bool sigChecked = false;
    bool isSigned = false;
    bool isMicrosoft = false;
    std::string publisher;
};

using Clock = std::chrono::steady_clock;

struct ChainState {
    Clock::time_point processCreateTs{};
    Clock::time_point remoteThreadTs{};
    Clock::time_point suspiciousCmdTs{};
    Clock::time_point remoteMemWriteTs{};
    Clock::time_point vadCriticalTs{};
    Clock::time_point apcQueueTs{};
    Clock::time_point setContextTs{};
    Clock::time_point lastChainEmitTs{};
    bool sawProcessCreate = false;
    bool sawRemoteThread = false;
    bool sawSuspiciousCmd = false;
    bool sawRemoteMemWrite = false;
    bool sawVadCritical = false;
    bool sawApcQueue = false;
    bool sawSetContext = false;
};

std::mutex g_profileMu;
std::unordered_map<unsigned long long, ProcessProfile> g_profiles;
std::unordered_map<unsigned long long, ChainState> g_chainStates;
std::unordered_map<std::string, Clock::time_point> g_lastEmitByKey;
std::unordered_map<std::string, unsigned> g_noiseLearnCount;
std::unordered_map<std::string, unsigned> g_windowCounts;
std::atomic<unsigned long long> g_alertSeq{ 0 };

struct CorrRef {
    std::string alertId;
    Clock::time_point ts{};
};
std::unordered_map<unsigned long long, CorrRef> g_lastCorrByPid;
std::unordered_map<unsigned long long, std::deque<std::string>> g_recentAlertIdsByPid;

struct PersistEntry {
    unsigned long long untilEpochMs = 0; // 0 = not suppressed
    unsigned count = 0;
};
std::unordered_map<std::string, PersistEntry> g_persist;
std::wstring g_persistPath;
bool g_persistLoaded = false;
bool g_persistEnabled = true;

changmen::local_policy::LocalPolicy g_policy;
changmen::sigtrust::SignatureTrustCache g_sig;

// Forward declarations (MSVC requires declaration before use).
unsigned long long NowEpochMs();
bool GetProcessProfile(unsigned long long pid, ProcessProfile& out);
bool ShouldEmitByRateLimit(const std::string& key, std::chrono::seconds window);
bool IContains(std::string_view s, std::string_view needle);
bool ShouldSuppressByLearningNoise(const std::string& key, unsigned threshold);
void EnsureProfileImagePathByPid(unsigned long long pid);
void EnsureSignatureEnriched(unsigned long long pid);

void EnsureContextObject(std::string& ctx) {
    if (ctx.empty() || ctx.front() != '{' || ctx.back() != '}') {
        ctx = "{}";
    }
}

void InsertJsonStringField(std::string& ctx, const char* key, const std::string& value) {
    EnsureContextObject(ctx);
    const bool hasFields = ctx.size() > 2;
    std::string ins;
    if (hasFields) ins += ",";
    ins += "\"";
    ins += key;
    ins += "\":\"";
    changmen::jsonutil::AppendJsonEscaped(ins, value);
    ins += "\"";
    ctx.insert(ctx.size() - 1, ins);
}

void InsertJsonRawField(std::string& ctx, const char* key, const std::string& rawJson) {
    EnsureContextObject(ctx);
    const bool hasFields = ctx.size() > 2;
    std::string ins;
    if (hasFields) ins += ",";
    ins += "\"";
    ins += key;
    ins += "\":";
    ins += rawJson;
    ctx.insert(ctx.size() - 1, ins);
}

bool HasJsonField(const std::string& ctx, std::string_view key) {
    std::string pat = "\"";
    pat += key;
    pat += "\"";
    return ctx.find(pat) != std::string::npos;
}

bool IsChildLikeRule(std::string_view rule) {
    return IContains(rule, "VAD") ||
           IContains(rule, "Remote thread") ||
           IContains(rule, "VM write") ||
           IContains(rule, "syscall") ||
           IContains(rule, "hijack");
}

int PolicyChainScoreForPid(unsigned long long pid) {
    // Minimal v1: chain score derived from recent behavior flags in ChainState (expanded later).
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto it = g_chainStates.find(pid);
    if (it == g_chainStates.end()) return 0;
    const auto now = Clock::now();
    const auto& st = it->second;
    int score = 0;
    const auto defs = g_policy.Defaults();
    const auto kWin = std::chrono::seconds(defs.chainWindowSec);
    if (st.sawRemoteMemWrite && (now - st.remoteMemWriteTs) <= kWin) score += defs.w_remoteVmWrite;
    if (st.sawRemoteThread && (now - st.remoteThreadTs) <= kWin) score += defs.w_remoteThread;
    if (st.sawApcQueue && (now - st.apcQueueTs) <= kWin) score += defs.w_apcQueue;
    if (st.sawSetContext && (now - st.setContextTs) <= kWin) score += defs.w_setContext;
    if (st.sawVadCritical && (now - st.vadCriticalTs) <= kWin) score += defs.w_vadMismatch;
    return score;
}

bool ApplyPolicyAndMaybeSuppress(Finding& f,
                                unsigned long long relatedId,
                                const ProcessProfile* profOpt,
                                bool isRemote,
                                std::optional<unsigned long long> targetPid,
                                std::string_view technique) {
    g_policy.MaybeReload();
    if (!g_policy.RuleEnabled(f.rule)) {
        return true; // suppressed
    }
    if (f.pid != 0) {
        // For long-running processes that were not seen at PROCESS_CREATE in this session,
        // backfill image path from PID so signature reputation can actually be evaluated.
        EnsureProfileImagePathByPid(f.pid);
        // Populate signature info lazily into the global profile cache.
        EnsureSignatureEnriched(f.pid);
    }
    changmen::local_policy::FindingView v;
    v.rule = f.rule;
    v.severity = f.severity;
    v.sensor = f.sensor;
    v.pid = f.pid;
    v.relatedId = relatedId;
    v.isRemote = isRemote;
    v.targetPid = targetPid;
    v.technique = technique;
    ProcessProfile prof{};
    const ProcessProfile* useProf = profOpt;
    if (!useProf && f.pid != 0 && GetProcessProfile(f.pid, prof)) {
        useProf = &prof;
    }
    if (useProf) {
        v.imagePath = useProf->imagePath;
        v.commandLine = useProf->commandLine;
        v.publisher = useProf->publisher;
        v.isMicrosoftSigned = useProf->isMicrosoft;
        v.isSigned = useProf->isSigned;
    }

    const int chainScore = PolicyChainScoreForPid(f.pid);
    auto d = g_policy.Decide(v);
    if (!d.severityOverride.empty()) {
        f.severity = d.severityOverride;
    }
    // Strict preconditions (v1): remote APC/SetContext needs sufficient chain score.
    // If only a single primitive is observed without corroborating signals, downrank or suppress.
    const auto defs = g_policy.Defaults();
    const bool isApc = (f.rule.find("APC queue") != std::string::npos);
    const bool isSetCtx = (f.rule.find("SetContextThread") != std::string::npos) || (f.rule.find("Thread context tampering") != std::string::npos);
    if (isRemote && (isApc || isSetCtx)) {
        if (chainScore < defs.chainHighScore) {
            // Prefer suppress when very low context; otherwise downrank.
            if (chainScore < (defs.chainHighScore / 2)) {
                d.action = changmen::local_policy::PolicyDecision::Action::Suppress;
                d.reasons.push_back("precondition:chainScore_too_low_suppress");
            } else {
                d.action = changmen::local_policy::PolicyDecision::Action::Downrank;
                d.reasons.push_back("precondition:chainScore_too_low_downrank");
            }
        } else {
            d.reasons.push_back("precondition:chainScore_ok");
        }
    }
    // Syscall-storm persistent learning suppression:
    // for repetitive syscall-origin/stack/CET anomalies with weak chain context, learn & suppress.
    const bool syscallLike =
        (IContains(f.rule, "syscall") ||
         IContains(f.rule, "stack return anomaly") ||
         IContains(f.rule, "RET-gadget"));
    // BEOTM-style low-FP gating:
    // For Microsoft-signed System32 processes in non-remote context, aggregate to one emit/window
    // and downrank instead of emitting every raw signal.
    if (syscallLike && !isRemote && useProf && useProf->isMicrosoft &&
        IContains(useProf->imagePath, "\\Windows\\System32\\")) {
        const auto defsAgg = g_policy.Defaults();
        const std::string aggKey = "agg-syscall|" + std::to_string(f.pid) + "|" + f.rule;
        if (!ShouldEmitByRateLimit(aggKey, std::chrono::seconds((std::max)(10, defsAgg.findingDedupeWindowSec * 2)))) {
            return true; // telemetry-only for repeated same-window noise
        }
        d.action = changmen::local_policy::PolicyDecision::Action::Downrank;
        d.reasons.push_back("baseline:microsoft_system32_nonremote");
    }
    if (syscallLike && chainScore < defs.chainHighScore) {
        std::string noiseKey = "sysnoise|" + std::to_string(f.pid) + "|" + f.rule + "|";
        if (useProf && !useProf->publisher.empty()) {
            noiseKey += useProf->publisher;
        } else if (useProf && useProf->isMicrosoft) {
            noiseKey += "microsoft";
        } else {
            noiseKey += "unknown";
        }
        // Threshold tuned for high-volume syscall streams.
        const unsigned learnThreshold = (useProf && useProf->isMicrosoft && !isRemote) ? 4u : 8u;
        if (ShouldSuppressByLearningNoise(noiseKey, learnThreshold)) {
            d.action = changmen::local_policy::PolicyDecision::Action::Suppress;
            d.reasons.push_back("learning:syscall_noise_suppressed");
        }
    }

    // Production noise filters (requested):
    // 1) Microsoft + remote + low chain score => suppress.
    if (useProf && useProf->isMicrosoft && isRemote && chainScore < 60) {
        d.action = changmen::local_policy::PolicyDecision::Action::Suppress;
        d.reasons.push_back("suppress:ms_remote_low_chain");
    }
    // 2) Already baseline/policy-allow decided + low chain score => suppress.
    if (chainScore < 70) {
        auto startsWith = [](const std::string& s, const char* pfx) -> bool {
            const size_t n = strlen(pfx);
            return s.size() >= n && memcmp(s.data(), pfx, n) == 0;
        };
        for (const auto& r : d.reasons) {
            if (startsWith(r, "policy:allow:") || startsWith(r, "baseline:")) {
                d.action = changmen::local_policy::PolicyDecision::Action::Suppress;
                d.reasons.push_back("suppress:baseline_or_allow_low_chain");
                break;
            }
        }
    }
    // 3) VAD mismatch + Microsoft + System32 => suppress.
    if (IContains(f.rule, "VAD") && useProf && useProf->isMicrosoft &&
        IContains(useProf->imagePath, "\\Windows\\System32\\")) {
        d.action = changmen::local_policy::PolicyDecision::Action::Suppress;
        d.reasons.push_back("suppress:vad_ms_system32");
    }

    changmen::local_policy::LocalPolicy::AppendDecisionJson(f.contextJson, d, chainScore);
    if (d.action == changmen::local_policy::PolicyDecision::Action::Suppress) {
        return true;
    }
    if (d.action == changmen::local_policy::PolicyDecision::Action::Downrank) {
        if (f.severity == "critical") f.severity = "high";
        else if (f.severity == "high") f.severity = "medium";
        else if (f.severity == "medium") f.severity = "low";
    } else if (d.action == changmen::local_policy::PolicyDecision::Action::Uprank) {
        if (f.severity == "low") f.severity = "medium";
        else if (f.severity == "medium") f.severity = "high";
        else if (f.severity == "high") f.severity = "critical";
    }
    // Attach a coarse dedupe window counter (helps readability for JSONL).
    {
        const auto defs2 = g_policy.Defaults();
        const std::string k = "dedupe|" + f.sensor + "|" + f.rule + "|" + std::to_string(f.pid);
        // Update per-window counter using the same map used by rate limiting.
        (void)ShouldEmitByRateLimit(k, std::chrono::seconds(defs2.findingDedupeWindowSec));
        std::lock_guard<std::mutex> lk(g_profileMu);
        auto it = g_windowCounts.find(k);
        if (it != g_windowCounts.end() && it->second > 1) {
            if (f.contextJson.empty()) f.contextJson = "{}";
            size_t pos = f.contextJson.rfind('}');
            if (pos == std::string::npos) {
                f.contextJson = "{}";
                pos = 1;
            }
            const bool hasFields = f.contextJson.size() >= 2 && f.contextJson[0] == '{' && f.contextJson[1] != '}';
            std::string ins;
            if (hasFields) ins += ",";
            ins += "\"dedupeWindowCount\":";
            ins += std::to_string(static_cast<unsigned long long>(it->second));
            f.contextJson.insert(pos, ins);
        }
    }
    return false;
}

unsigned long long NowEpochMs() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    // FILETIME: 100ns since 1601-01-01
    unsigned long long t100ns = ui.QuadPart;
    return t100ns / 10000ULL;
}

std::wstring DefaultPersistPath() {
    wchar_t base[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", base, static_cast<DWORD>(std::size(base))) == 0) {
        return L"local_whitelist.jsonl";
    }
    std::wstring p(base);
    p += L"\\CHANGMEN";
    CreateDirectoryW(p.c_str(), nullptr);
    p += L"\\local_whitelist.jsonl";
    return p;
}

std::wstring PersistPathFromEnv() {
    wchar_t b[4096]{};
    if (GetEnvironmentVariableW(L"CHANGMEN_LOCAL_WHITELIST_PATH", b, static_cast<DWORD>(std::size(b))) > 0 && wcslen(b) > 0) {
        return b;
    }
    return DefaultPersistPath();
}

bool EnvPersistEnabled() {
    wchar_t b[32]{};
    if (GetEnvironmentVariableW(L"CHANGMEN_PERSIST_WHITELIST", b, static_cast<DWORD>(std::size(b))) == 0) {
        return true;
    }
    if (wcscmp(b, L"0") == 0 || _wcsicmp(b, L"false") == 0 || _wcsicmp(b, L"off") == 0) {
        return false;
    }
    return true;
}

// Minimal JSONL parser for lines like:
// {"key":"...","untilEpochMs":123,"count":3}
bool ParsePersistLine(const std::string& line, std::string& keyOut, PersistEntry& eOut) {
    keyOut.clear();
    eOut = PersistEntry{};
    const auto kpos = line.find("\"key\"");
    if (kpos == std::string::npos) return false;
    auto q1 = line.find('\"', kpos + 4);
    if (q1 == std::string::npos) return false;
    q1 = line.find('\"', q1 + 1);
    if (q1 == std::string::npos) return false;
    auto q2 = line.find('\"', q1 + 1);
    if (q2 == std::string::npos) return false;
    auto q3 = line.find('\"', q2 + 1);
    if (q3 == std::string::npos) return false;
    // q2..q3 holds the key string without unescaping (best-effort; keys we generate do not contain quotes)
    keyOut.assign(line.begin() + static_cast<std::ptrdiff_t>(q2 + 1), line.begin() + static_cast<std::ptrdiff_t>(q3));
    auto upos = line.find("\"untilEpochMs\"");
    if (upos != std::string::npos) {
        auto c = line.find(':', upos);
        if (c != std::string::npos) {
            eOut.untilEpochMs = _strtoui64(line.c_str() + c + 1, nullptr, 10);
        }
    }
    auto npos = line.find("\"count\"");
    if (npos != std::string::npos) {
        auto c = line.find(':', npos);
        if (c != std::string::npos) {
            eOut.count = static_cast<unsigned>(_strtoui64(line.c_str() + c + 1, nullptr, 10));
        }
    }
    return !keyOut.empty();
}

void PersistLoadIfNeeded() {
    std::lock_guard<std::mutex> lk(g_profileMu);
    if (g_persistLoaded) return;
    g_persistEnabled = EnvPersistEnabled();
    g_persistPath = PersistPathFromEnv();
    g_persistLoaded = true;
    if (!g_persistEnabled) return;
    // Create file eagerly so operators can verify persistent whitelist path exists.
    try {
        std::ofstream touch(g_persistPath, std::ios::binary | std::ios::app);
        touch.flush();
    } catch (...) {
        // ignore
    }
    try {
        std::ifstream ifs(g_persistPath, std::ios::binary);
        if (!ifs) return;
        std::string line;
        while (std::getline(ifs, line)) {
            std::string k;
            PersistEntry e;
            if (!ParsePersistLine(line, k, e)) continue;
            g_persist[k] = e; // last-wins
        }
    } catch (...) {
        // ignore
    }
}

void PersistAppendRecordUnlocked(const std::string& key, const PersistEntry& e) {
    if (!g_persistEnabled) return;
    if (g_persistPath.empty()) return;
    try {
        std::ofstream ofs(g_persistPath, std::ios::binary | std::ios::app);
        if (!ofs) return;
        std::string j;
        j.reserve(256 + key.size());
        j += "{\"key\":\"";
        changmen::jsonutil::AppendJsonEscaped(j, key);
        j += "\",\"untilEpochMs\":";
        j += std::to_string(e.untilEpochMs);
        j += ",\"count\":";
        j += std::to_string(e.count);
        j += "}\n";
        ofs.write(j.data(), static_cast<std::streamsize>(j.size()));
        ofs.flush();
    } catch (...) {
        // ignore
    }
}

bool PersistIsSuppressed(const std::string& key, unsigned long long nowMs) {
    PersistLoadIfNeeded();
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto it = g_persist.find(key);
    if (it == g_persist.end()) return false;
    const auto until = it->second.untilEpochMs;
    if (until == 0) return false;
    if (nowMs >= until) return false;
    return true;
}

void PersistLearnAndMaybeSuppress(const std::string& key,
                                 unsigned threshold,
                                 unsigned long long ttlMs) {
    PersistLoadIfNeeded();
    const unsigned long long nowMs = NowEpochMs();
    std::lock_guard<std::mutex> lk(g_profileMu);
    PersistEntry& e = g_persist[key];
    e.count += 1;
    // Only set suppression after passing threshold (matches session-learning behavior).
    if (e.count > threshold) {
        const unsigned long long until = nowMs + ttlMs;
        if (until > e.untilEpochMs) {
            e.untilEpochMs = until;
        }
    }
    PersistAppendRecordUnlocked(key, e);
}

void UpdateProcessProfile(unsigned long long pid,
                          unsigned long long ppid,
                          unsigned long long creatorPid,
                          const std::string* imagePathUtf8,
                          const std::string* commandLineUtf8) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& p = g_profiles[pid];
    if (ppid != 0) p.ppid = ppid;
    if (creatorPid != 0) p.creatorPid = creatorPid;
    if (imagePathUtf8 && !imagePathUtf8->empty()) p.imagePath = *imagePathUtf8;
    if (commandLineUtf8 && !commandLineUtf8->empty()) p.commandLine = *commandLineUtf8;
    if (p.startTimeEpochMs == 0) {
        p.startTimeEpochMs = NowEpochMs();
    }
    if (!p.isSystem && pid == 4ULL) {
        p.isSystem = true;
    }
}

bool GetProcessProfile(unsigned long long pid, ProcessProfile& out) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto it = g_profiles.find(pid);
    if (it == g_profiles.end()) return false;
    out = it->second;
    return true;
}

void EnsureProfileImagePathByPid(unsigned long long pid) {
    if (pid == 0) return;
    {
        std::lock_guard<std::mutex> lk(g_profileMu);
        auto it = g_profiles.find(pid);
        if (it != g_profiles.end() && !it->second.imagePath.empty()) {
            return;
        }
    }
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (!hp) {
        return;
    }
    wchar_t pathBuf[4096]{};
    DWORD n = static_cast<DWORD>(std::size(pathBuf));
    if (!QueryFullProcessImageNameW(hp, 0, pathBuf, &n) || n == 0) {
        CloseHandle(hp);
        return;
    }
    CloseHandle(hp);
    const std::string p = changmen::jsonutil::Utf8FromWide(std::wstring(pathBuf, n));
    if (p.empty()) return;
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& prof = g_profiles[pid];
    if (prof.imagePath.empty()) {
        prof.imagePath = p;
    }
    if (prof.startTimeEpochMs == 0) {
        prof.startTimeEpochMs = NowEpochMs();
    }
}

void EnsureSignatureEnriched(unsigned long long pid) {
    ProcessProfile prof{};
    {
        std::lock_guard<std::mutex> lk(g_profileMu);
        auto it = g_profiles.find(pid);
        if (it == g_profiles.end()) return;
        if (it->second.sigChecked) return;
        prof = it->second;
    }
    if (prof.imagePath.empty()) {
        std::lock_guard<std::mutex> lk(g_profileMu);
        auto it = g_profiles.find(pid);
        if (it != g_profiles.end()) {
            it->second.sigChecked = true;
        }
        return;
    }
    const std::wstring pathW = changmen::jsonutil::WidenUtf8(prof.imagePath);
    const auto info = g_sig.Query(pathW);
    {
        std::lock_guard<std::mutex> lk(g_profileMu);
        auto it = g_profiles.find(pid);
        if (it == g_profiles.end()) return;
        it->second.sigChecked = true;
        it->second.isSigned = info.isSigned;
        it->second.isMicrosoft = info.isMicrosoft;
        if (!info.publisher.empty()) it->second.publisher = info.publisher;
    }
}

void UpdateChainProcessCreate(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawProcessCreate = true;
    st.processCreateTs = Clock::now();
}

void UpdateChainRemoteThread(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawRemoteThread = true;
    st.remoteThreadTs = Clock::now();
}

void UpdateChainSuspiciousCmd(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawSuspiciousCmd = true;
    st.suspiciousCmdTs = Clock::now();
}

void UpdateChainVadCritical(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawVadCritical = true;
    st.vadCriticalTs = Clock::now();
}

void UpdateChainRemoteMemWrite(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawRemoteMemWrite = true;
    st.remoteMemWriteTs = Clock::now();
}

void UpdateChainApcQueue(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawApcQueue = true;
    st.apcQueueTs = Clock::now();
}

void UpdateChainSetContext(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto& st = g_chainStates[pid];
    st.sawSetContext = true;
    st.setContextTs = Clock::now();
}

bool HasRecentBehaviorSignal(unsigned long long pid, std::chrono::seconds window) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto it = g_chainStates.find(pid);
    if (it == g_chainStates.end()) return false;
    const auto now = Clock::now();
    const auto& st = it->second;
    const bool mem = st.sawRemoteMemWrite && ((now - st.remoteMemWriteTs) <= window);
    const bool rt = st.sawRemoteThread && ((now - st.remoteThreadTs) <= window);
    const bool apc = st.sawApcQueue && ((now - st.apcQueueTs) <= window);
    const bool setctx = st.sawSetContext && ((now - st.setContextTs) <= window);
    return mem || rt || apc || setctx;
}

bool ShouldEmitCorrelatedChain(unsigned long long pid) {
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto it = g_chainStates.find(pid);
    if (it == g_chainStates.end()) return false;
    auto& st = it->second;
    if (!(st.sawProcessCreate && st.sawVadCritical)) return false;
    const auto now = Clock::now();
    constexpr auto kChainWindow = std::chrono::seconds(20);
    constexpr auto kEmitCooldown = std::chrono::seconds(25);
    const bool hasBehaviorSignal = st.sawRemoteThread || st.sawSuspiciousCmd || st.sawRemoteMemWrite;
    if (!hasBehaviorSignal) return false;
    if ((now - st.processCreateTs) > kChainWindow) return false;
    if ((now - st.vadCriticalTs) > kChainWindow) return false;
    if (st.sawRemoteThread && (now - st.remoteThreadTs) > kChainWindow) st.sawRemoteThread = false;
    if (st.sawSuspiciousCmd && (now - st.suspiciousCmdTs) > kChainWindow) st.sawSuspiciousCmd = false;
    if (st.sawRemoteMemWrite && (now - st.remoteMemWriteTs) > kChainWindow) st.sawRemoteMemWrite = false;
    if (!(st.sawRemoteThread || st.sawSuspiciousCmd || st.sawRemoteMemWrite)) return false;
    if (st.lastChainEmitTs.time_since_epoch().count() != 0 &&
        (now - st.lastChainEmitTs) < kEmitCooldown) {
        return false;
    }
    st.lastChainEmitTs = now;
    return true;
}

bool ShouldEmitByRateLimit(const std::string& key, std::chrono::seconds window) {
    const auto now = Clock::now();
    std::lock_guard<std::mutex> lk(g_profileMu);
    auto it = g_lastEmitByKey.find(key);
    if (it != g_lastEmitByKey.end()) {
        if ((now - it->second) < window) {
            g_windowCounts[key] += 1;
            return false;
        }
    }
    g_lastEmitByKey[key] = now;
    g_windowCounts[key] = 1;
    return true;
}


bool IContains(std::string_view s, std::string_view needle) {
    if (needle.empty()) return true;
    auto lower = [](unsigned char c) -> unsigned char {
        if (c >= 'A' && c <= 'Z') return static_cast<unsigned char>(c - 'A' + 'a');
        return c;
    };
    for (size_t i = 0; i + needle.size() <= s.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (lower(static_cast<unsigned char>(s[i + j])) != lower(static_cast<unsigned char>(needle[j]))) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

bool IsKnownSystemHostNoise(std::string_view imagePathUtf8) {
    if (imagePathUtf8.empty()) return false;
    return
        (IContains(imagePathUtf8, "\\Windows\\System32\\svchost.exe") ||
         IContains(imagePathUtf8, "\\Windows\\System32\\taskhostw.exe") ||
         IContains(imagePathUtf8, "\\Windows\\System32\\SearchFilterHost.exe") ||
         IContains(imagePathUtf8, "\\Windows\\System32\\SearchProtocolHost.exe") ||
         IContains(imagePathUtf8, "\\Windows\\System32\\DllHost.exe") ||
         IContains(imagePathUtf8, "\\Windows\\System32\\RuntimeBroker.exe") ||
         IContains(imagePathUtf8, "\\Windows\\System32\\conhost.exe"));
}

bool ShouldSuppressByLearningNoise(const std::string& key, unsigned threshold) {
    // Persistent suppression first (cross reboot), then session learning as fallback.
    const unsigned long long nowMs = NowEpochMs();
    // Safety boundary: if current chain score is strong, do NOT suppress by learned noise.
    // Supported key formats:
    // - vadnoise|<pid>|...
    // - sysnoise|<pid>|...
    unsigned long long pid = 0;
    if (key.rfind("vadnoise|", 0) == 0) {
        pid = _strtoui64(key.c_str() + 9, nullptr, 10);
    } else if (key.rfind("sysnoise|", 0) == 0) {
        pid = _strtoui64(key.c_str() + 9, nullptr, 10);
    }
    if (pid != 0) {
        const int chainScore = PolicyChainScoreForPid(pid);
        const auto defs = g_policy.Defaults();
        if (chainScore >= defs.chainHighScore) {
            return false;
        }
    }
    if (PersistIsSuppressed(key, nowMs)) {
        return true;
    }
    {
        std::lock_guard<std::mutex> lk(g_profileMu);
        unsigned& n = g_noiseLearnCount[key];
        n += 1;
        if (n <= threshold) {
            return false;
        }
    }
    // If it crossed threshold in this session, persist it with a TTL.
    constexpr unsigned long long kDefaultTtlMs = 24ULL * 60ULL * 60ULL * 1000ULL; // 24h
    PersistLearnAndMaybeSuppress(key, threshold, kDefaultTtlMs);
    return true;
}

std::string NowIso8601() {
    SYSTEMTIME local{};
    GetLocalTime(&local);

    TIME_ZONE_INFORMATION tz{};
    DWORD tzId = GetTimeZoneInformation(&tz);
    LONG totalBiasMin = tz.Bias;
    if (tzId == TIME_ZONE_ID_DAYLIGHT) {
        totalBiasMin += tz.DaylightBias;
    } else if (tzId == TIME_ZONE_ID_STANDARD) {
        totalBiasMin += tz.StandardBias;
    }
    // Windows bias: minutes to add to local to get UTC. We need UTC->local offset.
    LONG offsetMin = -totalBiasMin;
    char sign = '+';
    if (offsetMin < 0) {
        sign = '-';
        offsetMin = -offsetMin;
    }
    int offH = static_cast<int>(offsetMin / 60);
    int offM = static_cast<int>(offsetMin % 60);

    char buf[40];
    sprintf_s(buf,
              "%04u-%02u-%02uT%02u:%02u:%02u.%03u%c%02d:%02d",
              local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute,
              local.wSecond, local.wMilliseconds, sign, offH, offM);
    return buf;
}

void AppendFindingJson(std::string& out, const Finding& f) {
    out.clear();
    out.reserve(1024);
    out += "{\"ts\":\"";
    changmen::jsonutil::AppendJsonEscaped(out, f.ts);
    out += "\",\"rule\":\"";
    changmen::jsonutil::AppendJsonEscaped(out, f.rule);
    out += "\",\"severity\":\"";
    changmen::jsonutil::AppendJsonEscaped(out, f.severity);
    out += "\",\"sensor\":\"";
    changmen::jsonutil::AppendJsonEscaped(out, f.sensor);
    out += "\",\"pid\":";
    {
        char b[32];
        sprintf_s(b, "%llu", static_cast<unsigned long long>(f.pid));
        out += b;
    }
    out += ",\"summary\":\"";
    changmen::jsonutil::AppendJsonEscaped(out, f.summary);
    out += "\"";
    if (!f.contextJson.empty()) {
        out += ",\"context\":";
        out += f.contextJson;
    }
    out += "}\n";
}

} // namespace

void LocalDetectInit() {
    PersistLoadIfNeeded();
    (void)g_policy.LoadNow(nullptr);
}

void LocalDetectShutdown() {
    // no-op (append is best-effort per event)
}

void LocalDetectClearPersistentWhitelist() {
    PersistLoadIfNeeded();
    std::lock_guard<std::mutex> lk(g_profileMu);
    g_persist.clear();
    if (!g_persistPath.empty()) {
        DeleteFileW(g_persistPath.c_str());
    }
}

void LocalFindingsSink::ConfigurePath(std::wstring path) {
    std::lock_guard<std::mutex> lk(mu_);
    path_ = std::move(path);
}

void LocalFindingsSink::SetOnEmit(std::function<void(const Finding&)> cb) {
    std::lock_guard<std::mutex> lk(mu_);
    onEmit_ = std::move(cb);
}

void LocalFindingsSink::SetConsoleHintEnabled(bool enabled) {
    std::lock_guard<std::mutex> lk(mu_);
    consoleHintEnabled_ = enabled;
}

void LocalFindingsSink::Emit(const Finding& f) {
    std::wstring path;
    std::function<void(const Finding&)> onEmit;
    bool consoleHintEnabled = true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        path = path_;
        onEmit = onEmit_;
        consoleHintEnabled = consoleHintEnabled_;
    }
    Finding outF = f;
    const std::string alertId = "a-" + std::to_string(++g_alertSeq);
    if (!HasJsonField(outF.contextJson, "alertId")) {
        InsertJsonStringField(outF.contextJson, "alertId", alertId);
    }
    {
        std::lock_guard<std::mutex> lk(g_profileMu);
        auto& q = g_recentAlertIdsByPid[outF.pid];
        q.push_back(alertId);
        while (q.size() > 12) q.pop_front();

        const bool isCorr = IContains(outF.rule, "Correlated ");
        if (isCorr) {
            if (!HasJsonField(outF.contextJson, "relatedAlertIds")) {
                std::string arr = "[";
                bool first = true;
                for (const auto& cid : q) {
                    if (cid == alertId) continue;
                    if (!first) arr += ",";
                    arr += "\"";
                    changmen::jsonutil::AppendJsonEscaped(arr, cid);
                    arr += "\"";
                    first = false;
                }
                arr += "]";
                InsertJsonRawField(outF.contextJson, "relatedAlertIds", arr);
            }
            g_lastCorrByPid[outF.pid] = CorrRef{ alertId, Clock::now() };
        } else if (IsChildLikeRule(outF.rule) && !HasJsonField(outF.contextJson, "parentCorrelatedId")) {
            auto it = g_lastCorrByPid.find(outF.pid);
            if (it != g_lastCorrByPid.end() &&
                (Clock::now() - it->second.ts) <= std::chrono::seconds(20)) {
                InsertJsonStringField(outF.contextJson, "parentCorrelatedId", it->second.alertId);
            }
        }
    }

    if (onEmit) {
        try {
            onEmit(outF);
        } catch (...) {
            // ignore
        }
    }
    if (path.empty()) {
        return;
    }

    if (consoleHintEnabled && !loggedPath_.exchange(true)) {
        // Best-effort console hint (no iostream; keep stable).
        std::string pUtf8 = changmen::jsonutil::Utf8FromWide(path);
        printf("[CHANGMEN][LOCAL-DETECT] findings -> %s\n", pUtf8.c_str());
        fflush(stdout);
    }

    std::string line;
    AppendFindingJson(line, outF);

    // Append UTF-8 JSONL (best effort; no crash on failure).
    try {
        std::ofstream ofs(path, std::ios::binary | std::ios::app);
        ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
        ofs.flush();
    } catch (...) {
        // ignore
    }
}

void OnEdrProcessCreate(LocalFindingsSink& sink,
                        unsigned long long pid,
                        unsigned long long ppid,
                        unsigned long long creatorPid,
                        const std::string& imagePathUtf8) {
    UpdateProcessProfile(pid, ppid, creatorPid, &imagePathUtf8, nullptr);
    UpdateChainProcessCreate(pid);

    // Rule: PPID mismatch (heuristic).
    if (ppid > 0 && creatorPid > 0 && ppid != creatorPid) {
        Finding f;
        f.ts = NowIso8601();
        f.rule = "PPID mismatch (possible spoof)";
        f.severity = "medium";
        f.sensor = "edr";
        f.pid = pid;
        f.summary = "creatorPid != related(PPID) at process create";
        f.contextJson = "{\"ppid\":" + std::to_string(ppid) + ",\"creatorPid\":" + std::to_string(creatorPid) + "}";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
            sink.Emit(f);
        }
    }

    if (!imagePathUtf8.empty()) {
        // Rule: Temp staging heuristic.
        if (IContains(imagePathUtf8, "\\AppData\\Local\\Temp\\") || IContains(imagePathUtf8, "\\Windows\\Temp\\")) {
            Finding f;
            f.ts = NowIso8601();
            f.rule = "Process image path under user/system Temp (staging heuristic)";
            f.severity = "low";
            f.sensor = "edr";
            f.pid = pid;
            f.summary = "process image path under Temp directory";
            std::string ctx = "{\"imagePath\":\"";
            changmen::jsonutil::AppendJsonEscaped(ctx, imagePathUtf8);
            ctx += "\"}";
            f.contextJson = std::move(ctx);
            ProcessProfile prof{};
            const bool hasProf = GetProcessProfile(pid, prof);
            if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
                sink.Emit(f);
            }
        }

        // Rule: PowerShell located in Temp (fake/renamed dropper).
        if (IContains(imagePathUtf8, "powershell") && IContains(imagePathUtf8, "\\Temp\\")) {
            Finding f;
            f.ts = NowIso8601();
            f.rule = "PowerShell image path under a Temp directory";
            f.severity = "medium";
            f.sensor = "edr";
            f.pid = pid;
            f.summary = "powershell image under Temp (likely masquerade)";
            std::string ctx = "{\"imagePath\":\"";
            changmen::jsonutil::AppendJsonEscaped(ctx, imagePathUtf8);
            ctx += "\"}";
            f.contextJson = std::move(ctx);
            ProcessProfile prof{};
            const bool hasProf = GetProcessProfile(pid, prof);
            if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
                sink.Emit(f);
            }
        }
    }
}

void OnWfpFlow(LocalFindingsSink& sink,
               bool blocked,
               unsigned long long pid,
               const std::string& processPathUtf8,
               const std::string& remoteAddr,
               int remotePort) {
    // Pass-through telemetry: rate-limit to avoid JSONL storms; blocked flows always emit.
    if (!blocked) {
        const std::string key = "wfpflow|" + std::to_string(pid) + "|" + remoteAddr + "|" + std::to_string(remotePort);
        if (!ShouldEmitByRateLimit(key, std::chrono::seconds(4))) {
            return;
        }
    }
    Finding f;
    f.ts = NowIso8601();
    f.sensor = "wfp";
    f.pid = pid;
    if (blocked) {
        f.rule = "WFP blocked flow";
        f.severity = "high";
        f.summary = "network flow blocked by policy";
    } else {
        f.rule = "WFP flow telemetry";
        f.severity = "low";
        f.summary = "WFP ALE flow (for operator IP/port pick; rate-limited)";
    }
    std::string ctx = "{\"remoteAddr\":\"";
    changmen::jsonutil::AppendJsonEscaped(ctx, remoteAddr);
    ctx += "\",\"remotePort\":";
    ctx += std::to_string(remotePort);
    ctx += ",\"blocked\":";
    ctx += blocked ? "true" : "false";
    if (!processPathUtf8.empty()) {
        ctx += ",\"processPath\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, processPathUtf8);
        ctx += "\"";
    }
    ctx += "}";
    f.contextJson = std::move(ctx);
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
        sink.Emit(f);
    }
}

void OnMinifilterFile(LocalFindingsSink& sink,
                      const std::string& eventType,
                      unsigned long long pid,
                      const std::string& filePathUtf8,
                      const std::string& processImagePathUtf8,
                      unsigned long long detectionFlags,
                      unsigned long long detectionScore,
                      unsigned long long detectionReason) {
    // Rule: sensitive path hints.
    if (filePathUtf8.empty()) return;
    const bool sensitiveKeyword = IContains(filePathUtf8, "lsass") || IContains(filePathUtf8, "\\SAM") || IContains(filePathUtf8, "mimikatz");
    const bool dllHijackHint = (detectionReason & 0x1ULL) != 0 || (detectionReason & 0x2ULL) != 0 || detectionScore >= 70;
    if (!sensitiveKeyword && !dllHijackHint) return;
    Finding f;
    f.ts = NowIso8601();
    f.rule = dllHijackHint ? "DLL hijack precursor from minifilter stage" : "Sensitive file path (lsass / SAM hint)";
    f.severity = dllHijackHint ? "high" : "high";
    f.sensor = "minifilter";
    f.pid = pid;
    f.summary = dllHijackHint ? "file open stage indicates dll hijack pattern before image mapping" : "minifilter file path hit sensitive keyword";
    std::string ctx = "{\"eventType\":\"";
    changmen::jsonutil::AppendJsonEscaped(ctx, eventType);
    ctx += "\",\"filePath\":\"";
    changmen::jsonutil::AppendJsonEscaped(ctx, filePathUtf8);
    ctx += "\"";
    if (!processImagePathUtf8.empty()) {
        ctx += ",\"processImagePath\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, processImagePathUtf8);
        ctx += "\"";
    }
    ctx += ",\"detectionFlags\":";
    ctx += std::to_string(detectionFlags);
    ctx += ",\"detectionScore\":";
    ctx += std::to_string(detectionScore);
    ctx += ",\"detectionReason\":";
    ctx += std::to_string(detectionReason);
    ctx += "}";
    f.contextJson = std::move(ctx);
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
        sink.Emit(f);
    }
}

void OnEdrImageLoad(LocalFindingsSink& sink,
                    unsigned long long pid,
                    const std::string& imageLoadPathUtf8) {
    if (imageLoadPathUtf8.empty()) return;

    // BEOTM-like heuristic: DLL load from Temp / user-writable locations.
    const bool isDll = IContains(imageLoadPathUtf8, ".dll");
    const bool fromTemp = IContains(imageLoadPathUtf8, "\\Temp\\") ||
                          IContains(imageLoadPathUtf8, "\\AppData\\Local\\Temp\\") ||
                          IContains(imageLoadPathUtf8, "\\Windows\\Temp\\");
    const bool fromUsers = IContains(imageLoadPathUtf8, "\\Users\\") || IContains(imageLoadPathUtf8, "\\ProgramData\\");

    if (isDll && (fromTemp || fromUsers)) {
        Finding f;
        f.ts = NowIso8601();
        f.rule = "DLL loaded from user-writable path (possible sideload/injection)";
        f.severity = fromTemp ? "high" : "medium";
        f.sensor = "edr";
        f.pid = pid;
        f.summary = "image load path looks user-writable";
        std::string ctx = "{\"imageLoadPath\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, imageLoadPathUtf8);
        ctx += "\"}";
        f.contextJson = std::move(ctx);
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
            sink.Emit(f);
        }
    }
}

void OnDllHijackSignal(LocalFindingsSink& sink,
                       unsigned long long pid,
                       const std::string& imagePathUtf8,
                       const std::string& baseNameUtf8,
                       unsigned long long signatureLevel,
                       unsigned long long signatureType,
                       unsigned long long flags,
                       unsigned long long reasonBits,
                       unsigned long long confidenceScore) {
    if ((reasonBits & 0x1ULL) == 0 && (reasonBits & 0x2ULL) == 0 && confidenceScore < 70) {
        return;
    }
    Finding f;
    f.ts = NowIso8601();
    f.rule = "Potential DLL hijack (path/name/signature correlation)";
    f.severity = confidenceScore >= 80 ? "critical" : "high";
    f.sensor = "edr";
    f.pid = pid;
    f.summary = "dll load hits high-confidence hijack combination";
    std::string ctx = "{\"imagePath\":\"";
    changmen::jsonutil::AppendJsonEscaped(ctx, imagePathUtf8);
    ctx += "\"";
    if (!baseNameUtf8.empty()) {
        ctx += ",\"baseName\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, baseNameUtf8);
        ctx += "\"";
    }
    ctx += ",\"signatureLevel\":";
    ctx += std::to_string(signatureLevel);
    ctx += ",\"signatureType\":";
    ctx += std::to_string(signatureType);
    ctx += ",\"flags\":";
    ctx += std::to_string(flags);
    ctx += ",\"reasonBits\":";
    ctx += std::to_string(reasonBits);
    ctx += ",\"confidenceScore\":";
    ctx += std::to_string(confidenceScore);
    ctx += "}";
    f.contextJson = std::move(ctx);
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "T1574.001")) {
        sink.Emit(f);
    }
}

void OnEdrProcessCreateCommandLine(LocalFindingsSink& sink,
                                   unsigned long long pid,
                                   const std::string& commandLineUtf8,
                                   const std::string& imagePathUtf8) {
    UpdateProcessProfile(pid, 0, 0, &imagePathUtf8, &commandLineUtf8);

    if (commandLineUtf8.empty()) return;

    // Minimal high-signal patterns (local heuristic).
    const bool enc = IContains(commandLineUtf8, " -enc") || IContains(commandLineUtf8, " /enc") || IContains(commandLineUtf8, "-encodedcommand");
    const bool b64 = IContains(commandLineUtf8, "frombase64string") || IContains(commandLineUtf8, " -e ") || IContains(commandLineUtf8, "base64");
    const bool lolbin = IContains(commandLineUtf8, "rundll32") || IContains(commandLineUtf8, "regsvr32") ||
                        IContains(commandLineUtf8, "mshta") || IContains(commandLineUtf8, "wmic ") ||
                        IContains(commandLineUtf8, "powershell") || IContains(commandLineUtf8, "cmd.exe /c");

    if (!(enc || (b64 && IContains(commandLineUtf8, "powershell")) || lolbin)) {
        return;
    }
    UpdateChainSuspiciousCmd(pid);

    Finding f;
    f.ts = NowIso8601();
    f.rule = "Suspicious process command line (LOLBin/encoded)";
    f.severity = enc ? "high" : "medium";
    f.sensor = "edr";
    f.pid = pid;
    f.summary = "command line contains suspicious patterns";
    std::string ctx = "{\"commandLine\":\"";
    changmen::jsonutil::AppendJsonEscaped(ctx, commandLineUtf8);
    ctx += "\"";
    if (!imagePathUtf8.empty()) {
        ctx += ",\"imagePath\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, imagePathUtf8);
        ctx += "\"";
    }
    ctx += "}";
    f.contextJson = std::move(ctx);
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
        sink.Emit(f);
    }
}

void OnRegistryWrite(LocalFindingsSink& sink,
                     unsigned long long pid,
                     unsigned long long op,
                     const std::string& registryPathUtf8) {
    if (registryPathUtf8.empty()) return;

    // These paths mirror the kernel-side filter, but local detection makes it visible/auditable.
    const bool isRun = IContains(registryPathUtf8, "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    const bool isSvc = IContains(registryPathUtf8, "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services");
    const bool isIfeo = IContains(registryPathUtf8, "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options");
    if (!(isRun || isSvc || isIfeo)) {
        return;
    }

    Finding f;
    f.ts = NowIso8601();
    f.rule = "Sensitive registry write (persistence / tampering)";
    f.severity = isSvc ? "high" : "medium";
    f.sensor = "edr";
    f.pid = pid;
    f.summary = "registry write under a sensitive key";
    std::string ctx = "{\"op\":";
    ctx += std::to_string(op);
    ctx += ",\"registryPath\":\"";
    changmen::jsonutil::AppendJsonEscaped(ctx, registryPathUtf8);
    ctx += "\"}";
    f.contextJson = std::move(ctx);
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "")) {
        sink.Emit(f);
    }
}

void OnRemoteThreadCreate(LocalFindingsSink& sink,
                          unsigned long long targetPid,
                          unsigned long long creatorPid,
                          unsigned long long tid) {
    if (targetPid == 0 || targetPid == 4) return;
    if (creatorPid == 0 || creatorPid == 4) return;
    if (targetPid == creatorPid) return;

    Finding f;
    f.ts = NowIso8601();
    f.rule = "Remote thread create (cross-process) heuristic";
    f.severity = "high";
    f.sensor = "edr";
    f.pid = targetPid;
    f.summary = "thread created by a different process (possible injection)";
    f.contextJson = "{\"targetPid\":" + std::to_string(targetPid) +
                    ",\"creatorPid\":" + std::to_string(creatorPid) +
                    ",\"tid\":" + std::to_string(tid) + "}";
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(targetPid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, creatorPid, hasProf ? &prof : nullptr, true, targetPid, "T1055")) {
        sink.Emit(f);
    }
    UpdateChainRemoteThread(targetPid);
}

void OnObjectProcessAccess(LocalFindingsSink& sink,
                           unsigned long long actorPid,
                           unsigned long long targetPid,
                           unsigned long long objectType,
                           unsigned long long desiredAccess,
                           unsigned long long originalDesiredAccess,
                           unsigned long long objectFlags) {
    const bool isRemote = (objectFlags & 0x1ULL) != 0;
    // Low-FP baseline: drop kernel/system-origin noise from PID 4 in alert-only mode.
    if (actorPid == 4ULL) {
        return;
    }
    const bool hasVmWrite = (objectFlags & 0x2ULL) != 0;
    const bool hasVmOp = (objectFlags & 0x4ULL) != 0;
    const bool hasCreateThread = (objectFlags & 0x8ULL) != 0;
    const bool hasVmRead = (objectFlags & 0x10ULL) != 0;
    const bool targetLsass = (objectFlags & 0x20ULL) != 0;
    const bool hasThreadSetContext = (objectFlags & 0x40ULL) != 0;
    const bool hasThreadSuspendResume = (objectFlags & 0x80ULL) != 0;
    const bool injectPrimitive = isRemote && hasVmWrite && hasVmOp;
    const bool credDumpPrimitive = isRemote && hasVmRead && targetLsass;
    const bool threadHijackPrimitive = (objectType == 2ULL) && isRemote && hasThreadSetContext;
    if ((!injectPrimitive && !credDumpPrimitive && !threadHijackPrimitive) || targetPid == 0) {
        return;
    }
    if (injectPrimitive) {
        UpdateChainRemoteMemWrite(targetPid);
    }

    const std::string baseKey = std::to_string(actorPid) + "->" + std::to_string(targetPid);

    if (injectPrimitive && ShouldEmitByRateLimit("vmwrite|" + baseKey, std::chrono::seconds(8))) {
        Finding f;
        f.ts = NowIso8601();
        f.sensor = "edr";
        f.pid = targetPid;
        f.rule = "Remote process VM write primitive (NtWriteVirtualMemory risk)";
        f.severity = hasCreateThread ? "critical" : "high";
        f.summary = hasCreateThread
            ? "remote handle has VM_WRITE/VM_OPERATION/CREATE_THREAD (CreateRemoteThread chain risk)"
            : "remote handle has VM_WRITE/VM_OPERATION (memory write/inject primitive)";
        std::string ctx = "{\"actorPid\":";
        ctx += std::to_string(actorPid);
        ctx += ",\"targetPid\":";
        ctx += std::to_string(targetPid);
        ctx += ",\"desiredAccess\":";
        ctx += std::to_string(desiredAccess);
        ctx += ",\"originalDesiredAccess\":";
        ctx += std::to_string(originalDesiredAccess);
        ctx += ",\"hasCreateThread\":";
        ctx += hasCreateThread ? "true" : "false";
        ctx += "}";
        f.contextJson = std::move(ctx);
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(targetPid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, actorPid, hasProf ? &prof : nullptr, true, targetPid, "T1055")) {
            sink.Emit(f);
        }
    }

    if (injectPrimitive && hasCreateThread) {
        if (ShouldEmitByRateLimit("wxprecursor|" + baseKey, std::chrono::seconds(12))) {
            Finding execF;
            execF.ts = NowIso8601();
            execF.sensor = "edr";
            execF.pid = targetPid;
            execF.rule = "Possible W->X / remote execution chain precursor";
            execF.severity = "critical";
            execF.summary = "remote process handle combines VM write, VM operation and thread creation rights";
            std::string exCtx = "{\"actorPid\":";
            exCtx += std::to_string(actorPid);
            exCtx += ",\"targetPid\":";
            exCtx += std::to_string(targetPid);
            exCtx += ",\"technique\":\"T1055\"}";
            execF.contextJson = std::move(exCtx);
            ProcessProfile prof{};
            const bool hasProf = GetProcessProfile(targetPid, prof);
            if (!ApplyPolicyAndMaybeSuppress(execF, actorPid, hasProf ? &prof : nullptr, true, targetPid, "T1055")) {
                sink.Emit(execF);
            }
        }
    }

    if (credDumpPrimitive && ShouldEmitByRateLimit("lsassread|" + baseKey, std::chrono::seconds(15))) {
        Finding cred;
        cred.ts = NowIso8601();
        cred.sensor = "edr";
        cred.pid = targetPid;
        cred.rule = "Potential credential dump attempt (lsass VM_READ)";
        cred.severity = "critical";
        cred.summary = "remote process requested VM_READ on lsass process";
        std::string cctx = "{\"actorPid\":";
        cctx += std::to_string(actorPid);
        cctx += ",\"targetPid\":";
        cctx += std::to_string(targetPid);
        cctx += ",\"desiredAccess\":";
        cctx += std::to_string(desiredAccess);
        cctx += ",\"originalDesiredAccess\":";
        cctx += std::to_string(originalDesiredAccess);
        cctx += ",\"target\":\"lsass.exe\"}";
        cred.contextJson = std::move(cctx);
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(targetPid, prof);
        if (!ApplyPolicyAndMaybeSuppress(cred, actorPid, hasProf ? &prof : nullptr, true, targetPid, "T1003")) {
            sink.Emit(cred);
        }
    }

    if (threadHijackPrimitive && ShouldEmitByRateLimit("threadctx|" + baseKey, std::chrono::seconds(10))) {
        // Require nearby suspicious behavior to reduce thread-context noise.
        if (!HasRecentBehaviorSignal(targetPid, std::chrono::seconds(20))) {
            return;
        }
        Finding th;
        th.ts = NowIso8601();
        th.sensor = "edr";
        th.pid = targetPid;
        th.rule = "Remote thread context manipulation (Thread Hijacking risk)";
        th.severity = hasThreadSuspendResume ? "critical" : "high";
        th.summary = hasThreadSuspendResume
            ? "remote thread handle has SET_CONTEXT + SUSPEND/RESUME rights"
            : "remote thread handle has SET_CONTEXT right";
        std::string tctx = "{\"actorPid\":";
        tctx += std::to_string(actorPid);
        tctx += ",\"targetPid\":";
        tctx += std::to_string(targetPid);
        tctx += ",\"desiredAccess\":";
        tctx += std::to_string(desiredAccess);
        tctx += ",\"originalDesiredAccess\":";
        tctx += std::to_string(originalDesiredAccess);
        tctx += ",\"hasThreadSuspendResume\":";
        tctx += hasThreadSuspendResume ? "true" : "false";
        tctx += ",\"technique\":\"T1055.003\"}";
        th.contextJson = std::move(tctx);
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(targetPid, prof);
        if (!ApplyPolicyAndMaybeSuppress(th, actorPid, hasProf ? &prof : nullptr, true, targetPid, "T1055.003")) {
            sink.Emit(th);
        }
    }

}

void OnVadSignal(LocalFindingsSink& sink,
                 unsigned long long pid,
                 unsigned long long reasonCode,
                 unsigned long long vadAction,
                 unsigned long long buildNumber,
                 unsigned long long expectedBase,
                 unsigned long long vadStart,
                 unsigned long long vadEnd,
                 const std::string& modulePathUtf8) {
    if (reasonCode == 0) return;

    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if ((reasonCode == 6 || reasonCode == 7)) {
        // Per-process VAD critical cooldown to avoid alert storms from repeated callbacks.
        std::string vadKey = "vadcrit|" + std::to_string(pid) + "|" + std::to_string(reasonCode) +
                             "|" + std::to_string(expectedBase) + "|" + std::to_string(vadStart);
        if (!ShouldEmitByRateLimit(vadKey, std::chrono::seconds(15))) {
            return;
        }
        // Known noisy system host processes often trigger transient VAD mismatch noise.
        if (reasonCode == 7 && hasProf && IsKnownSystemHostNoise(prof.imagePath)) {
            std::string noiseKey = "vadnoise|" + std::to_string(pid) + "|" + prof.imagePath;
            if (!ShouldEmitByRateLimit(noiseKey, std::chrono::seconds(120))) {
                return;
            }
            // Session-learning suppression for repeated known noisy hosts.
            if (ShouldSuppressByLearningNoise(noiseKey, 2)) {
                return;
            }
        }
    }

    Finding f;
    f.ts = NowIso8601();
    f.sensor = "edr";
    f.pid = pid;
    f.severity = "medium";
    f.rule = "VAD signal";
    f.summary = "VAD/image integrity signal";
    switch (reasonCode) {
    case 1:
        f.rule = "VAD unsupported build";
        f.severity = "low";
        f.summary = "VAD inspection unsupported on this Windows build";
        break;
    case 2:
        f.rule = "VAD process base missing (hollowing hint)";
        f.severity = "high";
        f.summary = "process image base missing during create";
        break;
    case 3:
        f.rule = "VAD process image under Temp";
        f.severity = "medium";
        f.summary = "process image path points to Temp";
        break;
    case 4:
        f.rule = "VAD DLL load from writable path";
        f.severity = "high";
        f.summary = "DLL load path is user-writable";
        break;
    case 5:
        f.rule = "VAD ntdll mapping anomaly";
        f.severity = "high";
        f.summary = "ntdll loaded from non-System32 path";
        break;
    case 6:
        f.rule = "VAD/PEB image base mismatch (hollowing/tampering)";
        f.severity = HasRecentBehaviorSignal(pid, std::chrono::seconds(20)) ? "critical" : "high";
        f.summary = "PEB.ImageBaseAddress differs from kernel section base";
        break;
    case 7:
        f.rule = "VAD tree image base mismatch (hollowing/tampering)";
        f.severity = HasRecentBehaviorSignal(pid, std::chrono::seconds(20)) ? "critical" : "high";
        f.summary = "VAD tree image base differs from PEB.ImageBaseAddress";
        break;
    default:
        break;
    }
    std::string ctx = "{\"reasonCode\":";
    ctx += std::to_string(reasonCode);
    ctx += ",\"buildNumber\":";
    ctx += std::to_string(buildNumber);
    ctx += ",\"vadAction\":";
    ctx += std::to_string(vadAction);
    ctx += ",\"expectedBase\":";
    ctx += std::to_string(expectedBase);
    ctx += ",\"vadStart\":";
    ctx += std::to_string(vadStart);
    ctx += ",\"vadEnd\":";
    ctx += std::to_string(vadEnd);
    if (!modulePathUtf8.empty()) {
        ctx += ",\"modulePath\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, modulePathUtf8);
        ctx += "\"";
    }
    if (hasProf) {
        if (prof.ppid != 0) {
            ctx += ",\"ppid\":";
            ctx += std::to_string(prof.ppid);
        }
        if (prof.creatorPid != 0) {
            ctx += ",\"creatorPid\":";
            ctx += std::to_string(prof.creatorPid);
        }
        if (!prof.imagePath.empty()) {
            ctx += ",\"imagePath\":\"";
            changmen::jsonutil::AppendJsonEscaped(ctx, prof.imagePath);
            ctx += "\"";
        }
        if (!prof.commandLine.empty()) {
            ctx += ",\"commandLine\":\"";
            changmen::jsonutil::AppendJsonEscaped(ctx, prof.commandLine);
            ctx += "\"";
        }
    }
    ctx += "}";
    f.contextJson = std::move(ctx);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "T1055.012")) {
        sink.Emit(f);
    }

    if (reasonCode == 6 || reasonCode == 7) {
        UpdateChainVadCritical(pid);
        if (ShouldEmitCorrelatedChain(pid)) {
            ProcessProfile prof{};
            GetProcessProfile(pid, prof);
            Finding chain;
            chain.ts = NowIso8601();
            chain.rule = "Correlated hollowing chain (process+behavior+VAD)";
            chain.severity = "critical";
            chain.sensor = "edr";
            chain.pid = pid;
            chain.summary = "multi-signal correlation (execution behavior + VAD mismatch)";
            std::string chainCtx = "{\"pid\":";
            chainCtx += std::to_string(pid);
            chainCtx += ",\"signals\":[\"process_create\",\"vad_mismatch\"";
            {
                std::lock_guard<std::mutex> lk(g_profileMu);
                auto it = g_chainStates.find(pid);
                if (it != g_chainStates.end()) {
                    if (it->second.sawRemoteThread) {
                        chainCtx += ",\"remote_thread\"";
                    }
                    if (it->second.sawSuspiciousCmd) {
                        chainCtx += ",\"suspicious_cmdline\"";
                    }
                    if (it->second.sawRemoteMemWrite) {
                        chainCtx += ",\"remote_vm_write\"";
                    }
                }
            }
            chainCtx += "]";
            if (!prof.imagePath.empty()) {
                chainCtx += ",\"imagePath\":\"";
                changmen::jsonutil::AppendJsonEscaped(chainCtx, prof.imagePath);
                chainCtx += "\"";
            }
            if (!prof.commandLine.empty()) {
                chainCtx += ",\"commandLine\":\"";
                changmen::jsonutil::AppendJsonEscaped(chainCtx, prof.commandLine);
                chainCtx += "\"";
            }
            if (prof.ppid != 0) {
                chainCtx += ",\"ppid\":";
                chainCtx += std::to_string(prof.ppid);
            }
            if (prof.creatorPid != 0) {
                chainCtx += ",\"creatorPid\":";
                chainCtx += std::to_string(prof.creatorPid);
            }
            chainCtx += "}";
            chain.contextJson = std::move(chainCtx);
            ProcessProfile p2{};
            const bool hasP2 = GetProcessProfile(pid, p2);
            if (!ApplyPolicyAndMaybeSuppress(chain, 0, hasP2 ? &p2 : nullptr, false, std::nullopt, "T1055.012")) {
                sink.Emit(chain);
            }
        }
    }
}

void OnSyscallSignal(LocalFindingsSink& sink,
                     unsigned long long pid,
                     unsigned long long relatedId,
                     unsigned long long syscallId,
                     unsigned long long reasonCode,
                     unsigned long long syscallFlags,
                     unsigned long long rip,
                     const std::string& modulePathUtf8) {
    if (reasonCode == 0) return;
    // Safety valve: if section path is clearly ntdll, suppress this as likely false-positive.
    if (!modulePathUtf8.empty() &&
        (IContains(modulePathUtf8, "\\System32\\ntdll.dll") ||
         IContains(modulePathUtf8, "\\SysWOW64\\ntdll.dll"))) {
        return;
    }
    {
        std::string key = "syscall|" + std::to_string(pid) + "|" + std::to_string(syscallId) + "|" + std::to_string(rip);
        if (!ShouldEmitByRateLimit(key, std::chrono::seconds(3))) {
            return;
        }
    }
    Finding f;
    f.ts = NowIso8601();
    f.sensor = "edr";
    f.pid = pid;
    f.rule = "Direct syscall source anomaly (RIP out of ntdll)";
    f.severity = "high";
    f.summary = "syscall return address is outside expected ntdll mapping";
    std::string ctx = "{\"syscallId\":";
    ctx += std::to_string(syscallId);
    ctx += ",\"reasonCode\":";
    ctx += std::to_string(reasonCode);
    ctx += ",\"rip\":";
    ctx += std::to_string(rip);
    if (!modulePathUtf8.empty()) {
        ctx += ",\"sectionPath\":\"";
        changmen::jsonutil::AppendJsonEscaped(ctx, modulePathUtf8);
        ctx += "\"";
    }
    if (relatedId != 0) {
        ctx += ",\"relatedId\":";
        ctx += std::to_string(relatedId);
    }
    if (syscallFlags != 0) {
        ctx += ",\"syscallFlags\":";
        ctx += std::to_string(syscallFlags);
    }
    ctx += "}";
    f.contextJson = std::move(ctx);
    if (reasonCode == 1) {
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "")) {
            sink.Emit(f);
        }
        return;
    }

    if (reasonCode == 2) {
        f.rule = "Executable writable memory allocation via syscall";
        f.severity = "critical";
        f.summary = "NtAllocateVirtualMemory requested RWX-style protection";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055")) {
            sink.Emit(f);
        }
        return;
    }
    if (reasonCode == 3) {
        f.rule = "Potential credential read via NtReadVirtualMemory";
        f.severity = "critical";
        f.summary = "remote NtReadVirtualMemory targeting lsass process";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr, true,
                                         relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1003")) {
            sink.Emit(f);
        }
        return;
    }
    if (reasonCode == 4) {
        f.rule = "Executable protection transition via syscall";
        f.severity = "high";
        f.summary = "NtProtectVirtualMemory changed memory to executable";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055")) {
            sink.Emit(f);
        }
        if ((syscallFlags & 0x2ULL) != 0 && relatedId != 0) {
            if (ShouldEmitByRateLimit("threadctx-chain|" + std::to_string(pid) + "->" + std::to_string(relatedId),
                                      std::chrono::seconds(8))) {
                Finding chain;
                chain.ts = NowIso8601();
                chain.sensor = "edr";
                chain.pid = pid;
                chain.rule = "Thread execution preparation chain (remote memory -> executable)";
                chain.severity = "critical";
                chain.summary = "remote handle and executable transition indicate thread-hijack/injection preparation";
                chain.contextJson = "{\"pid\":" + std::to_string(pid) +
                                    ",\"relatedId\":" + std::to_string(relatedId) +
                                    ",\"syscallId\":" + std::to_string(syscallId) + "}";
                ProcessProfile prof2{};
                const bool hasProf2 = GetProcessProfile(pid, prof2);
                if (!ApplyPolicyAndMaybeSuppress(chain, relatedId, hasProf2 ? &prof2 : nullptr, true,
                                                 relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055")) {
                    sink.Emit(chain);
                }
            }
        }
        return;
    }
    if (reasonCode == 5) {
        if (relatedId != 0) UpdateChainApcQueue(relatedId);
        f.rule = "APC queue syscall primitive (NtQueueApcThread/Ex)";
        f.severity = ((syscallFlags & 0x2ULL) != 0) ? "high" : "medium";
        f.summary = ((syscallFlags & 0x2ULL) != 0)
            ? "remote APC queue primitive observed"
            : "APC queue syscall observed";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055.004")) {
            sink.Emit(f);
        }
        return;
    }
    if (reasonCode == 6) {
        if (relatedId != 0) UpdateChainSetContext(relatedId);
        f.rule = "Thread context tampering syscall (NtSetContextThread)";
        f.severity = ((syscallFlags & 0x2ULL) != 0) ? "critical" : "high";
        f.summary = ((syscallFlags & 0x2ULL) != 0)
            ? "remote thread context modification primitive observed"
            : "thread context modification syscall observed";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055.003")) {
            sink.Emit(f);
        }
        if (relatedId != 0 &&
            ShouldEmitByRateLimit("setctx-chain|" + std::to_string(pid) + "->" + std::to_string(relatedId),
                                  std::chrono::seconds(8))) {
            Finding chain;
            chain.ts = NowIso8601();
            chain.sensor = "edr";
            chain.pid = pid;
            chain.rule = "Thread hijack chain precursor (SetContext + remote thread)";
            chain.severity = "critical";
            chain.summary = "NtSetContextThread indicates potential thread hijacking chain";
            chain.contextJson = "{\"pid\":" + std::to_string(pid) +
                                ",\"relatedId\":" + std::to_string(relatedId) +
                                ",\"syscallId\":" + std::to_string(syscallId) + "}";
            ProcessProfile prof2{};
            const bool hasProf2 = GetProcessProfile(pid, prof2);
            if (!ApplyPolicyAndMaybeSuppress(chain, relatedId, hasProf2 ? &prof2 : nullptr, true,
                                             relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055.003")) {
                sink.Emit(chain);
            }
        }
        return;
    }
    if (reasonCode == 7) {
        f.rule = "Syscall stack return anomaly (possible stack spoofing)";
        f.severity = "critical";
        f.summary = "user return address for syscall path is outside expected ntdll mappings";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "")) {
            sink.Emit(f);
        }
        return;
    }
    if (reasonCode == 8) {
        f.rule = "RET-gadget syscall origin anomaly (CET/stack evasion hint)";
        f.severity = "critical";
        f.summary = "syscall RIP starts from a RET gadget outside expected ntdll mappings";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                         (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "")) {
            sink.Emit(f);
        }
        return;
    }
    if (reasonCode == 9) {
        f.rule = "Large remote memory write syscall primitive";
        f.severity = "high";
        f.summary = "NtWriteVirtualMemory to remote target with large write size";
        ProcessProfile prof{};
        const bool hasProf = GetProcessProfile(pid, prof);
        if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr, true,
                                         relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "T1055")) {
            sink.Emit(f);
        }
        return;
    }
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, relatedId, hasProf ? &prof : nullptr,
                                     (syscallFlags & 0x2ULL) != 0, relatedId ? std::optional<unsigned long long>(relatedId) : std::nullopt, "")) {
        sink.Emit(f);
    }
}

void OnSleepMaskStackSignal(LocalFindingsSink& sink,
                            unsigned long long pid,
                            unsigned long long tid,
                            unsigned long long rip,
                            unsigned long long rsp,
                            unsigned long long ret,
                            unsigned long protect,
                            unsigned long memType,
                            bool ripExec,
                            bool ripImage,
                            bool retExec,
                            bool retImage) {
    Finding f;
    f.ts = NowIso8601();
    f.rule = "Sleep mask stack anomaly (non-image executable frame)";
    f.severity = (ripExec && !ripImage && retExec && !retImage) ? "critical" : "high";
    f.sensor = "edr";
    f.pid = pid;
    f.summary = "thread context points to executable memory outside image mapping";
    std::string ctx = "{\"tid\":";
    ctx += std::to_string(tid);
    ctx += ",\"rip\":";
    ctx += std::to_string(rip);
    ctx += ",\"rsp\":";
    ctx += std::to_string(rsp);
    ctx += ",\"ret\":";
    ctx += std::to_string(ret);
    ctx += ",\"protect\":";
    ctx += std::to_string(static_cast<unsigned long long>(protect));
    ctx += ",\"memType\":";
    ctx += std::to_string(static_cast<unsigned long long>(memType));
    ctx += ",\"ripExec\":";
    ctx += ripExec ? "true" : "false";
    ctx += ",\"ripImage\":";
    ctx += ripImage ? "true" : "false";
    ctx += ",\"retExec\":";
    ctx += retExec ? "true" : "false";
    ctx += ",\"retImage\":";
    ctx += retImage ? "true" : "false";
    ctx += "}";
    f.contextJson = std::move(ctx);
    ProcessProfile prof{};
    const bool hasProf = GetProcessProfile(pid, prof);
    if (!ApplyPolicyAndMaybeSuppress(f, 0, hasProf ? &prof : nullptr, false, std::nullopt, "T1622")) {
        sink.Emit(f);
    }
}

} // namespace changmen::local_detect

