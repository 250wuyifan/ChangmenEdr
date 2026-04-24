#include "LocalPolicy.h"

#include "CloudJson.h"

#include <windows.h>

#include <cstdio>
#include <fstream>

namespace changmen::local_policy {

namespace {

unsigned long long NowEpochMs() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    return ui.QuadPart / 10000ULL;
}

std::wstring TrimTrailingSlash(std::wstring s) {
    while (!s.empty() && (s.back() == L'/' || s.back() == L'\\')) {
        s.pop_back();
    }
    return s;
}

} // namespace

LocalPolicy::LocalPolicy() : path_(PathFromEnvOrDefault()) {}

std::wstring LocalPolicy::DefaultPolicyPath() {
    wchar_t base[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", base, static_cast<DWORD>(std::size(base))) == 0) {
        return L"local_policy.json";
    }
    std::wstring p(base);
    p = TrimTrailingSlash(p);
    p += L"\\CHANGMEN";
    CreateDirectoryW(p.c_str(), nullptr);
    p += L"\\local_policy.json";
    return p;
}

std::wstring LocalPolicy::PathFromEnvOrDefault() {
    wchar_t b[4096]{};
    if (GetEnvironmentVariableW(L"CHANGMEN_LOCAL_POLICY_PATH", b, static_cast<DWORD>(std::size(b))) > 0 && wcslen(b) > 0) {
        return b;
    }
    return DefaultPolicyPath();
}

void LocalPolicy::ConfigurePath(std::wstring path) {
    std::lock_guard<std::mutex> lk(mu_);
    path_ = std::move(path);
    lastMtimeMs_ = 0;
    lastCheckMs_ = 0;
}

std::wstring LocalPolicy::PolicyPath() const {
    std::lock_guard<std::mutex> lk(mu_);
    return path_;
}

unsigned long long LocalPolicy::FileMtimeMs(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) {
        return 0;
    }
    ULARGE_INTEGER ui{};
    ui.LowPart = fad.ftLastWriteTime.dwLowDateTime;
    ui.HighPart = fad.ftLastWriteTime.dwHighDateTime;
    return ui.QuadPart / 10000ULL;
}

bool LocalPolicy::ReadUtf8File(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (8LL * 1024LL * 1024LL)) {
        CloseHandle(h);
        return false;
    }
    std::string buf(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD got = 0;
    const BOOL ok = ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr);
    CloseHandle(h);
    if (!ok || got == 0) {
        return false;
    }
    buf.resize(got);
    // Trim UTF-8 BOM if present.
    if (buf.size() >= 3 && static_cast<unsigned char>(buf[0]) == 0xEF && static_cast<unsigned char>(buf[1]) == 0xBB &&
        static_cast<unsigned char>(buf[2]) == 0xBF) {
        out.assign(buf.begin() + 3, buf.end());
    } else {
        out = std::move(buf);
    }
    return true;
}

bool LocalPolicy::IEquals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

std::optional<std::regex> LocalPolicy::TryRegex(const std::string& pattern) {
    if (pattern.empty()) return std::nullopt;
    try {
        return std::regex(pattern, std::regex::icase);
    } catch (...) {
        return std::nullopt;
    }
}

bool LocalPolicy::MatchAll(const Match& m, const FindingView& v) {
    auto rx = [](const std::optional<std::regex>& r, std::string_view s) -> bool {
        if (!r.has_value()) return true;
        try {
            return std::regex_search(s.begin(), s.end(), *r);
        } catch (...) {
            return false;
        }
    };
    if (m.targetPid.has_value()) {
        if (!v.targetPid.has_value()) return false;
        if (*v.targetPid != *m.targetPid) return false;
    }
    if (m.isMicrosoft.has_value() && v.isMicrosoftSigned != *m.isMicrosoft) return false;
    if (m.isSigned.has_value() && v.isSigned != *m.isSigned) return false;
    if (m.isRemote.has_value() && v.isRemote != *m.isRemote) return false;

    if (!rx(m.rule, v.rule)) return false;
    if (!rx(m.imagePath, v.imagePath)) return false;
    if (!rx(m.parentImage, v.parentImagePath)) return false;
    if (!rx(m.cmdline, v.commandLine)) return false;
    if (!rx(m.publisher, v.publisher)) return false;
    if (!rx(m.technique, v.technique)) return false;
    return true;
}

PolicyDefaults LocalPolicy::Defaults() const {
    std::lock_guard<std::mutex> lk(mu_);
    return defaults_;
}

bool LocalPolicy::RuleEnabled(std::string_view ruleName) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = rules_.find(std::string(ruleName));
    if (it == rules_.end()) return true;
    return it->second.enabled;
}

void LocalPolicy::MaybeReload() {
    const unsigned long long nowMs = NowEpochMs();
    std::wstring path;
    int intervalMs = 2000;
    {
        std::lock_guard<std::mutex> lk(mu_);
        path = path_;
        intervalMs = defaults_.policyReloadIntervalMs;
        if (lastCheckMs_ != 0 && (nowMs - lastCheckMs_) < static_cast<unsigned long long>(intervalMs)) {
            return;
        }
        lastCheckMs_ = nowMs;
    }
    const unsigned long long mt = FileMtimeMs(path);
    if (mt == 0) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (mt == lastMtimeMs_) return;
    }
    (void)LoadNow(nullptr);
}

bool LocalPolicy::LoadNow(std::string* errOut) {
    std::wstring path;
    {
        std::lock_guard<std::mutex> lk(mu_);
        path = path_;
    }
    std::string json;
    if (!ReadUtf8File(path, json)) {
        if (errOut) *errOut = "policy file not found/readable";
        return false;
    }
    std::string err;
    const bool ok = ParseFromJsonString(json, errOut ? errOut : &err);
    if (ok) {
        const unsigned long long mt = FileMtimeMs(path);
        std::lock_guard<std::mutex> lk(mu_);
        if (mt != 0) lastMtimeMs_ = mt;
    }
    return ok;
}

static std::optional<std::string> FindStringField(const std::string& json, const char* field) {
    try {
        std::regex re(std::string("\"") + field + "\"\\s*:\\s*\"([^\"]*)\"", std::regex::icase);
        std::smatch m;
        if (std::regex_search(json, m, re)) {
            return m[1].str();
        }
    } catch (...) {
    }
    return std::nullopt;
}

static std::optional<long long> FindIntField(const std::string& json, const char* field) {
    try {
        std::regex re(std::string("\"") + field + "\"\\s*:\\s*(-?[0-9]+)", std::regex::icase);
        std::smatch m;
        if (std::regex_search(json, m, re)) {
            try {
                return std::stoll(m[1].str());
            } catch (...) {
                return std::nullopt;
            }
        }
    } catch (...) {
    }
    return std::nullopt;
}

static void FindStringArray(const std::string& json, const char* field, std::vector<std::string>& out) {
    out.clear();
    try {
        std::regex reBlock(std::string("\"") + field + "\"\\s*:\\s*\\[([^\\]]*)\\]", std::regex::icase);
        std::smatch m;
        if (!std::regex_search(json, m, reBlock)) return;
        const std::string inner = m[1].str();
        std::regex reStr("\"([^\"]*)\"");
        for (std::sregex_iterator it(inner.begin(), inner.end(), reStr), end; it != end; ++it) {
            out.push_back((*it)[1].str());
        }
    } catch (...) {
    }
}

bool LocalPolicy::ParseFromJsonString(const std::string& json, std::string* errOut) {
    // NOTE: constrained JSON parsing: best-effort. We only extract known scalar fields and string arrays.
    PolicyDefaults defs;
    if (auto v = FindIntField(json, "policyReloadIntervalMs")) defs.policyReloadIntervalMs = static_cast<int>(*v);
    if (auto v = FindIntField(json, "findingDedupeWindowSec")) defs.findingDedupeWindowSec = static_cast<int>(*v);
    if (auto v = FindIntField(json, "chainWindowSec")) defs.chainWindowSec = static_cast<int>(*v);
    if (auto v = FindIntField(json, "chainCriticalScore")) defs.chainCriticalScore = static_cast<int>(*v);
    if (auto v = FindIntField(json, "chainHighScore")) defs.chainHighScore = static_cast<int>(*v);
    if (auto v = FindIntField(json, "w_remoteVmWrite")) defs.w_remoteVmWrite = static_cast<int>(*v);
    if (auto v = FindIntField(json, "w_protectWx")) defs.w_protectWx = static_cast<int>(*v);
    if (auto v = FindIntField(json, "w_remoteThread")) defs.w_remoteThread = static_cast<int>(*v);
    if (auto v = FindIntField(json, "w_apcQueue")) defs.w_apcQueue = static_cast<int>(*v);
    if (auto v = FindIntField(json, "w_setContext")) defs.w_setContext = static_cast<int>(*v);
    if (auto v = FindIntField(json, "w_vadMismatch")) defs.w_vadMismatch = static_cast<int>(*v);

    std::vector<std::string> pubs;
    FindStringArray(json, "trustedPublishers", pubs);

    // rules: {"rules":{"RuleName":{"enabled":true,"baseSeverity":"high","score":10}}}
    std::unordered_map<std::string, RuleConfig> rules;
    try {
        std::regex reRules("\"rules\"\\s*:\\s*\\{([\\s\\S]*?)\\}\\s*(,|\\}|$)", std::regex::icase);
        std::smatch rm;
        if (std::regex_search(json, rm, reRules)) {
            const std::string block = rm[1].str();
            std::regex reEntry("\"([^\"]+)\"\\s*:\\s*\\{([^}]*)\\}");
            for (std::sregex_iterator it(block.begin(), block.end(), reEntry), end; it != end; ++it) {
                RuleConfig rc;
                const std::string name = (*it)[1].str();
                const std::string body = (*it)[2].str();
                // enabled
                if (body.find("\"enabled\"") != std::string::npos) {
                    std::regex reEn("\"enabled\"\\s*:\\s*(true|false)", std::regex::icase);
                    std::smatch em;
                    if (std::regex_search(body, em, reEn)) {
                        rc.enabled = IEquals(em[1].str(), "true");
                    }
                }
                if (auto bs = FindStringField(body, "baseSeverity")) rc.baseSeverity = *bs;
                if (auto sc = FindIntField(body, "score")) rc.baseScore = static_cast<int>(*sc);
                if (auto cd = FindIntField(body, "cooldownSec")) rc.cooldownSec = static_cast<int>(*cd);
                rules[name] = std::move(rc);
            }
        }
    } catch (...) {
        // ignore parse failures
    }

    auto parseEntries = [&](const char* field, std::vector<PolicyEntry>& out) {
        out.clear();
        try {
            std::regex reList(std::string("\"") + field + "\"\\s*:\\s*\\[([\\s\\S]*?)\\]\\s*(,|\\}|$)",
                          std::regex::icase);
            std::smatch lm;
            if (!std::regex_search(json, lm, reList)) return;
            const std::string listBody = lm[1].str();
            std::regex reObj("\\{([^\\}]*)\\}");
            size_t idx = 0;
            for (std::sregex_iterator it(listBody.begin(), listBody.end(), reObj), end; it != end; ++it, ++idx) {
                const std::string obj = (*it)[1].str();
                PolicyEntry e;
                e.id = std::string(field) + "#" + std::to_string(idx);
                if (auto id = FindStringField(obj, "id")) e.id = *id;
                if (auto act = FindStringField(obj, "action")) {
                    if (IEquals(*act, "suppress")) e.action = PolicyDecision::Action::Suppress;
                    else if (IEquals(*act, "downrank")) e.action = PolicyDecision::Action::Downrank;
                    else if (IEquals(*act, "uprank")) e.action = PolicyDecision::Action::Uprank;
                    else e.action = PolicyDecision::Action::Emit;
                }
                if (auto sev = FindStringField(obj, "severity")) e.severity = *sev;
                if (auto sd = FindIntField(obj, "scoreDelta")) e.scoreDelta = static_cast<int>(*sd);
                if (auto ttl = FindIntField(obj, "ttlSec")) e.ttlSec = static_cast<int>(*ttl);

                auto setRx = [&](const char* f, std::optional<std::regex>& dst) {
                    if (auto s = FindStringField(obj, f)) dst = TryRegex(*s);
                };
                setRx("rule", e.match.rule);
                setRx("imagePathRegex", e.match.imagePath);
                setRx("parentImageRegex", e.match.parentImage);
                setRx("cmdlineRegex", e.match.cmdline);
                setRx("publisherRegex", e.match.publisher);
                setRx("technique", e.match.technique);
                if (auto tp = FindIntField(obj, "targetPid")) e.match.targetPid = static_cast<unsigned long long>(*tp);
                if (auto ms = FindStringField(obj, "isMicrosoft")) e.match.isMicrosoft = IEquals(*ms, "true");
                if (auto sg = FindStringField(obj, "isSigned")) e.match.isSigned = IEquals(*sg, "true");
                if (auto rm = FindStringField(obj, "isRemote")) e.match.isRemote = IEquals(*rm, "true");
                out.push_back(std::move(e));
            }
        } catch (...) {
        }
    };

    std::vector<PolicyEntry> allow, deny;
    parseEntries("allow", allow);
    parseEntries("deny", deny);

    // Commit.
    {
        std::lock_guard<std::mutex> lk(mu_);
        defaults_ = defs;
        trustedPublishers_ = std::move(pubs);
        rules_ = std::move(rules);
        allow_ = std::move(allow);
        deny_ = std::move(deny);
    }

    if (errOut) errOut->clear();
    return true;
}

PolicyDecision LocalPolicy::Decide(const FindingView& v) const {
    PolicyDecision d;
    // Per-rule enable check.
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = rules_.find(std::string(v.rule));
        if (it != rules_.end()) {
            if (!it->second.enabled) {
                d.action = PolicyDecision::Action::Suppress;
                d.reasons.push_back("policy:rule_disabled");
                return d;
            }
            if (!it->second.baseSeverity.empty()) {
                d.severityOverride = it->second.baseSeverity;
                d.reasons.push_back("policy:rule_baseSeverity");
            }
            if (it->second.baseScore != 0) {
                d.scoreDelta += it->second.baseScore;
                d.reasons.push_back("policy:rule_score");
            }
        }
    }

    // deny wins over allow if both match.
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& e : deny_) {
            if (!MatchAll(e.match, v)) continue;
            d.action = e.action;
            d.scoreDelta += e.scoreDelta;
            if (!e.severity.empty()) d.severityOverride = e.severity;
            d.reasons.push_back("policy:deny:" + e.id);
            return d;
        }
        for (const auto& e : allow_) {
            if (!MatchAll(e.match, v)) continue;
            d.action = e.action;
            d.scoreDelta += e.scoreDelta;
            if (!e.severity.empty()) d.severityOverride = e.severity;
            d.reasons.push_back("policy:allow:" + e.id);
            return d;
        }
    }

    // Publisher-based mild reasons (not a hard rule): used for explainability.
    if (v.isMicrosoftSigned) d.reasons.push_back("publisher:Microsoft");
    else if (!v.publisher.empty()) d.reasons.push_back("publisher:" + std::string(v.publisher));
    else if (!v.isSigned) d.reasons.push_back("publisher:unsigned");

    if (!v.imagePath.empty()) {
        const std::string_view p = v.imagePath;
        if (p.find("\\Windows\\System32\\") != std::string_view::npos) d.reasons.push_back("path:System32");
        if (p.find("\\Temp\\") != std::string_view::npos) d.reasons.push_back("path:Temp");
        if (p.find("\\Users\\") != std::string_view::npos) d.reasons.push_back("path:Users");
    }
    if (v.isRemote) d.reasons.push_back("scope:remote");
    return d;
}

void LocalPolicy::AppendDecisionJson(std::string& contextJsonObject, const PolicyDecision& d, int chainScore) {
    // Ensure JSON object.
    if (contextJsonObject.empty()) {
        contextJsonObject = "{}";
    }
    // Insert before last '}'.
    size_t pos = contextJsonObject.rfind('}');
    if (pos == std::string::npos) {
        contextJsonObject = "{}";
        pos = 1;
    }
    const bool hasFields = contextJsonObject.size() >= 2 && contextJsonObject[0] == '{' && contextJsonObject[1] != '}';
    std::string ins;
    ins.reserve(512);
    if (hasFields) ins += ",";
    ins += "\"decision\":{";
    ins += "\"action\":\"";
    switch (d.action) {
    case PolicyDecision::Action::Emit:
        ins += "emit";
        break;
    case PolicyDecision::Action::Suppress:
        ins += "suppress";
        break;
    case PolicyDecision::Action::Downrank:
        ins += "downrank";
        break;
    case PolicyDecision::Action::Uprank:
        ins += "uprank";
        break;
    }
    ins += "\"";
    ins += ",\"chainScore\":";
    ins += std::to_string(chainScore);
    if (!d.severityOverride.empty()) {
        ins += ",\"severityOverride\":\"";
        changmen::jsonutil::AppendJsonEscaped(ins, d.severityOverride);
        ins += "\"";
    }
    if (d.scoreDelta != 0) {
        ins += ",\"scoreDelta\":";
        ins += std::to_string(d.scoreDelta);
    }
    ins += ",\"reasons\":[";
    for (size_t i = 0; i < d.reasons.size(); ++i) {
        if (i) ins += ",";
        ins += "\"";
        changmen::jsonutil::AppendJsonEscaped(ins, d.reasons[i]);
        ins += "\"";
    }
    ins += "]}";
    contextJsonObject.insert(pos, ins);
}

} // namespace changmen::local_policy

