#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace changmen::local_policy {

struct PolicyDecision {
    enum class Action {
        Emit,
        Suppress,
        Downrank,
        Uprank,
    };

    Action action = Action::Emit;
    // If non-empty, overrides severity on emit/downrank/uprank.
    std::string severityOverride;
    // Additive score modifier (chain/policy can both contribute).
    int scoreDelta = 0;
    // Human-readable reasons to embed into finding context.
    std::vector<std::string> reasons;
};

struct FindingView {
    std::string_view rule;
    std::string_view severity;
    std::string_view sensor;
    unsigned long long pid = 0;
    unsigned long long relatedId = 0;
    // Best-effort enrichment
    std::string_view imagePath;
    std::string_view commandLine;
    std::string_view parentImagePath;
    std::string_view publisher;
    bool isMicrosoftSigned = false;
    bool isSigned = false;
    bool isRemote = false;
    std::optional<unsigned long long> targetPid;
    std::string_view technique;
};

struct PolicyDefaults {
    int policyReloadIntervalMs = 2000;
    int findingDedupeWindowSec = 8;
    int chainWindowSec = 20;
    int chainCriticalScore = 85;
    int chainHighScore = 60;
    // Chain scoring weights (override-able via policy JSON).
    int w_remoteVmWrite = 30;
    int w_protectWx = 25;
    int w_remoteThread = 30;
    int w_apcQueue = 20;
    int w_setContext = 30;
    int w_vadMismatch = 25;
};

class LocalPolicy {
public:
    LocalPolicy();

    // Configure policy path (before first load). If empty, uses default under LOCALAPPDATA.
    void ConfigurePath(std::wstring path);
    std::wstring PolicyPath() const;

    // Load policy file (best-effort). Returns true if parsed successfully.
    bool LoadNow(std::string* errOut = nullptr);
    // Best-effort periodic reload by mtime (cheap). Safe to call often.
    void MaybeReload();

    PolicyDefaults Defaults() const;
    bool RuleEnabled(std::string_view ruleName) const;
    PolicyDecision Decide(const FindingView& v) const;

    // Utility to embed decision into an existing JSON object string.
    static void AppendDecisionJson(std::string& contextJsonObject, const PolicyDecision& d, int chainScore);

    static std::wstring DefaultPolicyPath();

private:
    struct RuleConfig {
        bool enabled = true;
        std::string baseSeverity; // optional override
        int baseScore = 0;
        int cooldownSec = 0;
    };

    struct Match {
        std::optional<std::regex> rule;
        std::optional<std::regex> imagePath;
        std::optional<std::regex> parentImage;
        std::optional<std::regex> cmdline;
        std::optional<std::regex> publisher;
        std::optional<unsigned long long> targetPid;
        std::optional<std::regex> technique;
        std::optional<bool> isMicrosoft;
        std::optional<bool> isSigned;
        std::optional<bool> isRemote;
    };

    struct PolicyEntry {
        std::string id;
        Match match;
        PolicyDecision::Action action = PolicyDecision::Action::Emit;
        std::string severity;
        int scoreDelta = 0;
        int ttlSec = 0;
    };

    static bool MatchAll(const Match& m, const FindingView& v);
    static std::optional<std::regex> TryRegex(const std::string& pattern);
    static bool IEquals(std::string_view a, std::string_view b);

    // Parsing helpers for a constrained JSON (regex-based, best-effort).
    bool ParseFromJsonString(const std::string& json, std::string* errOut);
    static std::wstring PathFromEnvOrDefault();
    static bool ReadUtf8File(const std::wstring& path, std::string& out);
    static unsigned long long FileMtimeMs(const std::wstring& path);

    mutable std::mutex mu_;
    std::wstring path_;
    unsigned long long lastMtimeMs_ = 0;
    unsigned long long lastCheckMs_ = 0;
    PolicyDefaults defaults_;
    std::vector<std::string> trustedPublishers_;
    std::unordered_map<std::string, RuleConfig> rules_;
    std::vector<PolicyEntry> allow_;
    std::vector<PolicyEntry> deny_;
};

} // namespace changmen::local_policy

