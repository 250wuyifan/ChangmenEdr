#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace changmen::sigtrust {

struct SignatureInfo {
    bool checked = false;
    bool isSigned = false;
    bool isMicrosoft = false;
    long verifyStatus = 0;      // HRESULT/WinVerifyTrust status
    unsigned long verifyError = 0; // GetLastError snapshot (best-effort)
    std::string publisher;      // certificate subject (best-effort)

    // Cache key context
    std::wstring path;
    unsigned long long mtimeMs = 0;
    unsigned long long size = 0;
};

class SignatureTrustCache {
public:
    SignatureTrustCache();

    // Query signature information for a file path. Cached by (path, mtime, size).
    SignatureInfo Query(const std::wstring& path);

    void Clear();

private:
    struct Key {
        std::wstring path;
        unsigned long long mtimeMs = 0;
        unsigned long long size = 0;
        bool operator==(const Key& o) const {
            return mtimeMs == o.mtimeMs && size == o.size && path == o.path;
        }
    };
    struct KeyHash {
        size_t operator()(const Key& k) const noexcept {
            std::hash<std::wstring> hw;
            size_t h = hw(k.path);
            h ^= static_cast<size_t>(k.mtimeMs + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2));
            h ^= static_cast<size_t>(k.size + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2));
            return h;
        }
    };

    static bool GetFileIdentity(const std::wstring& path, unsigned long long& mtimeMsOut, unsigned long long& sizeOut);
    static SignatureInfo VerifyAndExtractPublisher(const std::wstring& path, unsigned long long mtimeMs, unsigned long long size);

    std::mutex mu_;
    std::unordered_map<Key, SignatureInfo, KeyHash> cache_;
};

} // namespace changmen::sigtrust

