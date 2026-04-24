#include "SignatureTrust.h"

#include "CloudJson.h"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace changmen::sigtrust {

namespace {

unsigned long long FileTimeToMs(const FILETIME& ft) {
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    return ui.QuadPart / 10000ULL;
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

std::string CertSubjectToPublisherA(PCCERT_CONTEXT ctx) {
    if (!ctx) return {};
    char buf[1024]{};
    // Prefer simple display name.
    DWORD n = CertGetNameStringA(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n > 1 && n < std::size(buf)) {
        return std::string(buf);
    }
    // Fallback to full X500 if simple not available.
    n = CertGetNameStringA(ctx, CERT_NAME_RDN_TYPE, 0, nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (n > 1 && n < std::size(buf)) {
        return std::string(buf);
    }
    return {};
}

std::string ExtractPublisherFromFile(const std::wstring& path) {
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD encoding = 0;
    DWORD contentType = 0;
    DWORD formatType = 0;
    const BOOL ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE,
                                     path.c_str(),
                                     CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                                     CERT_QUERY_FORMAT_FLAG_ALL,
                                     0,
                                     &encoding,
                                     &contentType,
                                     &formatType,
                                     &hStore,
                                     &hMsg,
                                     nullptr);
    if (!ok || !hStore) {
        if (hMsg) CryptMsgClose(hMsg);
        if (hStore) CertCloseStore(hStore, 0);
        return {};
    }
    PCCERT_CONTEXT ctx = CertFindCertificateInStore(hStore,
                                                    encoding,
                                                    0,
                                                    CERT_FIND_ANY,
                                                    nullptr,
                                                    nullptr);
    std::string pub = CertSubjectToPublisherA(ctx);
    if (ctx) CertFreeCertificateContext(ctx);
    if (hMsg) CryptMsgClose(hMsg);
    if (hStore) CertCloseStore(hStore, 0);
    return pub;
}

} // namespace

SignatureTrustCache::SignatureTrustCache() = default;

void SignatureTrustCache::Clear() {
    std::lock_guard<std::mutex> lk(mu_);
    cache_.clear();
}

bool SignatureTrustCache::GetFileIdentity(const std::wstring& path, unsigned long long& mtimeMsOut, unsigned long long& sizeOut) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) {
        return false;
    }
    LARGE_INTEGER sz{};
    sz.HighPart = fad.nFileSizeHigh;
    sz.LowPart = fad.nFileSizeLow;
    sizeOut = static_cast<unsigned long long>(sz.QuadPart);
    mtimeMsOut = FileTimeToMs(fad.ftLastWriteTime);
    return true;
}

SignatureInfo SignatureTrustCache::VerifyAndExtractPublisher(const std::wstring& path,
                                                             unsigned long long mtimeMs,
                                                             unsigned long long size) {
    SignatureInfo info;
    info.checked = true;
    info.path = path;
    info.mtimeMs = mtimeMs;
    info.size = size;

    // WinVerifyTrust with file object.
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL; // avoid blocking network

    LONG st = WinVerifyTrust(nullptr, &policy, &wtd);
    info.verifyStatus = st;
    info.verifyError = GetLastError();

    // Close trust state data to avoid leaks.
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(nullptr, &policy, &wtd);

    if (st == ERROR_SUCCESS) {
        info.isSigned = true;
        info.publisher = ExtractPublisherFromFile(path);
        if (IContains(info.publisher, "microsoft")) {
            info.isMicrosoft = true;
        }
        return info;
    }
    // Even if verify fails, still attempt to extract publisher if a signature exists (best-effort).
    info.publisher = ExtractPublisherFromFile(path);
    if (!info.publisher.empty()) {
        info.isSigned = true;
        if (IContains(info.publisher, "microsoft")) info.isMicrosoft = true;
    }
    return info;
}

SignatureInfo SignatureTrustCache::Query(const std::wstring& path) {
    if (path.empty()) {
        return SignatureInfo{};
    }
    unsigned long long mt = 0, sz = 0;
    if (!GetFileIdentity(path, mt, sz)) {
        return SignatureInfo{};
    }
    Key k{path, mt, sz};
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = cache_.find(k);
        if (it != cache_.end()) {
            return it->second;
        }
    }
    SignatureInfo info = VerifyAndExtractPublisher(path, mt, sz);
    {
        std::lock_guard<std::mutex> lk(mu_);
        cache_.insert({k, info});
    }
    return info;
}

} // namespace changmen::sigtrust

