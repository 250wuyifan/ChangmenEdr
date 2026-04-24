#include "HttpTransport.h"

#include <cstdio>
#include <iterator>

#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace changmen {

namespace {

bool DoRequest(const std::wstring& fullUrl, const std::wstring& method, const std::string* bodyUtf8,
               const std::string* bearerToken, DWORD& httpStatus, std::string& responseBody) {
    httpStatus = 0;
    responseBody.clear();

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);

    wchar_t host[512]{};
    wchar_t path[4096]{};
    wchar_t extra[4096]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extra));

    if (!WinHttpCrackUrl(fullUrl.c_str(), static_cast<DWORD>(fullUrl.size()), 0, &uc)) {
        char e[32]{};
        sprintf_s(e, "%lu", static_cast<unsigned long>(GetLastError()));
        responseBody = "winhttp_error=WinHttpCrackUrl lastError=";
        responseBody += e;
        return false;
    }

    INTERNET_PORT port = uc.nPort;
    if (port == 0) {
        port = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    }

    HINTERNET hSession =
        WinHttpOpen(L"CHANGMEN-Agent/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        char e[32]{};
        sprintf_s(e, "%lu", static_cast<unsigned long>(GetLastError()));
        responseBody = "winhttp_error=WinHttpOpen lastError=";
        responseBody += e;
        return false;
    }

    // Milliseconds: resolve, connect, send, receive — avoid hanging forever on bad host/port/firewall drops.
    WinHttpSetTimeouts(hSession, 4000, 8000, 120000, 120000);

    DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#if defined(WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)
    secureProtocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secureProtocols, sizeof(secureProtocols));

    HINTERNET hConnect = WinHttpConnect(hSession, uc.lpszHostName, port, 0);
    if (!hConnect) {
        char e[32]{};
        sprintf_s(e, "%lu", static_cast<unsigned long>(GetLastError()));
        responseBody = "winhttp_error=WinHttpConnect lastError=";
        responseBody += e;
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::wstring objectName = uc.lpszUrlPath ? uc.lpszUrlPath : L"";
    if (uc.lpszExtraInfo && uc.lpszExtraInfo[0]) {
        objectName += uc.lpszExtraInfo;
    }

    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest =
        WinHttpOpenRequest(hConnect, method.c_str(), objectName.c_str(), nullptr, WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
        char e[32]{};
        sprintf_s(e, "%lu", static_cast<unsigned long>(GetLastError()));
        responseBody = "winhttp_error=WinHttpOpenRequest lastError=";
        responseBody += e;
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::wstring headers;
    if (bearerToken) {
        headers.append(L"Authorization: Bearer ");
        std::wstring bearerW(bearerToken->begin(), bearerToken->end());
        headers.append(bearerW);
        headers.append(L"\r\n");
    }
    if (bodyUtf8) {
        headers.append(L"Content-Type: application/json; charset=utf-8\r\n");
    }

    const void* bodyPtr = WINHTTP_NO_REQUEST_DATA;
    DWORD bodyLen = 0;
    if (bodyUtf8) {
        bodyPtr = bodyUtf8->data();
        bodyLen = static_cast<DWORD>(bodyUtf8->size());
    }

    // WinHttpSendRequest expects header length in *characters*, not bytes.
    // Passing bytes can make the API treat the header buffer as malformed and fail (common symptom: HTTP=0).
    const DWORD headersLenChars = static_cast<DWORD>(headers.size());
    BOOL ok = WinHttpSendRequest(hRequest, headers.c_str(), headersLenChars,
                                 const_cast<void*>(bodyPtr), bodyLen, bodyLen, 0);
    if (!ok) {
        char e[32]{};
        sprintf_s(e, "%lu", static_cast<unsigned long>(GetLastError()));
        responseBody = "winhttp_error=WinHttpSendRequest lastError=";
        responseBody += e;
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    ok = WinHttpReceiveResponse(hRequest, nullptr);
    if (!ok) {
        char e[32]{};
        sprintf_s(e, "%lu", static_cast<unsigned long>(GetLastError()));
        responseBody = "winhttp_error=WinHttpReceiveResponse lastError=";
        responseBody += e;
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    DWORD status = 0;
    DWORD sz = sizeof(status);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                         &status, &sz, WINHTTP_NO_HEADER_INDEX);
    httpStatus = status;

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
            break;
        }
        if (avail == 0) {
            break;
        }
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(hRequest, chunk.data(), avail, &read)) {
            break;
        }
        chunk.resize(read);
        responseBody.append(chunk);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return true;
}

} // namespace

bool HttpTransport::PostJson(const std::wstring& fullUrl, const std::string& bearerToken, const std::string& body,
                             DWORD& httpStatus, std::string& responseBody) const {
    return DoRequest(fullUrl, L"POST", &body, &bearerToken, httpStatus, responseBody);
}

bool HttpTransport::Get(const std::wstring& fullUrl, const std::string& bearerToken, DWORD& httpStatus,
                        std::string& responseBody) const {
    return DoRequest(fullUrl, L"GET", nullptr, &bearerToken, httpStatus, responseBody);
}

bool HttpTransport::GetAnonymous(const std::wstring& fullUrl, DWORD& httpStatus, std::string& responseBody) const {
    return DoRequest(fullUrl, L"GET", nullptr, nullptr, httpStatus, responseBody);
}

} // namespace changmen
