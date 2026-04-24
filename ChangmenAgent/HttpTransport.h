#pragma once

#include <string>
#include <windows.h>

namespace changmen {

struct HttpTransport {
    /// `fullUrl` must include scheme/host/path/query (HTTPS).
    bool PostJson(const std::wstring& fullUrl, const std::string& bearerToken, const std::string& body, DWORD& httpStatus,
                  std::string& responseBody) const;

    bool Get(const std::wstring& fullUrl, const std::string& bearerToken, DWORD& httpStatus,
             std::string& responseBody) const;

    /// HTTPS GET without Authorization (e.g. public policy JSON URL).
    bool GetAnonymous(const std::wstring& fullUrl, DWORD& httpStatus, std::string& responseBody) const;
};

} // namespace changmen
