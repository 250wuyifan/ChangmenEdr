#include "DriverClient.h"
#include "ChangmenWfpTelemetry.h"

#include <cstring>

namespace {
constexpr DWORD kIoctlWfpSetBlockRule =
    CTL_CODE(FILE_DEVICE_NETWORK, 0x901, METHOD_BUFFERED, FILE_WRITE_DATA);

bool ParseIpv4HostOrder(const std::wstring& ip, ULONG& out) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (swscanf_s(ip.c_str(), L"%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        return false;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) {
        return false;
    }
    out = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}
} // namespace

namespace changmen {

HANDLE DriverClient::OpenDevice(const std::wstring& devicePath) {
    return CreateFileW(devicePath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

void DriverClient::CloseDevice(HANDLE h) {
    if (h && h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }
}

bool DriverClient::Ping(HANDLE h, edr::EdrPingResponse& out) {
    DWORD returned = 0;
    return DeviceIoControl(h, edr::kIoctlPing, nullptr, 0, &out, static_cast<DWORD>(sizeof(out)), &returned, nullptr) &&
           returned == sizeof(out);
}

bool DriverClient::GetStats(HANDLE h, edr::EdrStatistics& out) {
    DWORD returned = 0;
    return DeviceIoControl(h, edr::kIoctlGetStats, nullptr, 0, &out, static_cast<DWORD>(sizeof(out)), &returned,
                           nullptr) &&
           returned == sizeof(out);
}

bool DriverClient::SetWfpBlockRule(HANDLE h, bool enabled, const std::wstring& remoteIp, USHORT remotePort) {
    if (!enabled) {
        return ClearWfpBlockRules(h);
    }
    return AddWfpBlockRule(h, remoteIp, remotePort);
}

bool DriverClient::AddWfpBlockRule(HANDLE h, const std::wstring& remoteIp, USHORT remotePort) {
    WFP_BLOCK_RULE_REQUEST req{};
    req.Version = WFP_BLOCK_RULE_REQUEST_VERSION;
    req.Op = WFP_BLOCK_RULE_OP_ADD;
    req.RemotePort = remotePort;
    if (!remoteIp.empty() && remoteIp != L"*") {
        ULONG ipHostOrder = 0;
        if (!ParseIpv4HostOrder(remoteIp, ipHostOrder)) {
            return false;
        }
        req.RemoteIp = ipHostOrder;
    }
    DWORD returned = 0;
    return DeviceIoControl(h, kIoctlWfpSetBlockRule, &req, static_cast<DWORD>(sizeof(req)), nullptr, 0, &returned, nullptr) !=
           FALSE;
}

bool DriverClient::RemoveWfpBlockRule(HANDLE h, const std::wstring& remoteIp, USHORT remotePort) {
    WFP_BLOCK_RULE_REQUEST req{};
    req.Version = WFP_BLOCK_RULE_REQUEST_VERSION;
    req.Op = WFP_BLOCK_RULE_OP_REMOVE;
    req.RemotePort = remotePort;
    if (!remoteIp.empty() && remoteIp != L"*") {
        ULONG ipHostOrder = 0;
        if (!ParseIpv4HostOrder(remoteIp, ipHostOrder)) {
            return false;
        }
        req.RemoteIp = ipHostOrder;
    }
    DWORD returned = 0;
    return DeviceIoControl(h, kIoctlWfpSetBlockRule, &req, static_cast<DWORD>(sizeof(req)), nullptr, 0, &returned, nullptr) !=
           FALSE;
}

bool DriverClient::ClearWfpBlockRules(HANDLE h) {
    WFP_BLOCK_RULE_REQUEST req{};
    req.Version = WFP_BLOCK_RULE_REQUEST_VERSION;
    req.Op = WFP_BLOCK_RULE_OP_CLEAR_ALL;
    DWORD returned = 0;
    return DeviceIoControl(h, kIoctlWfpSetBlockRule, &req, static_cast<DWORD>(sizeof(req)), nullptr, 0, &returned, nullptr) !=
           FALSE;
}

bool DriverClient::ListWfpBlockRules(HANDLE h, std::vector<WFP_BLOCK_RULE_ITEM>& outRules) {
    outRules.clear();
    const size_t cap = sizeof(WFP_BLOCK_RULES_HEADER) + sizeof(WFP_BLOCK_RULE_ITEM) * WFP_MAX_BLOCK_RULES;
    std::vector<UCHAR> buf(cap);
    DWORD returned = 0;
    if (!DeviceIoControl(h, IOCTL_WFP_LIST_BLOCK_RULES, nullptr, 0, buf.data(), static_cast<DWORD>(buf.size()), &returned,
                         nullptr)) {
        return false;
    }
    if (returned < sizeof(WFP_BLOCK_RULES_HEADER)) {
        return false;
    }
    const auto* hdr = reinterpret_cast<const WFP_BLOCK_RULES_HEADER*>(buf.data());
    if (hdr->Version != WFP_BLOCK_RULES_HEADER_VERSION) {
        return false;
    }
    const size_t n = hdr->RuleCount;
    const size_t need = sizeof(WFP_BLOCK_RULES_HEADER) + n * sizeof(WFP_BLOCK_RULE_ITEM);
    if (need > returned) {
        return false;
    }
    const auto* first = reinterpret_cast<const WFP_BLOCK_RULE_ITEM*>(buf.data() + sizeof(WFP_BLOCK_RULES_HEADER));
    outRules.assign(first, first + n);
    return true;
}

bool DriverClient::TerminateProcessByPid(HANDLE h, ULONG64 pid, LONG& ntStatus) {
    ntStatus = 0;
    edr::EdrTerminateProcessRequest req{};
    req.Version = 1;
    req.Flags = 0;
    req.ProcessId = pid;

    edr::EdrTerminateProcessResponse resp{};
    DWORD returned = 0;
    if (!DeviceIoControl(h, edr::kIoctlTerminateProcess, &req, static_cast<DWORD>(sizeof(req)), &resp,
                         static_cast<DWORD>(sizeof(resp)), &returned, nullptr)) {
        return false;
    }
    if (returned < sizeof(resp)) {
        // Driver should return full response; treat as failure.
        return false;
    }
    ntStatus = resp.NtStatus;
    return true;
}

bool DriverClient::ReadWfpTelemetry(HANDLE h, std::vector<UCHAR>& buffer, DWORD& returned) {
    returned = 0;
    if (buffer.empty()) {
        return false;
    }
    if (!DeviceIoControl(h, IOCTL_WFP_READ_EVENTS, nullptr, 0, buffer.data(), static_cast<DWORD>(buffer.size()), &returned,
            nullptr)) {
        return false;
    }
    if (returned > buffer.size()) {
        returned = static_cast<DWORD>(buffer.size());
    }
    return true;
}

bool DriverClient::ReadEvents(HANDLE h, std::vector<UCHAR>& buffer, DWORD& returned) {
    returned = 0;
    if (!DeviceIoControl(h, edr::kIoctlReadEvents, nullptr, 0, buffer.data(), static_cast<DWORD>(buffer.size()),
                         &returned, nullptr)) {
        return false;
    }
    // Defensive: a buggy/mismatched driver could report more bytes than the output buffer; avoid UB downstream.
    if (returned > buffer.size()) {
        returned = static_cast<DWORD>(buffer.size());
    }
    return true;
}

void DriverClient::ForEachSimpleEvent(const std::vector<UCHAR>& buffer, DWORD returned,
                                      const std::function<void(const UCHAR* eventData, ULONG dataSize,
                                                               ULONG sequence)>& fn) {
    const size_t recordSize = sizeof(edr::EdrEventRecord);
    const size_t simpleSize = sizeof(edr::EdrSimpleEvent);
    if (buffer.empty()) {
        return;
    }
    if (returned > buffer.size()) {
        returned = static_cast<DWORD>(buffer.size());
    }
    if (returned < recordSize) {
        return;
    }
    const DWORD count = static_cast<DWORD>(returned / recordSize);
    for (DWORD i = 0; i < count; ++i) {
        const auto* rec = reinterpret_cast<const edr::EdrEventRecord*>(buffer.data() + i * recordSize);
        if (rec->DataSize > edr::kMaxEventDataSize) {
            continue;
        }
        if (rec->DataSize < simpleSize) {
            continue;
        }
        fn(rec->Data, rec->DataSize, rec->Sequence);
    }
}

} // namespace changmen
