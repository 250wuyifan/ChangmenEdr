#pragma once

#include "ChangmenEdr.h"
#include "ChangmenWfpTelemetry.h"

#include <functional>
#include <string>
#include <vector>

namespace changmen {

struct DriverClient {
    static HANDLE OpenDevice(const std::wstring& devicePath);
    static void CloseDevice(HANDLE h);

    static bool Ping(HANDLE h, edr::EdrPingResponse& out);
    static bool GetStats(HANDLE h, edr::EdrStatistics& out);
    static bool SetWfpBlockRule(HANDLE h, bool enabled, const std::wstring& remoteIp, USHORT remotePort);
    static bool AddWfpBlockRule(HANDLE h, const std::wstring& remoteIp, USHORT remotePort);
    static bool RemoveWfpBlockRule(HANDLE h, const std::wstring& remoteIp, USHORT remotePort);
    static bool ClearWfpBlockRules(HANDLE h);
    static bool ListWfpBlockRules(HANDLE h, std::vector<WFP_BLOCK_RULE_ITEM>& outRules);
    static bool TerminateProcessByPid(HANDLE h, ULONG64 pid, LONG& ntStatus);

    /// Single IOCTL read; `buffer` resized as needed. `returned` is bytes from driver.
    static bool ReadEvents(HANDLE h, std::vector<UCHAR>& buffer, DWORD& returned);

    /// WFP telemetry ring (`\\.\MY_WFP_SYM_NAME`). Buffer should hold header + max records (see ChangmenWfpTelemetry.h).
    static bool ReadWfpTelemetry(HANDLE h, std::vector<UCHAR>& buffer, DWORD& returned);

    /// Parse returned IOCTL buffer into simple events (skips malformed records).
    static void ForEachSimpleEvent(const std::vector<UCHAR>& buffer, DWORD returned,
                                   const std::function<void(const UCHAR* eventData, ULONG dataSize,
                                                            ULONG sequence)>& fn);
};

} // namespace changmen
