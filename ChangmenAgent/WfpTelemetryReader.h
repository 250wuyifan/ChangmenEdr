#pragma once

#include <atomic>
#include <cstddef>
#include <deque>
#include <mutex>
#include <string>

namespace changmen::local_detect { class LocalFindingsSink; }

namespace changmen::wfp_telemetry {

bool EnvWfpTelemetryEnabled();

void StartWfpTelemetryThread(std::atomic<bool>& stopFlag, bool cloudEnabled, bool localDetectEnabled, bool verboseConsole,
    const std::string& agentId, const std::string& host, std::deque<std::string>& pendingWfp, std::mutex& pendingWfpMu,
    std::size_t maxWfpPending, changmen::local_detect::LocalFindingsSink* localSink);

void JoinWfpTelemetryThread();

} // namespace changmen::wfp_telemetry
