#pragma once

#include <atomic>
#include <cstddef>
#include <deque>
#include <mutex>
#include <string>

namespace changmen::local_detect { class LocalFindingsSink; }

namespace changmen::filter_ingest {

bool EnvFilterIngestEnabled();

void StartFilterIngestThread(std::atomic<bool>& stopFlag, bool cloudEnabled, bool localDetectEnabled, const std::string& agentId,
    const std::string& host, std::deque<std::string>& pending, std::mutex& pendingMu, std::size_t maxPending,
    changmen::local_detect::LocalFindingsSink* localSink);

void JoinFilterIngestThread();

} // namespace changmen::filter_ingest
