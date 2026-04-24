#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace changmen::sleepmask {

struct ScanEvidence {
    unsigned long long pid = 0;
    unsigned long long tid = 0;
    unsigned long long rip = 0;
    unsigned long long rsp = 0;
    unsigned long long ret = 0;
    unsigned long protect = 0;
    unsigned long memType = 0;
    bool ripExec = false;
    bool ripImage = false;
    bool retExec = false;
    bool retImage = false;
};

class SleepMaskScanner {
public:
    using EmitFn = std::function<void(const ScanEvidence&)>;

    SleepMaskScanner() = default;
    ~SleepMaskScanner();

    void Start(EmitFn emitFn);
    void Stop();
    void NotifySuspiciousPid(unsigned long long pid);

private:
    void WorkerLoop();
    bool ScanPid(unsigned long long pid);
    bool ScanThread(unsigned long long pid, unsigned long long tid);
    bool IsExecutableProtect(unsigned long protect) const;

    std::atomic<bool> running_{ false };
    std::thread worker_;
    std::mutex mu_;
    std::unordered_set<unsigned long long> pendingPids_;
    std::unordered_map<unsigned long long, unsigned long long> lastScanMs_;
    EmitFn emitFn_;
};

} // namespace changmen::sleepmask

