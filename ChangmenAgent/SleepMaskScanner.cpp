#include "SleepMaskScanner.h"

#include <windows.h>
#include <TlHelp32.h>

namespace changmen::sleepmask {

namespace {
unsigned long long NowMs() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    return ui.QuadPart / 10000ULL;
}
} // namespace

SleepMaskScanner::~SleepMaskScanner() {
    Stop();
}

void SleepMaskScanner::Start(EmitFn emitFn) {
    Stop();
    {
        std::lock_guard<std::mutex> lk(mu_);
        emitFn_ = std::move(emitFn);
    }
    running_.store(true);
    worker_ = std::thread(&SleepMaskScanner::WorkerLoop, this);
}

void SleepMaskScanner::Stop() {
    running_.store(false);
    if (worker_.joinable()) {
        worker_.join();
    }
}

void SleepMaskScanner::NotifySuspiciousPid(unsigned long long pid) {
    if (pid == 0 || pid == 4) {
        return;
    }
    std::lock_guard<std::mutex> lk(mu_);
    pendingPids_.insert(pid);
}

void SleepMaskScanner::WorkerLoop() {
    while (running_.load()) {
        unsigned long long pid = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!pendingPids_.empty()) {
                auto it = pendingPids_.begin();
                pid = *it;
                pendingPids_.erase(it);
            }
        }
        if (pid == 0) {
            Sleep(300);
            continue;
        }
        (void)ScanPid(pid);
    }
}

bool SleepMaskScanner::IsExecutableProtect(unsigned long protect) const {
    return (protect & PAGE_EXECUTE) || (protect & PAGE_EXECUTE_READ) || (protect & PAGE_EXECUTE_READWRITE) ||
           (protect & PAGE_EXECUTE_WRITECOPY);
}

bool SleepMaskScanner::ScanPid(unsigned long long pid) {
    const unsigned long long nowMs = NowMs();
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = lastScanMs_.find(pid);
        if (it != lastScanMs_.end() && (nowMs - it->second) < 10000ULL) {
            return false;
        }
        lastScanMs_[pid] = nowMs;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return false;
    }
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    bool any = false;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != static_cast<DWORD>(pid)) {
                continue;
            }
            if (ScanThread(pid, static_cast<unsigned long long>(te.th32ThreadID))) {
                any = true;
                break;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return any;
}

bool SleepMaskScanner::ScanThread(unsigned long long pid, unsigned long long tid) {
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, static_cast<DWORD>(pid));
    if (!hProcess) {
        return false;
    }
    HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE,
                                static_cast<DWORD>(tid));
    if (!hThread) {
        CloseHandle(hProcess);
        return false;
    }

    if (SuspendThread(hThread) == static_cast<DWORD>(-1)) {
        CloseHandle(hThread);
        CloseHandle(hProcess);
        return false;
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_CONTROL;
    const BOOL gotCtx = GetThreadContext(hThread, &ctx);

    ResumeThread(hThread);

    if (!gotCtx) {
        CloseHandle(hThread);
        CloseHandle(hProcess);
        return false;
    }

    MEMORY_BASIC_INFORMATION mbiRip{};
    MEMORY_BASIC_INFORMATION mbiRet{};
    const SIZE_T q1 = VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(ctx.Rip), &mbiRip, sizeof(mbiRip));

    unsigned long long retAddr = 0;
    SIZE_T bytesRead = 0;
    (void)ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(ctx.Rsp), &retAddr, sizeof(retAddr), &bytesRead);
    const SIZE_T q2 = VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(retAddr), &mbiRet, sizeof(mbiRet));

    const bool ripExec = (q1 == sizeof(mbiRip)) && IsExecutableProtect(mbiRip.Protect);
    const bool retExec = (q2 == sizeof(mbiRet)) && IsExecutableProtect(mbiRet.Protect);
    const bool ripImage = (q1 == sizeof(mbiRip)) && (mbiRip.Type == MEM_IMAGE);
    const bool retImage = (q2 == sizeof(mbiRet)) && (mbiRet.Type == MEM_IMAGE);

    const bool suspiciousRip = ripExec && !ripImage;
    const bool suspiciousRet = retExec && !retImage;

    bool emitted = false;
    if (suspiciousRip || suspiciousRet) {
        EmitFn emit;
        {
            std::lock_guard<std::mutex> lk(mu_);
            emit = emitFn_;
        }
        if (emit) {
            ScanEvidence e{};
            e.pid = pid;
            e.tid = tid;
            e.rip = static_cast<unsigned long long>(ctx.Rip);
            e.rsp = static_cast<unsigned long long>(ctx.Rsp);
            e.ret = retAddr;
            e.protect = static_cast<unsigned long>(mbiRip.Protect);
            e.memType = static_cast<unsigned long>(mbiRip.Type);
            e.ripExec = ripExec;
            e.ripImage = ripImage;
            e.retExec = retExec;
            e.retImage = retImage;
            emit(e);
            emitted = true;
        }
    }

    CloseHandle(hThread);
    CloseHandle(hProcess);
    return emitted;
}

} // namespace changmen::sleepmask

