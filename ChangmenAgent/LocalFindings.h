#pragma once

#include "CloudJson.h"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>

namespace changmen::local_detect {

struct Finding {
    std::string ts;
    std::string rule;
    std::string severity;
    std::string sensor;
    unsigned long long pid = 0;
    std::string summary;
    std::string contextJson; // already JSON object (no surrounding field name)
};

class LocalFindingsSink {
public:
    void ConfigurePath(std::wstring path);
    void SetOnEmit(std::function<void(const Finding&)> cb);
    void SetConsoleHintEnabled(bool enabled);
    void Emit(const Finding& f);

private:
    std::mutex mu_;
    std::wstring path_;
    std::function<void(const Finding&)> onEmit_;
    std::atomic<bool> loggedPath_{ false };
    bool consoleHintEnabled_ = true;
};

// Local detection runtime initialization (best-effort; safe to call multiple times).
void LocalDetectInit();
// Best-effort shutdown hook (currently no-op; reserved for future flush).
void LocalDetectShutdown();
// Clear persistent suppression/whitelist file (best-effort).
void LocalDetectClearPersistentWhitelist();

// Rule checks (minimal, local-only v1).
void OnEdrProcessCreate(LocalFindingsSink& sink,
                        unsigned long long pid,
                        unsigned long long ppid,
                        unsigned long long creatorPid,
                        const std::string& imagePathUtf8);

void OnWfpFlow(LocalFindingsSink& sink,
               bool blocked,
               unsigned long long pid,
               const std::string& processPathUtf8,
               const std::string& remoteAddr,
               int remotePort);

void OnMinifilterFile(LocalFindingsSink& sink,
                      const std::string& eventType,
                      unsigned long long pid,
                      const std::string& filePathUtf8,
                      const std::string& processImagePathUtf8,
                      unsigned long long detectionFlags,
                      unsigned long long detectionScore,
                      unsigned long long detectionReason);

void OnEdrImageLoad(LocalFindingsSink& sink,
                    unsigned long long pid,
                    const std::string& imageLoadPathUtf8);

void OnDllHijackSignal(LocalFindingsSink& sink,
                       unsigned long long pid,
                       const std::string& imagePathUtf8,
                       const std::string& baseNameUtf8,
                       unsigned long long signatureLevel,
                       unsigned long long signatureType,
                       unsigned long long flags,
                       unsigned long long reasonBits,
                       unsigned long long confidenceScore);

void OnEdrProcessCreateCommandLine(LocalFindingsSink& sink,
                                   unsigned long long pid,
                                   const std::string& commandLineUtf8,
                                   const std::string& imagePathUtf8);

void OnRegistryWrite(LocalFindingsSink& sink,
                     unsigned long long pid,
                     unsigned long long op,
                     const std::string& registryPathUtf8);

void OnRemoteThreadCreate(LocalFindingsSink& sink,
                          unsigned long long targetPid,
                          unsigned long long creatorPid,
                          unsigned long long tid);

void OnObjectProcessAccess(LocalFindingsSink& sink,
                           unsigned long long actorPid,
                           unsigned long long targetPid,
                           unsigned long long objectType,
                           unsigned long long desiredAccess,
                           unsigned long long originalDesiredAccess,
                           unsigned long long objectFlags);

void OnVadSignal(LocalFindingsSink& sink,
                 unsigned long long pid,
                 unsigned long long reasonCode,
                 unsigned long long vadAction,
                 unsigned long long buildNumber,
                 unsigned long long expectedBase,
                 unsigned long long vadStart,
                 unsigned long long vadEnd,
                 const std::string& modulePathUtf8);

void OnSyscallSignal(LocalFindingsSink& sink,
                     unsigned long long pid,
                     unsigned long long relatedId,
                     unsigned long long syscallId,
                     unsigned long long reasonCode,
                     unsigned long long syscallFlags,
                     unsigned long long rip,
                     const std::string& modulePathUtf8);

void OnSleepMaskStackSignal(LocalFindingsSink& sink,
                            unsigned long long pid,
                            unsigned long long tid,
                            unsigned long long rip,
                            unsigned long long rsp,
                            unsigned long long ret,
                            unsigned long protect,
                            unsigned long memType,
                            bool ripExec,
                            bool ripImage,
                            bool retExec,
                            bool retImage);

} // namespace changmen::local_detect

