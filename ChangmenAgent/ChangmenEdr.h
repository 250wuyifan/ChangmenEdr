#pragma once

#include <windows.h>
#include <winioctl.h>

namespace changmen::edr {

constexpr DWORD kIoctlDeviceType = 0x8000;
constexpr DWORD kIoctlPing = CTL_CODE(kIoctlDeviceType, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlReadEvents = CTL_CODE(kIoctlDeviceType, 0x802, METHOD_BUFFERED, FILE_READ_DATA);
constexpr DWORD kIoctlGetStats = CTL_CODE(kIoctlDeviceType, 0x803, METHOD_BUFFERED, FILE_READ_DATA);
constexpr DWORD kIoctlTerminateProcess = CTL_CODE(kIoctlDeviceType, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA);

constexpr ULONG kMaxEventDataSize = 512;

#pragma pack(push, 1)
struct EdrStatistics {
    ULONG QueueDepth;
    ULONG TotalPushed;
    ULONG TotalDropped;
    ULONG TotalDrained;
    ULONG NextSequence;
};

struct EdrPingResponse {
    ULONG Signature;
    ULONG Version;
    ULONG QueueDepth;
};

struct EdrEventRecord {
    ULONG Sequence;
    ULONG Type;
    ULONG DataSize;
    UCHAR Data[kMaxEventDataSize];
};

/** Must match `EDR_SIMPLE_EVENT` in ChangmenDriver/EdrEvents.h (32 bytes on x64). */
struct EdrSimpleEvent {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    /** PROCESS CREATE: creating thread's process id (PsSetCreateProcessNotifyRoutineEx); otherwise 0 */
    ULONG64 CreatorProcessId;
};

/** PROCESS CREATE full blob from kernel (512 bytes); first 32 bytes == EdrSimpleEvent */
struct EdrProcessCreateTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG ImagePathChars;
    WCHAR ImagePath[150];
    ULONG CommandLineChars;
    WCHAR CommandLine[84];
};
static_assert(sizeof(EdrProcessCreateTelemetry) == 512, "must match EDR_PROCESS_CREATE_TELEMETRY");

struct EdrImageLoadTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG ImagePathChars;
    WCHAR ImagePath[236];
};
static_assert(sizeof(EdrImageLoadTelemetry) == 512, "must match EDR_IMAGE_LOAD_TELEMETRY");

struct EdrDllHijackTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG ReasonBits;
    ULONG ConfidenceScore;
    ULONG SignatureLevel;
    ULONG SignatureType;
    ULONG ImagePathChars;
    ULONG BaseNameChars;
    ULONG LoaderPathChars;
    WCHAR ImagePath[180];
    WCHAR BaseName[32];
    WCHAR LoaderPath[10];
    ULONG ReservedTail;
};
static_assert(sizeof(EdrDllHijackTelemetry) == 512, "must match EDR_DLL_HIJACK_TELEMETRY");

struct EdrRegistryTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG RegistryPathChars;
    WCHAR RegistryPath[236];
};
static_assert(sizeof(EdrRegistryTelemetry) == 512, "must match EDR_REGISTRY_TELEMETRY");

struct EdrVadTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG ReasonCode;
    ULONG BuildNumber;
    ULONG Reserved;
    ULONG64 ExpectedBase;
    ULONG64 VadStart;
    ULONG64 VadEnd;
    ULONG ModulePathChars;
    WCHAR ModulePath[218];
};
static_assert(sizeof(EdrVadTelemetry) == 512, "must match EDR_VAD_TELEMETRY");

struct EdrObjectTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG ObjectType;
    ULONG DesiredAccess;
    ULONG OriginalDesiredAccess;
    ULONG Reserved;
    ULONG64 Reserved2[57];
    ULONG ReservedTail;
};
static_assert(sizeof(EdrObjectTelemetry) == 512, "must match EDR_OBJECT_TELEMETRY");

struct EdrSyscallTelemetry {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;
    ULONG SyscallId;
    ULONG ReasonCode;
    ULONG64 Rip;
    ULONG ModulePathChars;
    WCHAR ModulePath[220];
    ULONG64 Reserved2[2];
};
static_assert(sizeof(EdrSyscallTelemetry) == 512, "must match EDR_SYSCALL_TELEMETRY");

struct EdrTerminateProcessRequest {
    ULONG Version;     // must be 1
    ULONG Flags;       // reserved, must be 0 for now
    ULONG64 ProcessId; // target PID
};

// EdrTerminateProcessResponse: keep sizeof 24 to match kernel IOCTL response.
struct EdrTerminateProcessResponse {
    ULONG Version;     // 1
    ULONG Reserved;    // align
    ULONG64 ProcessId; // echoed
    LONG NtStatus;     // NTSTATUS
    ULONG Padding;     // keep sizeof 24
};
#pragma pack(pop)

} // namespace changmen::edr
