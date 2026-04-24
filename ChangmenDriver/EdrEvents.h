#ifndef EDR_EVENTS_H
#define EDR_EVENTS_H

#include "DriverHeader.h"

#define EDR_IOCTL_DEVICE_TYPE 0x8000

#define IOCTL_EDR_PING \
    CTL_CODE(EDR_IOCTL_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_EDR_READ_EVENTS \
    CTL_CODE(EDR_IOCTL_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_READ_DATA)

#define IOCTL_EDR_GET_STATS \
    CTL_CODE(EDR_IOCTL_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_READ_DATA)

// Terminate a process by PID (kernel enforces basic safety checks).
#define IOCTL_EDR_TERMINATE_PROCESS \
    CTL_CODE(EDR_IOCTL_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA)

#define EDR_MAX_EVENT_DATA_SIZE 512
#define EDR_MAX_QUEUE_DEPTH 1024

typedef struct _EDR_EVENT_RECORD {
    ULONG Sequence;
    ULONG Type;
    ULONG DataSize;
    UCHAR Data[EDR_MAX_EVENT_DATA_SIZE];
} EDR_EVENT_RECORD;
typedef EDR_EVENT_RECORD* PEDR_EVENT_RECORD;

/** User-mode queue payload; must match `changmen::edr::EdrSimpleEvent` in ChangmenAgent/ChangmenEdr.h */
typedef struct _EDR_SIMPLE_EVENT {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    /** For PROCESS CREATE (PsSetCreateProcessNotifyRoutineEx): creating thread's process id; else 0 */
    ULONG64 CreatorProcessId;
} EDR_SIMPLE_EVENT;
typedef EDR_SIMPLE_EVENT* PEDR_SIMPLE_EVENT;

// Telemetry blobs are copied verbatim to user-mode. Keep them packed and fixed-size (512 bytes).
#pragma pack(push, 1)

/** PROCESS CREATE only; first 32 bytes == EDR_SIMPLE_EVENT; total must fit EDR_MAX_EVENT_DATA_SIZE */
typedef struct _EDR_PROCESS_CREATE_TELEMETRY {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;              /**< bit0: ImagePath populated; bit1: CommandLine populated */
    ULONG ImagePathChars;     /**< valid WCHAR count in ImagePath (<= 150) */
    WCHAR ImagePath[150];
    ULONG CommandLineChars;   /**< valid WCHAR count in CommandLine (<= 84) */
    WCHAR CommandLine[84];
} EDR_PROCESS_CREATE_TELEMETRY;
typedef EDR_PROCESS_CREATE_TELEMETRY* PEDR_PROCESS_CREATE_TELEMETRY;

/** IMAGE LOAD only; first 32 bytes == EDR_SIMPLE_EVENT; total must fit EDR_MAX_EVENT_DATA_SIZE */
typedef struct _EDR_IMAGE_LOAD_TELEMETRY {
    ULONG Source;
    ULONG Action;
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;            /**< bit0: ImagePath populated */
    ULONG ImagePathChars;   /**< valid WCHAR count in ImagePath (<= 236) */
    WCHAR ImagePath[236];
} EDR_IMAGE_LOAD_TELEMETRY;
typedef EDR_IMAGE_LOAD_TELEMETRY* PEDR_IMAGE_LOAD_TELEMETRY;

/** DLL hijack telemetry; first 32 bytes == EDR_SIMPLE_EVENT; fixed 512 bytes */
typedef struct _EDR_DLL_HIJACK_TELEMETRY {
    ULONG Source;              /**< 8 == DLL_HIJACK */
    ULONG Action;              /**< 1 == load-observed */
    ULONG64 ProcessId;         /**< loader pid */
    ULONG64 RelatedId;         /**< reserved */
    ULONG64 CreatorProcessId;  /**< reserved */
    ULONG Flags;               /**< bit0:imagePath bit1:baseName bit2:trustedLoader bit3:unexpectedPath bit4:knownDllName bit5:lowTrustSig */
    ULONG ReasonBits;          /**< bit0:(2+3) bit1:(2+4) */
    ULONG ConfidenceScore;     /**< 0..100 */
    ULONG SignatureLevel;      /**< IMAGE_INFO signature level */
    ULONG SignatureType;       /**< IMAGE_INFO signature type */
    ULONG ImagePathChars;      /**< valid WCHAR count in ImagePath */
    ULONG BaseNameChars;       /**< valid WCHAR count in BaseName */
    ULONG LoaderPathChars;     /**< valid WCHAR count in LoaderPath */
    WCHAR ImagePath[180];
    WCHAR BaseName[32];
    WCHAR LoaderPath[10];
    ULONG ReservedTail;
} EDR_DLL_HIJACK_TELEMETRY;
typedef EDR_DLL_HIJACK_TELEMETRY* PEDR_DLL_HIJACK_TELEMETRY;

/** REGISTRY only; first 32 bytes == EDR_SIMPLE_EVENT; Action stores REG_NOTIFY_CLASS; total fixed to 512 */
typedef struct _EDR_REGISTRY_TELEMETRY {
    ULONG Source;
    ULONG Action;          /**< REG_NOTIFY_CLASS value */
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;           /**< bit0: RegistryPath populated */
    ULONG RegistryPathChars; /**< valid WCHAR count in RegistryPath (<= 236) */
    WCHAR RegistryPath[236];
} EDR_REGISTRY_TELEMETRY;
typedef EDR_REGISTRY_TELEMETRY* PEDR_REGISTRY_TELEMETRY;

/** VAD/image-integrity signal. first 32 bytes == EDR_SIMPLE_EVENT; fixed 512 bytes */
typedef struct _EDR_VAD_TELEMETRY {
    ULONG Source;              /**< 6 == VAD */
    ULONG Action;              /**< 1 process-create check, 2 image-load check */
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;               /**< bit0: module path present */
    ULONG ReasonCode;          /**< VAD_REASON_* */
    ULONG BuildNumber;
    ULONG Reserved;
    ULONG64 ExpectedBase;
    ULONG64 VadStart;
    ULONG64 VadEnd;
    ULONG ModulePathChars;     /**< valid WCHAR count in ModulePath (<=218) */
    WCHAR ModulePath[218];
} EDR_VAD_TELEMETRY;
typedef EDR_VAD_TELEMETRY* PEDR_VAD_TELEMETRY;

/** OBJECT(process handle) telemetry; first 32 bytes == EDR_SIMPLE_EVENT; fixed 512 bytes */
typedef struct _EDR_OBJECT_TELEMETRY {
    ULONG Source;              /**< 5 == OBJECT */
    ULONG Action;              /**< OB_OPERATION_HANDLE_CREATE / DUPLICATE */
    ULONG64 ProcessId;         /**< actor pid */
    ULONG64 RelatedId;         /**< target pid */
    ULONG64 CreatorProcessId;  /**< reserved */
    ULONG Flags;               /**< bit0: remote target, bit1: VM_WRITE, bit2: VM_OPERATION, bit3: CREATE_THREAD, bit4: VM_READ, bit5: target lsass, bit6: THREAD_SET_CONTEXT, bit7: THREAD_SUSPEND_RESUME */
    ULONG ObjectType;          /**< 1 == process */
    ULONG DesiredAccess;
    ULONG OriginalDesiredAccess;
    ULONG Reserved;
    ULONG64 Reserved2[57];
    ULONG ReservedTail;
} EDR_OBJECT_TELEMETRY;
typedef EDR_OBJECT_TELEMETRY* PEDR_OBJECT_TELEMETRY;

/** Syscall tracing telemetry; first 32 bytes == EDR_SIMPLE_EVENT; fixed 512 bytes */
typedef struct _EDR_SYSCALL_TELEMETRY {
    ULONG Source;              /**< 7 == SYSCALL */
    ULONG Action;              /**< 1 == trace */
    ULONG64 ProcessId;
    ULONG64 RelatedId;
    ULONG64 CreatorProcessId;
    ULONG Flags;               /**< reserved */
    ULONG SyscallId;
    ULONG ReasonCode;          /**< 1 == RIP out of ntdll mapping */
    ULONG64 Rip;
    ULONG ModulePathChars;
    WCHAR ModulePath[220];
    ULONG64 Reserved2[2];
} EDR_SYSCALL_TELEMETRY;
typedef EDR_SYSCALL_TELEMETRY* PEDR_SYSCALL_TELEMETRY;

#pragma pack(pop)

typedef struct _EDR_STATISTICS {
    ULONG QueueDepth;
    ULONG TotalPushed;
    ULONG TotalDropped;
    ULONG TotalDrained;
    ULONG NextSequence;
} EDR_STATISTICS;
typedef EDR_STATISTICS* PEDR_STATISTICS;

typedef struct _EDR_PING_RESPONSE {
    ULONG Signature;
    ULONG Version;
    ULONG QueueDepth;
} EDR_PING_RESPONSE;
typedef EDR_PING_RESPONSE* PEDR_PING_RESPONSE;

typedef struct _EDR_TERMINATE_PROCESS_REQUEST {
    ULONG Version;     // must be 1
    ULONG Flags;       // reserved, must be 0 for now
    ULONG64 ProcessId; // target PID
} EDR_TERMINATE_PROCESS_REQUEST;
typedef EDR_TERMINATE_PROCESS_REQUEST* PEDR_TERMINATE_PROCESS_REQUEST;

typedef struct _EDR_TERMINATE_PROCESS_RESPONSE {
    ULONG Version;     // 1
    ULONG Reserved;    // align
    ULONG64 ProcessId; // echoed
    NTSTATUS NtStatus; // ZwTerminateProcess or validation status
} EDR_TERMINATE_PROCESS_RESPONSE;
typedef EDR_TERMINATE_PROCESS_RESPONSE* PEDR_TERMINATE_PROCESS_RESPONSE;

#endif
