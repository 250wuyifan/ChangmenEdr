/*
 * ChangmenFilterEdrEvents.h — shared kernel/user definitions for the minifilter
 * channel and file event layout. Single source of truth for ChangmenFilter + ChangmenAgent.
 *
 * Port name is Changmen-specific.
 */

#ifndef CHANGMEN_FILTER_EDR_EVENTS_H
#define CHANGMEN_FILTER_EDR_EVENTS_H

#if defined(_NTIFS_) || defined(_NTDDK_) || defined(_KERNEL_MODE)
#define CHANGMEN_EDR_KERNEL_MODE 1
#endif

#ifdef CHANGMEN_EDR_KERNEL_MODE
#include <ntifs.h>
#else
#include <windows.h>
typedef unsigned long ULONG;
typedef unsigned short USHORT;
typedef unsigned char UCHAR;
#endif

#define EDR_DEVICE_TYPE FILE_DEVICE_UNKNOWN

#define IOCTL_EDR_READ_EVENTS CTL_CODE(EDR_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_EDR_GET_STATS CTL_CODE(EDR_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_EDR_KILL_PROCESS CTL_CODE(EDR_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_WRITE_ACCESS)

typedef enum _EDR_EVENT_TYPE {
    EdrEventNone = 0,
    EdrEventProcessCreate = 1,
    EdrEventProcessTerminate = 2,
    EdrEventImageLoad = 10,
    EdrEventThreadCreate = 20,
    EdrEventThreadTerminate = 21,
    EdrEventRegistrySetValue = 30,
    EdrEventRegistryDeleteValue = 31,
    EdrEventRegistryDeleteKey = 32,
    EdrEventRegistryRenameKey = 33,
    EdrEventRegistryCreateKey = 34,
    EdrEventFileCreate = 40,
    EdrEventFileWrite = 41,
    EdrEventFileDelete = 42,
    EdrEventFileRename = 43,
    EdrEventFileClose = 44,
    EdrEventHandleCreate = 50,
    EdrEventHandleDuplicate = 51,
} EDR_EVENT_TYPE;

typedef enum _EDR_SEVERITY {
    EdrSeverityInfo = 0,
    EdrSeverityLow = 1,
    EdrSeverityMedium = 2,
    EdrSeverityHigh = 3,
    EdrSeverityCritical = 4,
} EDR_SEVERITY;

#define EDR_MAX_PATH 520
#define EDR_MAX_CMDLINE 1024
#define EDR_MAX_REGPATH 512
#define EDR_MAX_REGVALUE 256

typedef struct _EDR_EVENT_HEADER {
    EDR_EVENT_TYPE EventType;
    LARGE_INTEGER Timestamp;
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG EventSize;
    ULONG SequenceNumber;
} EDR_EVENT_HEADER;

typedef struct _EDR_PROCESS_EVENT {
    EDR_EVENT_HEADER Header;
    ULONG ParentProcessId;
    ULONG SessionId;
    LUID AuthenticationId;
    WCHAR ImagePath[EDR_MAX_PATH];
    WCHAR ParentImagePath[EDR_MAX_PATH];
    WCHAR CommandLine[EDR_MAX_CMDLINE];
} EDR_PROCESS_EVENT;

typedef struct _EDR_IMAGE_EVENT {
    EDR_EVENT_HEADER Header;
    ULONG_PTR ImageBase;
    SIZE_T ImageSize;
    WCHAR ImagePath[EDR_MAX_PATH];
    WCHAR ProcessImagePath[EDR_MAX_PATH];
} EDR_IMAGE_EVENT;

typedef struct _EDR_THREAD_EVENT {
    EDR_EVENT_HEADER Header;
    ULONG TargetProcessId;
    ULONG TargetThreadId;
    BOOLEAN IsRemoteThread;
} EDR_THREAD_EVENT;

typedef struct _EDR_REGISTRY_EVENT {
    EDR_EVENT_HEADER Header;
    WCHAR KeyPath[EDR_MAX_REGPATH];
    WCHAR ValueName[EDR_MAX_REGVALUE];
} EDR_REGISTRY_EVENT;

typedef struct _EDR_FILE_EVENT {
    EDR_EVENT_HEADER Header;
    WCHAR FilePath[EDR_MAX_PATH];
    WCHAR NewFilePath[EDR_MAX_PATH];
    WCHAR ProcessImagePath[EDR_MAX_PATH];
    LARGE_INTEGER FileSize;
    ULONG FileAttributes;
    ULONG CreateDisposition;
    ACCESS_MASK DesiredAccess;
    ULONG ShareAccess;
    ULONG CreateOptions;
    LARGE_INTEGER WriteOffset;
    ULONG WriteLength;
    ULONG DetectionFlags;   /* bit0:isDll bit1:unexpectedPath bit2:knownSystemDllName bit3:noExportTable */
    ULONG DetectionScore;   /* 0..100 */
    ULONG DetectionReason;  /* bit0:(2+3) bit1:(2+4) bit2:minifilter pre-load */
    ULONG Reserved0;
} EDR_FILE_EVENT;

typedef struct _EDR_HANDLE_EVENT {
    EDR_EVENT_HEADER Header;
    ULONG TargetProcessId;
    ULONG TargetThreadId;
    ACCESS_MASK DesiredAccess;
    ACCESS_MASK OriginalAccess;
} EDR_HANDLE_EVENT;

typedef struct _EDR_STATISTICS {
    ULONG TotalEventsGenerated;
    ULONG TotalEventsDelivered;
    ULONG EventsDropped;
    ULONG QueueDepth;
    ULONG ProcessEventsCount;
    ULONG ImageEventsCount;
    ULONG ThreadEventsCount;
    ULONG RegistryEventsCount;
    ULONG FileEventsCount;
    ULONG HandleEventsCount;
    LARGE_INTEGER UptimeStart;
} EDR_STATISTICS;

typedef struct _EDR_KILL_PROCESS_REQUEST {
    ULONG ProcessId;
    ULONG Reason;
} EDR_KILL_PROCESS_REQUEST;

#define CHANGMEN_FILTER_PORT_NAME L"\\ChangmenFilterPort"
#define EDR_FILTER_PORT_NAME CHANGMEN_FILTER_PORT_NAME

#ifndef CHANGMEN_EDR_KERNEL_MODE
#include <fltUser.h>

typedef struct _EDR_FILTER_MESSAGE {
    FILTER_MESSAGE_HEADER MessageHeader;
    EDR_FILE_EVENT FileEvent;
} EDR_FILTER_MESSAGE;

typedef struct _EDR_FILTER_REPLY {
    FILTER_REPLY_HEADER ReplyHeader;
    BOOLEAN Block;
} EDR_FILTER_REPLY;

#endif

#define EDR_MAX_EVENTS_IN_QUEUE 2048
#define EDR_MAX_EVENT_DATA_SIZE sizeof(EDR_PROCESS_EVENT)

#endif
