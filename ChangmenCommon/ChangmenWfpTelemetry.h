/*
 * ChangmenWfpTelemetry.h — shared kernel/user WFP flow telemetry ring + IOCTL.
 * Single source of truth for ChangmenWfp.sys + ChangmenAgent.
 */

#ifndef CHANGMEN_WFP_TELEMETRY_H
#define CHANGMEN_WFP_TELEMETRY_H

#if defined(_NTIFS_) || defined(_NTDDK_) || defined(_KERNEL_MODE)
#define CHANGMEN_WFP_KERNEL_MODE 1
#endif

#ifdef CHANGMEN_WFP_KERNEL_MODE
#include <ntifs.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define WFP_DEVICE_TYPE FILE_DEVICE_NETWORK

#define IOCTL_WFP_SET_BLOCK_RULE CTL_CODE(WFP_DEVICE_TYPE, 0x901, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_WFP_READ_EVENTS CTL_CODE(WFP_DEVICE_TYPE, 0x902, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_WFP_LIST_BLOCK_RULES CTL_CODE(WFP_DEVICE_TYPE, 0x903, METHOD_BUFFERED, FILE_READ_DATA)

#define WFP_FLOW_RECORD_VERSION 1u
#define WFP_READ_HEADER_VERSION 1u

/** Ring capacity (records); driver and agent may assume this for sizing. */
#define WFP_TELEMETRY_RING_CAPACITY 1024

/** Max WCHARs in process path field (bytes = * sizeof(WCHAR)). */
#define WFP_MAX_PATH 520
#define WFP_MAX_BLOCK_RULES 128
#define WFP_BLOCK_RULE_REQUEST_VERSION 2u
#define WFP_BLOCK_RULES_HEADER_VERSION 1u

typedef enum _WFP_BLOCK_RULE_OP {
    WFP_BLOCK_RULE_OP_SET_LEGACY = 0,
    WFP_BLOCK_RULE_OP_ADD = 1,
    WFP_BLOCK_RULE_OP_REMOVE = 2,
    WFP_BLOCK_RULE_OP_CLEAR_ALL = 3
} WFP_BLOCK_RULE_OP;

#pragma pack(push, 1)

typedef struct _WFP_FLOW_RECORD {
    ULONG Version;
    ULONG64 Sequence;
    /** 0 = outbound (ALE_AUTH_CONNECT), 1 = inbound (ALE_AUTH_RECV_ACCEPT). */
    USHORT Direction;
    /** IP protocol (e.g. 6 TCP, 17 UDP). */
    USHORT Protocol;
    /** IPv4 host order (a.b.c.d with a in high byte). */
    ULONG LocalIpv4HostOrder;
    ULONG RemoteIpv4HostOrder;
    USHORT LocalPort;
    USHORT RemotePort;
    ULONG64 ProcessId;
    /** 1 if classify set BLOCK for this flow, else 0. */
    UCHAR Blocked;
    UCHAR Reserved[7];
    WCHAR ProcessPath[WFP_MAX_PATH];
} WFP_FLOW_RECORD, *PWFP_FLOW_RECORD;

typedef struct _WFP_READ_EVENTS_HEADER {
    ULONG Version;
    /** Number of WFP_FLOW_RECORD entries following this header in the output buffer. */
    ULONG RecordCount;
    /**
     * Events dropped due to a full ring since the previous successful IOCTL_WFP_READ_EVENTS
     * on this device instance (driver resets this after each read).
     */
    ULONG LostSinceLastRead;
    ULONG Reserved;
} WFP_READ_EVENTS_HEADER, *PWFP_READ_EVENTS_HEADER;

typedef struct _WFP_BLOCK_RULE_REQUEST {
    ULONG Version;      /* must be WFP_BLOCK_RULE_REQUEST_VERSION */
    ULONG Op;           /* WFP_BLOCK_RULE_OP */
    ULONG RemoteIp;     /* host order; 0 means wildcard */
    USHORT RemotePort;  /* 0 means wildcard */
    USHORT Enabled;     /* for legacy compatibility */
} WFP_BLOCK_RULE_REQUEST, *PWFP_BLOCK_RULE_REQUEST;

typedef struct _WFP_BLOCK_RULE_ITEM {
    ULONG RemoteIp;     /* host order */
    USHORT RemotePort;
    USHORT Reserved;
} WFP_BLOCK_RULE_ITEM, *PWFP_BLOCK_RULE_ITEM;

typedef struct _WFP_BLOCK_RULES_HEADER {
    ULONG Version;       /* WFP_BLOCK_RULES_HEADER_VERSION */
    ULONG RuleCount;     /* number of WFP_BLOCK_RULE_ITEM entries that follow */
    ULONG Capacity;      /* max rule capacity in driver */
    ULONG Reserved;
} WFP_BLOCK_RULES_HEADER, *PWFP_BLOCK_RULES_HEADER;

#pragma pack(pop)

#endif /* CHANGMEN_WFP_TELEMETRY_H */
