#define NDIS_SUPPORT_NDIS6 1
#define DEV_NAME L"\\Device\\MY_WFP_DEV_NAME"
#define SYM_NAME L"\\DosDevices\\MY_WFP_SYM_NAME"

#include <ntifs.h>
#include "ChangmenWfpTelemetry.h"
#include <fwpsk.h>
#include <fwpmk.h>
#include <stdio.h>
#include <ntstrsafe.h>

// ????????????
HANDLE g_hEngine;
HANDLE g_hEngineRecv;

// ??????????????callout????????????
ULONG32 g_AleConnectCalloutId;
ULONG32 g_AleRecvAcceptCalloutId;

// ??????????????????
ULONG64 g_AleConnectFilterId;
ULONG64 g_AleRecvAcceptFilterId;

// ??????UUID?(???????????,?????????)
GUID GUID_ALE_AUTH_CONNECT_CALLOUT_V4 = { 0x6812fc83, 0x7d3e, 0x499a, 0xa0, 0x12, 0x55, 0xe0, 0xd8, 0x5f, 0x34, 0x8b };
GUID GUID_ALE_AUTH_RECV_ACCEPT_CALLOUT_V4 = { 0xcb654f04, 0x1179, 0x4f43, 0x9e, 0x94, 0x2d, 0x75, 0x56, 0xb4, 0x7d, 0x01 };

// ??????????????????DbgPrint????????????
volatile LONG g_EventSequence = 0;
volatile LONG g_BlockEnabled = 0;

typedef struct _WFP_RULE_SLOT
{
	ULONG RemoteIp;
	USHORT RemotePort;
	USHORT Reserved;
	UCHAR Active;
	UCHAR Reserved2[3];
} WFP_RULE_SLOT, * PWFP_RULE_SLOT;

static WFP_RULE_SLOT g_RuleTable[WFP_MAX_BLOCK_RULES];
static ULONG g_RuleCount = 0;
static KSPIN_LOCK g_RuleLock;

static VOID WfpRuleTableInit(VOID)
{
	RtlZeroMemory(g_RuleTable, sizeof(g_RuleTable));
	g_RuleCount = 0;
	KeInitializeSpinLock(&g_RuleLock);
	InterlockedExchange(&g_BlockEnabled, 0);
}

static VOID WfpRuleTableClearLocked(VOID)
{
	ULONG i = 0;
	for (i = 0; i < WFP_MAX_BLOCK_RULES; ++i)
	{
		g_RuleTable[i].Active = 0;
		g_RuleTable[i].RemoteIp = 0;
		g_RuleTable[i].RemotePort = 0;
	}
	g_RuleCount = 0;
}

static NTSTATUS WfpRuleAddLocked(ULONG ip, USHORT port)
{
	ULONG i = 0;
	for (i = 0; i < WFP_MAX_BLOCK_RULES; ++i)
	{
		if (g_RuleTable[i].Active &&
			g_RuleTable[i].RemoteIp == ip &&
			g_RuleTable[i].RemotePort == port)
		{
			return STATUS_SUCCESS;
		}
	}
	for (i = 0; i < WFP_MAX_BLOCK_RULES; ++i)
	{
		if (!g_RuleTable[i].Active)
		{
			g_RuleTable[i].Active = 1;
			g_RuleTable[i].RemoteIp = ip;
			g_RuleTable[i].RemotePort = port;
			g_RuleCount++;
			return STATUS_SUCCESS;
		}
	}
	return STATUS_INSUFFICIENT_RESOURCES;
}

static BOOLEAN WfpRuleRemoveLocked(ULONG ip, USHORT port)
{
	ULONG i = 0;
	for (i = 0; i < WFP_MAX_BLOCK_RULES; ++i)
	{
		if (g_RuleTable[i].Active &&
			g_RuleTable[i].RemoteIp == ip &&
			g_RuleTable[i].RemotePort == port)
		{
			g_RuleTable[i].Active = 0;
			g_RuleTable[i].RemoteIp = 0;
			g_RuleTable[i].RemotePort = 0;
			if (g_RuleCount > 0) g_RuleCount--;
			return TRUE;
		}
	}
	return FALSE;
}

static BOOLEAN WfpRuleMatch(ULONG remoteIp, USHORT remotePort)
{
	KIRQL irql;
	BOOLEAN matched = FALSE;
	ULONG i = 0;
	KeAcquireSpinLock(&g_RuleLock, &irql);
	for (i = 0; i < WFP_MAX_BLOCK_RULES; ++i)
	{
		const WFP_RULE_SLOT* s = &g_RuleTable[i];
		BOOLEAN ipMatch = FALSE;
		BOOLEAN portMatch = FALSE;
		if (!s->Active) continue;
		ipMatch = (s->RemoteIp == 0) || (s->RemoteIp == remoteIp);
		portMatch = (s->RemotePort == 0) || (s->RemotePort == remotePort);
		if (ipMatch && portMatch)
		{
			matched = TRUE;
			break;
		}
	}
	KeReleaseSpinLock(&g_RuleLock, irql);
	return matched;
}

// ------------------------------------------------------------------------------
// Flow telemetry ring (DISPATCH_LEVEL safe: spinlock + nonpaged buffer)
// ------------------------------------------------------------------------------

#define WFP_TELEM_TAG 'mwTC'

static PWFP_FLOW_RECORD g_TelemetryRing = NULL;
static KSPIN_LOCK g_TelemetryLock;
static ULONG g_TelemetryHead = 0;
static ULONG g_TelemetryCount = 0;
static volatile ULONG g_TelemetryDroppedSinceRead = 0;
static volatile LONG64 g_TelemetrySequence = 0;

static VOID WfpTelemetryInit(VOID)
{
	KeInitializeSpinLock(&g_TelemetryLock);
	g_TelemetryHead = g_TelemetryCount = 0;
	g_TelemetryDroppedSinceRead = 0;
	g_TelemetrySequence = 0;

	SIZE_T bytes = sizeof(WFP_FLOW_RECORD) * WFP_TELEMETRY_RING_CAPACITY;
	// ExAllocatePool2 requires Win10 20H1+ ntoskrnl export; older hosts fail driver load ("找不到指定的程序" / 127).
	g_TelemetryRing = (PWFP_FLOW_RECORD)ExAllocatePoolWithTag(NonPagedPoolNx, bytes, WFP_TELEM_TAG);
	if (g_TelemetryRing)
	{
		RtlZeroMemory(g_TelemetryRing, bytes);
	}
}

static VOID WfpTelemetryFree(VOID)
{
	KIRQL irql;
	KeAcquireSpinLock(&g_TelemetryLock, &irql);
	PWFP_FLOW_RECORD p = g_TelemetryRing;
	g_TelemetryRing = NULL;
	g_TelemetryHead = g_TelemetryCount = 0;
	KeReleaseSpinLock(&g_TelemetryLock, irql);
	if (p)
	{
		ExFreePoolWithTag(p, WFP_TELEM_TAG);
	}
}

static VOID WfpTelemetryEnqueue(_In_ const WFP_FLOW_RECORD* rec)
{
	KIRQL irql;
	if (!rec)
	{
		return;
	}
	KeAcquireSpinLock(&g_TelemetryLock, &irql);
	if (!g_TelemetryRing)
	{
		KeReleaseSpinLock(&g_TelemetryLock, irql);
		return;
	}
	ULONG widx = 0;
	if (g_TelemetryCount >= WFP_TELEMETRY_RING_CAPACITY)
	{
		widx = g_TelemetryHead;
		g_TelemetryHead = (g_TelemetryHead + 1) % WFP_TELEMETRY_RING_CAPACITY;
		g_TelemetryDroppedSinceRead++;
	}
	else
	{
		widx = (g_TelemetryHead + g_TelemetryCount) % WFP_TELEMETRY_RING_CAPACITY;
		g_TelemetryCount++;
	}
	RtlCopyMemory(&g_TelemetryRing[widx], rec, sizeof(WFP_FLOW_RECORD));
	KeReleaseSpinLock(&g_TelemetryLock, irql);
}

// ------------------------------------------------------------------------------
// ???????????
// ------------------------------------------------------------------------------

// ???Callout???????????
NTSTATUS RegisterCalloutForLayer(
	IN PDEVICE_OBJECT pDevObj,
	IN const GUID* layerKey,
	IN const GUID* calloutKey,
	IN FWPS_CALLOUT_CLASSIFY_FN classifyFn,
	IN FWPS_CALLOUT_NOTIFY_FN notifyFn,
	IN FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN flowDeleteNotifyFn,
	OUT ULONG32* calloutId,
	OUT ULONG64* filterId,
	OUT HANDLE* engine);

// ???Callout
NTSTATUS RegisterCallout(
	PDEVICE_OBJECT pDevObj,
	IN const GUID* calloutKey,
	IN FWPS_CALLOUT_CLASSIFY_FN classifyFn,
	IN FWPS_CALLOUT_NOTIFY_FN notifyFn,
	IN FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN flowDeleteNotifyFn,
	OUT ULONG32* calloutId);

// ?????????
NTSTATUS SetFilter(
	IN const GUID* layerKey,
	IN const GUID* calloutKey,
	OUT ULONG64* filterId,
	OUT HANDLE* engine);

// Callout???? flowDeleteFn
VOID NTAPI flowDeleteFn(
	_In_ UINT16 layerId,
	_In_ UINT32 calloutId,
	_In_ UINT64 flowContext
);

// Callout???? classifyFn
#if (NTDDI_VERSION >= NTDDI_WIN8)
VOID NTAPI classifyFn(
	_In_ const FWPS_INCOMING_VALUES0* inFixedValues,
	_In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
	_Inout_opt_ void* layerData,
	_In_opt_ const void* classifyContext,
	_In_ const FWPS_FILTER2* filter,
	_In_ UINT64 flowContext,
	_Inout_ FWPS_CLASSIFY_OUT0* classifyOut
);
#elif (NTDDI_VERSION >= NTDDI_WIN7)                       
VOID NTAPI classifyFn(
	_In_ const FWPS_INCOMING_VALUES0* inFixedValues,
	_In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
	_Inout_opt_ void* layerData,
	_In_opt_ const void* classifyContext,
	_In_ const FWPS_FILTER1* filter,
	_In_ UINT64 flowContext,
	_Inout_ FWPS_CLASSIFY_OUT0* classifyOut
);
#else
VOID NTAPI classifyFn(
	_In_ const FWPS_INCOMING_VALUES0* inFixedValues,
	_In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
	_Inout_opt_ void* layerData,
	_In_ const FWPS_FILTER0* filter,
	_In_ UINT64 flowContext,
	_Inout_ FWPS_CLASSIFY_OUT0* classifyOut
);
#endif

// Callout???? notifyFn
#if (NTDDI_VERSION >= NTDDI_WIN8)
NTSTATUS NTAPI notifyFn(
	_In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
	_In_ const GUID* filterKey,
	_Inout_ FWPS_FILTER2* filter
);
#elif (NTDDI_VERSION >= NTDDI_WIN7)
NTSTATUS NTAPI notifyFn(
	_In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
	_In_ const GUID* filterKey,
	_Inout_ FWPS_FILTER1* filter
);
#else
NTSTATUS NTAPI notifyFn(
	_In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
	_In_ const GUID* filterKey,
	_Inout_ FWPS_FILTER0* filter
);
#endif

// ------------------------------------------------------------------------------
// ??????????
// ------------------------------------------------------------------------------

// ????????
NTSTATUS ProtocalIdToName(UINT16 protocalId, PCHAR lpszProtocalName)
{
	NTSTATUS status = STATUS_SUCCESS;

	switch (protocalId)
	{
	case 1:
	{
		// ICMP
		RtlCopyMemory(lpszProtocalName, "ICMP", 5);
		break;
	}
	case 2:
	{
		// IGMP
		RtlCopyMemory(lpszProtocalName, "IGMP", 5);
		break;
	}
	case 6:
	{
		// TCP
		RtlCopyMemory(lpszProtocalName, "TCP", 4);
		break;
	}
	case 17:
	{
		// UDP
		RtlCopyMemory(lpszProtocalName, "UDP", 4);
		break;
	}
	case 27:
	{
		// RDP
		RtlCopyMemory(lpszProtocalName, "RDP", 6);
		break;
	}
	default:
	{
		// UNKNOW
		RtlCopyMemory(lpszProtocalName, "UNKNOWN", 8);
		break;
	}
	}

	return status;
}

VOID FormatIpv4AddressHostOrder(_In_ ULONG ipv4HostOrder, _Out_writes_(bufferSize) PCHAR buffer, _In_ SIZE_T bufferSize)
{
	RtlStringCbPrintfA(
		buffer,
		bufferSize,
		"%u.%u.%u.%u",
		(ipv4HostOrder >> 24) & 0xFF,
		(ipv4HostOrder >> 16) & 0xFF,
		(ipv4HostOrder >> 8) & 0xFF,
		(ipv4HostOrder)&0xFF);
}

// ????WFP
NTSTATUS WfpLoad(PDEVICE_OBJECT pDevObj)
{
	NTSTATUS status = STATUS_SUCCESS;

	// ???Callout???????????
	// classifyFn, notifyFn, flowDeleteFn ??????????????,?????????,?????????
	status = RegisterCalloutForLayer(pDevObj, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &GUID_ALE_AUTH_CONNECT_CALLOUT_V4,
		classifyFn, notifyFn, flowDeleteFn, &g_AleConnectCalloutId, &g_AleConnectFilterId, &g_hEngine);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("???????? \n");
		return status;
	}

	status = RegisterCalloutForLayer(pDevObj, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &GUID_ALE_AUTH_RECV_ACCEPT_CALLOUT_V4,
		classifyFn, notifyFn, flowDeleteFn, &g_AleRecvAcceptCalloutId, &g_AleRecvAcceptFilterId, &g_hEngineRecv);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("recv accept layer register failed \n");
		return status;
	}

	return status;
}

// ????WFP
NTSTATUS WfpUnload()
{
	if (NULL != g_hEngine)
	{
		// ???FilterId
		FwpmFilterDeleteById(g_hEngine, g_AleConnectFilterId);
		// ???CalloutId
		FwpmCalloutDeleteById(g_hEngine, g_AleConnectCalloutId);
		// ???Filter
		g_AleConnectFilterId = 0;
		// ?????CalloutId
		FwpsCalloutUnregisterById(g_AleConnectCalloutId);
		// ???CalloutId
		g_AleConnectCalloutId = 0;
		// ???????
		FwpmEngineClose(g_hEngine);
		g_hEngine = NULL;
	}

	if (NULL != g_hEngineRecv)
	{
		FwpmFilterDeleteById(g_hEngineRecv, g_AleRecvAcceptFilterId);
		FwpmCalloutDeleteById(g_hEngineRecv, g_AleRecvAcceptCalloutId);
		g_AleRecvAcceptFilterId = 0;
		FwpsCalloutUnregisterById(g_AleRecvAcceptCalloutId);
		g_AleRecvAcceptCalloutId = 0;
		FwpmEngineClose(g_hEngineRecv);
		g_hEngineRecv = NULL;
	}

	return STATUS_SUCCESS;
}

// ???Callout???????????
NTSTATUS RegisterCalloutForLayer(IN PDEVICE_OBJECT pDevObj, IN const GUID* layerKey, IN const GUID* calloutKey, IN FWPS_CALLOUT_CLASSIFY_FN classifyFn, IN FWPS_CALLOUT_NOTIFY_FN notifyFn, IN FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN flowDeleteNotifyFn, OUT ULONG32* calloutId, OUT ULONG64* filterId, OUT HANDLE* engine)
{
	NTSTATUS status = STATUS_SUCCESS;

	// ???Callout
	status = RegisterCallout(pDevObj, calloutKey, classifyFn, notifyFn, flowDeleteNotifyFn, calloutId);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	// ?????????
	status = SetFilter(layerKey, calloutKey, filterId, engine);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	return status;
}

// ???Callout
NTSTATUS RegisterCallout(PDEVICE_OBJECT pDevObj, IN const GUID* calloutKey, IN FWPS_CALLOUT_CLASSIFY_FN classifyFn, IN FWPS_CALLOUT_NOTIFY_FN notifyFn, IN FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN flowDeleteNotifyFn, OUT ULONG32* calloutId)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT sCallout = { 0 };

	// ????Callout
	sCallout.calloutKey = *calloutKey;
	sCallout.classifyFn = classifyFn;
	sCallout.flowDeleteFn = flowDeleteNotifyFn;
	sCallout.notifyFn = notifyFn;

	// ???Callout
	status = FwpsCalloutRegister(pDevObj, &sCallout, calloutId);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("???Callout??? \n");
		return status;
	}

	return status;
}

// ?????????
NTSTATUS SetFilter(IN const GUID* layerKey, IN const GUID* calloutKey, OUT ULONG64* filterId, OUT HANDLE* engine)
{
	HANDLE hEngine = NULL;
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_SESSION session = { 0 };
	FWPM_FILTER mFilter = { 0 };
	FWPM_CALLOUT mCallout = { 0 };
	FWPM_DISPLAY_DATA mDispData = { 0 };

	// ????Session
	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	status = FwpmEngineOpen(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &hEngine);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	// ???????
	status = FwpmTransactionBegin(hEngine, 0);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	// ????Callout????
	mDispData.name = L"MY WFP LyShark";
	mDispData.description = L"WORLD OF DEMON";
	mCallout.applicableLayer = *layerKey;
	mCallout.calloutKey = *calloutKey;
	mCallout.displayData = mDispData;

	// ????Callout??Session??
	status = FwpmCalloutAdd(hEngine, &mCallout, NULL, NULL);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	// ??????????????
	mFilter.action.calloutKey = *calloutKey;
	mFilter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
	mFilter.displayData.name = L"MY WFP LyShark";
	mFilter.displayData.description = L"WORLD OF DEMON";
	mFilter.layerKey = *layerKey;
	mFilter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
	mFilter.weight.type = FWP_EMPTY;

	// ?????????
	status = FwpmFilterAdd(hEngine, &mFilter, NULL, filterId);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	// ??????
	status = FwpmTransactionCommit(hEngine);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	*engine = hEngine;
	return status;
}

// Callout???? classifyFn ??????????
VOID NTAPI classifyFn(_In_ const FWPS_INCOMING_VALUES0* inFixedValues, _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues, _Inout_opt_ void* layerData, _In_opt_ const void* classifyContext, _In_ const FWPS_FILTER2* filter, _In_ UINT64 flowContext, _Inout_ FWPS_CLASSIFY_OUT0* classifyOut)
{
	UNREFERENCED_PARAMETER(layerData);
	UNREFERENCED_PARAMETER(classifyContext);
	UNREFERENCED_PARAMETER(flowContext);
	UNREFERENCED_PARAMETER(filter);

	if ((inFixedValues == NULL) || (inMetaValues == NULL) || (classifyOut == NULL))
	{
		return;
	}

	// EDR????????????????????
	if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0)
	{
		classifyOut->actionType = FWP_ACTION_PERMIT;
	}

	// ??????????,?? FWP_DIRECTION_OUTBOUND = 0 / FWP_DIRECTION_INBOUND = 1
	// ALE_AUTH_CONNECT_V4 ????????????????????????
	WORD wDirection = FWP_DIRECTION_OUTBOUND;
	ULONG ulLocalIpNetwork = 0;
	UINT16 uLocalPortNetwork = 0;
	ULONG ulRemoteIpNetwork = 0;
	UINT16 uRemotePortNetwork = 0;
	UINT16 protocolId = 0;

	if (inFixedValues->layerId == FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
	{
		wDirection = FWP_DIRECTION_INBOUND;
		ulLocalIpNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS].value.uint32;
		uLocalPortNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT].value.uint16;
		ulRemoteIpNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS].value.uint32;
		uRemotePortNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT].value.uint16;
		protocolId = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL].value.uint16;
	}
	else
	{
		wDirection = FWP_DIRECTION_OUTBOUND;
		ulLocalIpNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS].value.uint32;
		uLocalPortNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
		ulRemoteIpNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
		uRemotePortNetwork = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
		protocolId = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint16;
	}

	// WFP?????????????????????????????????
	ULONG ulLocalIp = ulLocalIpNetwork;
	ULONG ulRemoteIp = ulRemoteIpNetwork;
	UINT16 uLocalPort = uLocalPortNetwork;
	UINT16 uRemotePort = uRemotePortNetwork;

	// ??????????IRQ
	KIRQL kCurrentIrql = KeGetCurrentIrql();

	// ???????ID
	ULONG64 processId = inMetaValues->processId;
	WCHAR szProcessPath[260] = L"-";
	CHAR szProtocalName[256] = { 0 };
	RtlZeroMemory(szProcessPath, sizeof(szProcessPath));
	szProcessPath[0] = L'-';
	szProcessPath[1] = L'\0';

	// ??????????????????_????
	if ((inMetaValues->processPath != NULL) && (inMetaValues->processPath->data != NULL))
	{
		SIZE_T copyBytes = inMetaValues->processPath->size;
		if (copyBytes > (sizeof(szProcessPath) - sizeof(WCHAR)))
		{
			copyBytes = sizeof(szProcessPath) - sizeof(WCHAR);
		}

		RtlCopyMemory(szProcessPath, inMetaValues->processPath->data, copyBytes);
		szProcessPath[copyBytes / sizeof(WCHAR)] = L'\0';
	}

	// ??????????????
	ProtocalIdToName(protocolId, szProtocalName);

	CHAR szRemoteAddress[32] = { 0 };
	CHAR szLocalAddress[32] = { 0 };
	FormatIpv4AddressHostOrder(ulRemoteIp, szRemoteAddress, sizeof(szRemoteAddress));
	FormatIpv4AddressHostOrder(ulLocalIp, szLocalAddress, sizeof(szLocalAddress));

	// ?32?????????????????????????
	LONG eventSeq = InterlockedIncrement(&g_EventSequence);
	if (1)
	{
		DbgPrint("[WFP-EDR] event=%ld dir=%d proto=%s local=%s:%u remote=%s:%u irql=%d pid=%I64u path=%ws\n",
			eventSeq,
			wDirection,
			szProtocalName,
			szLocalAddress,
			uLocalPort,
			szRemoteAddress,
			uRemotePort,
			kCurrentIrql,
			processId,
			szProcessPath);
	}

	if ((InterlockedCompareExchange(&g_BlockEnabled, 0, 0) != 0) && ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0))
	{
		if (WfpRuleMatch(ulRemoteIp, uRemotePort))
		{
			classifyOut->actionType = FWP_ACTION_BLOCK;
			classifyOut->rights &= (~FWPS_RIGHT_ACTION_WRITE);
			classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
			DbgPrint("[WFP-EDR] blocked dir=%d pid=%I64u remote=%s:%u\n", wDirection, processId, szRemoteAddress, uRemotePort);
		}
	}

	// Telemetry ring (user-mode IOCTL drain -> cloud ingest)
	{
		WFP_FLOW_RECORD rec;
		UCHAR blocked = (classifyOut->actionType == FWP_ACTION_BLOCK) ? 1 : 0;
		RtlZeroMemory(&rec, sizeof(rec));
		rec.Version = WFP_FLOW_RECORD_VERSION;
		rec.Sequence = (ULONG64)InterlockedIncrement64(&g_TelemetrySequence);
		rec.Direction = (USHORT)wDirection;
		rec.Protocol = protocolId;
		rec.LocalIpv4HostOrder = ulLocalIp;
		rec.RemoteIpv4HostOrder = ulRemoteIp;
		rec.LocalPort = uLocalPort;
		rec.RemotePort = uRemotePort;
		rec.ProcessId = processId;
		rec.Blocked = blocked;
		RtlZeroMemory(rec.Reserved, sizeof(rec.Reserved));
		rec.ProcessPath[0] = L'-';
		rec.ProcessPath[1] = L'\0';
		(void)RtlStringCbCopyW(rec.ProcessPath, sizeof(rec.ProcessPath), szProcessPath);
		WfpTelemetryEnqueue(&rec);
	}
}

// Callout???? notifyFn ?????????
NTSTATUS NTAPI notifyFn(_In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType, _In_ const GUID* filterKey, _Inout_ FWPS_FILTER2* filter)
{
	NTSTATUS status = STATUS_SUCCESS;
	return status;
}

// Callout???? flowDeleteFn ?????????
VOID NTAPI flowDeleteFn(_In_ UINT16 layerId, _In_ UINT32 calloutId, _In_ UINT64 flowContext)
{
	return;
}

// ??????????
NTSTATUS DriverDefaultHandle(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
	NTSTATUS status = STATUS_SUCCESS;
	pIrp->IoStatus.Status = status;
	pIrp->IoStatus.Information = 0;
	IoCompleteRequest(pIrp, IO_NO_INCREMENT);

	return status;
}

NTSTATUS DriverDeviceControl(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
	UNREFERENCED_PARAMETER(pDevObj);

	NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
	ULONG_PTR information = 0;
	PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(pIrp);
	ULONG ioctlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
	ULONG inputLength = irpSp->Parameters.DeviceIoControl.InputBufferLength;
	PVOID systemBuffer = pIrp->AssociatedIrp.SystemBuffer;

	if (ioctlCode == IOCTL_WFP_SET_BLOCK_RULE)
	{
		if ((inputLength < sizeof(WFP_BLOCK_RULE_REQUEST)) || (systemBuffer == NULL))
		{
			// Backward compatibility: old payload without Version/Op.
			if ((inputLength >= 12) && (systemBuffer != NULL))
			{
				ULONG enabled = *((ULONG*)systemBuffer);
				ULONG ip = *(((ULONG*)systemBuffer) + 1);
				USHORT port = *(((USHORT*)(((ULONG*)systemBuffer) + 2)));
				WFP_BLOCK_RULE_REQUEST legacyReq;
				KIRQL irql;
				RtlZeroMemory(&legacyReq, sizeof(legacyReq));
				legacyReq.Version = WFP_BLOCK_RULE_REQUEST_VERSION;
				legacyReq.Op = WFP_BLOCK_RULE_OP_SET_LEGACY;
				legacyReq.Enabled = (USHORT)(enabled ? 1 : 0);
				legacyReq.RemoteIp = ip;
				legacyReq.RemotePort = port;
				KeAcquireSpinLock(&g_RuleLock, &irql);
				WfpRuleTableClearLocked();
				if (legacyReq.Enabled)
				{
					(void)WfpRuleAddLocked(legacyReq.RemoteIp, legacyReq.RemotePort);
					InterlockedExchange(&g_BlockEnabled, 1);
				}
				else
				{
					InterlockedExchange(&g_BlockEnabled, 0);
				}
				KeReleaseSpinLock(&g_RuleLock, irql);
				status = STATUS_SUCCESS;
			}
			else
			{
				status = STATUS_BUFFER_TOO_SMALL;
			}
		}
		else
		{
			PWFP_BLOCK_RULE_REQUEST req = (PWFP_BLOCK_RULE_REQUEST)systemBuffer;
			KIRQL irql;
			if (req->Version != WFP_BLOCK_RULE_REQUEST_VERSION)
			{
				status = STATUS_INVALID_PARAMETER;
			}
			else
			{
				status = STATUS_SUCCESS;
				KeAcquireSpinLock(&g_RuleLock, &irql);
				if (req->Op == WFP_BLOCK_RULE_OP_CLEAR_ALL)
				{
					WfpRuleTableClearLocked();
				}
				else if (req->Op == WFP_BLOCK_RULE_OP_ADD)
				{
					status = WfpRuleAddLocked(req->RemoteIp, req->RemotePort);
				}
				else if (req->Op == WFP_BLOCK_RULE_OP_REMOVE)
				{
					if (!WfpRuleRemoveLocked(req->RemoteIp, req->RemotePort))
					{
						status = STATUS_NOT_FOUND;
					}
				}
				else if (req->Op == WFP_BLOCK_RULE_OP_SET_LEGACY)
				{
					WfpRuleTableClearLocked();
					if (req->Enabled)
					{
						status = WfpRuleAddLocked(req->RemoteIp, req->RemotePort);
					}
				}
				else
				{
					status = STATUS_INVALID_PARAMETER;
				}
				if (NT_SUCCESS(status))
				{
					InterlockedExchange(&g_BlockEnabled, g_RuleCount > 0 ? 1 : 0);
				}
				KeReleaseSpinLock(&g_RuleLock, irql);
				if (NT_SUCCESS(status))
				{
					DbgPrint("[WFP-EDR] policy op=%lu ip=%u.%u.%u.%u port=%u count=%lu\n",
						req->Op,
						(req->RemoteIp >> 24) & 0xFF,
						(req->RemoteIp >> 16) & 0xFF,
						(req->RemoteIp >> 8) & 0xFF,
						req->RemoteIp & 0xFF,
						req->RemotePort,
						g_RuleCount);
				}
			}
		}
	}
	else if (ioctlCode == IOCTL_WFP_LIST_BLOCK_RULES)
	{
		ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
		ULONG maxRules = 0;
		ULONG n = 0;
		ULONG i = 0;
		KIRQL irql;
		PWFP_BLOCK_RULES_HEADER hdr;
		PWFP_BLOCK_RULE_ITEM items;
		if ((outLen < sizeof(WFP_BLOCK_RULES_HEADER)) || (systemBuffer == NULL))
		{
			status = STATUS_BUFFER_TOO_SMALL;
		}
		else
		{
			hdr = (PWFP_BLOCK_RULES_HEADER)systemBuffer;
			items = (PWFP_BLOCK_RULE_ITEM)((PUCHAR)systemBuffer + sizeof(WFP_BLOCK_RULES_HEADER));
			maxRules = (outLen - sizeof(WFP_BLOCK_RULES_HEADER)) / sizeof(WFP_BLOCK_RULE_ITEM);
			hdr->Version = WFP_BLOCK_RULES_HEADER_VERSION;
			hdr->Capacity = WFP_MAX_BLOCK_RULES;
			hdr->Reserved = 0;
			KeAcquireSpinLock(&g_RuleLock, &irql);
			for (i = 0; i < WFP_MAX_BLOCK_RULES && n < maxRules; ++i)
			{
				if (!g_RuleTable[i].Active) continue;
				items[n].RemoteIp = g_RuleTable[i].RemoteIp;
				items[n].RemotePort = g_RuleTable[i].RemotePort;
				items[n].Reserved = 0;
				n++;
			}
			hdr->RuleCount = n;
			KeReleaseSpinLock(&g_RuleLock, irql);
			information = sizeof(WFP_BLOCK_RULES_HEADER) + n * sizeof(WFP_BLOCK_RULE_ITEM);
			status = STATUS_SUCCESS;
		}
	}
	else if (ioctlCode == IOCTL_WFP_READ_EVENTS)
	{
		ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
		if ((outLen < sizeof(WFP_READ_EVENTS_HEADER)) || (systemBuffer == NULL))
		{
			status = STATUS_BUFFER_TOO_SMALL;
		}
		else
		{
			PWFP_READ_EVENTS_HEADER hdr = (PWFP_READ_EVENTS_HEADER)systemBuffer;
			PUCHAR dstRecords = (PUCHAR)systemBuffer + sizeof(WFP_READ_EVENTS_HEADER);
			ULONG maxRecords = (outLen - sizeof(WFP_READ_EVENTS_HEADER)) / sizeof(WFP_FLOW_RECORD);
			ULONG n = 0;
			KIRQL irql;
			ULONG lostSnapshot = 0;

			KeAcquireSpinLock(&g_TelemetryLock, &irql);
			lostSnapshot = g_TelemetryDroppedSinceRead;
			g_TelemetryDroppedSinceRead = 0;
			while (n < maxRecords && g_TelemetryCount > 0 && g_TelemetryRing)
			{
				RtlCopyMemory(dstRecords + n * sizeof(WFP_FLOW_RECORD), &g_TelemetryRing[g_TelemetryHead],
					sizeof(WFP_FLOW_RECORD));
				g_TelemetryHead = (g_TelemetryHead + 1) % WFP_TELEMETRY_RING_CAPACITY;
				g_TelemetryCount--;
				n++;
			}
			KeReleaseSpinLock(&g_TelemetryLock, irql);

			hdr->Version = WFP_READ_HEADER_VERSION;
			hdr->RecordCount = n;
			hdr->LostSinceLastRead = lostSnapshot;
			hdr->Reserved = 0;
			information = sizeof(WFP_READ_EVENTS_HEADER) + n * sizeof(WFP_FLOW_RECORD);
			status = STATUS_SUCCESS;
		}
	}

	pIrp->IoStatus.Status = status;
	pIrp->IoStatus.Information = information;
	IoCompleteRequest(pIrp, IO_NO_INCREMENT);
	return status;
}

// ???????
NTSTATUS CreateDevice(PDRIVER_OBJECT pDriverObject)
{
	NTSTATUS status = STATUS_SUCCESS;
	PDEVICE_OBJECT pDevObj = NULL;
	UNICODE_STRING ustrDevName, ustrSymName;
	RtlInitUnicodeString(&ustrDevName, DEV_NAME);
	RtlInitUnicodeString(&ustrSymName, SYM_NAME);

	status = IoCreateDevice(pDriverObject, 0, &ustrDevName, FILE_DEVICE_NETWORK, 0, FALSE, &pDevObj);
	if (!NT_SUCCESS(status))
	{
		return status;
	}
	status = IoCreateSymbolicLink(&ustrSymName, &ustrDevName);
	if (!NT_SUCCESS(status))
	{
		return status;
	}
	return status;
}

// ????????
VOID UnDriver(PDRIVER_OBJECT driver)
{
	// ?????????????????,???????
	WfpUnload();
	WfpTelemetryFree();

	UNICODE_STRING ustrSymName;
	RtlInitUnicodeString(&ustrSymName, SYM_NAME);
	IoDeleteSymbolicLink(&ustrSymName);
	if (driver->DeviceObject)
	{
		IoDeleteDevice(driver->DeviceObject);
	}
}

// ???????
NTSTATUS DriverEntry(IN PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
	NTSTATUS status = STATUS_SUCCESS;
	UNREFERENCED_PARAMETER(RegistryPath);
	Driver->DriverUnload = UnDriver;
	for (ULONG i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++)
	{
		Driver->MajorFunction[i] = DriverDefaultHandle;
	}
	Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDeviceControl;
	WfpRuleTableInit();

	// ???????
	CreateDevice(Driver);

	// ????WFP
	WfpLoad(Driver->DeviceObject);
	WfpTelemetryInit();

	Driver->DriverUnload = UnDriver;
	return STATUS_SUCCESS;
}