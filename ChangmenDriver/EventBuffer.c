#include "EventBuffer.h"

#define EDR_POOL_TAG 'tdeV'

static LIST_ENTRY gEventQueue;
static KSPIN_LOCK gQueueLock;
static ULONG gQueueDepth;
static ULONG gTotalPushed;
static ULONG gTotalDropped;
static ULONG gTotalDrained;
static volatile LONG gNextSequence;

NTSTATUS InitializeEventBuffer(VOID)
{
    InitializeListHead(&gEventQueue);
    KeInitializeSpinLock(&gQueueLock);
    gQueueDepth = 0;
    gTotalPushed = 0;
    gTotalDropped = 0;
    gTotalDrained = 0;
    gNextSequence = 1;
    return STATUS_SUCCESS;
}

VOID CleanupEventBuffer(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&gQueueLock, &oldIrql);
    while (!IsListEmpty(&gEventQueue)) {
        PLIST_ENTRY entry = RemoveHeadList(&gEventQueue);
        PEDR_EVENT_ENTRY eventEntry = CONTAINING_RECORD(entry, EDR_EVENT_ENTRY, ListEntry);
        ExFreePoolWithTag(eventEntry, EDR_POOL_TAG);
    }
    gQueueDepth = 0;
    KeReleaseSpinLock(&gQueueLock, oldIrql);
}

ULONG GetNextSequenceNumber(VOID)
{
    return (ULONG)InterlockedIncrement(&gNextSequence);
}

NTSTATUS PushEvent(
    _In_ PVOID EventData,
    _In_ ULONG EventSize
)
{
    KIRQL oldIrql;
    PEDR_EVENT_ENTRY entry;
    ULONG copySize;

    if (EventData == NULL || EventSize == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    // Win10 1909 compatibility: ExAllocatePool2 is unavailable on older kernels.
#pragma warning(push)
#pragma warning(disable : 4996)
    entry = (PEDR_EVENT_ENTRY)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(EDR_EVENT_ENTRY), EDR_POOL_TAG);
#pragma warning(pop)
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(entry, sizeof(EDR_EVENT_ENTRY));
    copySize = (EventSize > EDR_MAX_EVENT_DATA_SIZE) ? EDR_MAX_EVENT_DATA_SIZE : EventSize;
    entry->DataSize = copySize;
    RtlCopyMemory(entry->Data, EventData, copySize);

    KeAcquireSpinLock(&gQueueLock, &oldIrql);
    if (gQueueDepth >= EDR_MAX_QUEUE_DEPTH) {
        gTotalDropped++;
        KeReleaseSpinLock(&gQueueLock, oldIrql);
        ExFreePoolWithTag(entry, EDR_POOL_TAG);
        return STATUS_BUFFER_OVERFLOW;
    }

    InsertTailList(&gEventQueue, &entry->ListEntry);
    gQueueDepth++;
    gTotalPushed++;
    KeReleaseSpinLock(&gQueueLock, oldIrql);

    return STATUS_SUCCESS;
}

ULONG DrainEvents(
    _Out_writes_bytes_(BufferSize) PVOID UserBuffer,
    _In_ ULONG BufferSize
)
{
    KIRQL oldIrql;
    ULONG bytesWritten = 0;
    PUCHAR writePtr = (PUCHAR)UserBuffer;

    if (UserBuffer == NULL || BufferSize < sizeof(EDR_EVENT_RECORD)) {
        return 0;
    }

    KeAcquireSpinLock(&gQueueLock, &oldIrql);
    while (!IsListEmpty(&gEventQueue)) {
        PEDR_EVENT_ENTRY queueEntry;
        PEDR_EVENT_RECORD record;
        ULONG recordSize = sizeof(EDR_EVENT_RECORD);

        if ((bytesWritten + recordSize) > BufferSize) {
            break;
        }

        queueEntry = CONTAINING_RECORD(RemoveHeadList(&gEventQueue), EDR_EVENT_ENTRY, ListEntry);
        gQueueDepth--;

        record = (PEDR_EVENT_RECORD)(writePtr + bytesWritten);
        RtlZeroMemory(record, sizeof(EDR_EVENT_RECORD));
        record->Sequence = GetNextSequenceNumber();
        record->Type = 0;
        record->DataSize = queueEntry->DataSize;
        RtlCopyMemory(record->Data, queueEntry->Data, queueEntry->DataSize);
        bytesWritten += sizeof(EDR_EVENT_RECORD);
        gTotalDrained++;

        ExFreePoolWithTag(queueEntry, EDR_POOL_TAG);
    }
    KeReleaseSpinLock(&gQueueLock, oldIrql);

    return bytesWritten;
}

VOID GetEventStatistics(
    _Out_ EDR_STATISTICS* Stats
)
{
    KIRQL oldIrql;

    if (Stats == NULL) {
        return;
    }

    KeAcquireSpinLock(&gQueueLock, &oldIrql);
    Stats->QueueDepth = gQueueDepth;
    Stats->TotalPushed = gTotalPushed;
    Stats->TotalDropped = gTotalDropped;
    Stats->TotalDrained = gTotalDrained;
    Stats->NextSequence = (ULONG)gNextSequence;
    KeReleaseSpinLock(&gQueueLock, oldIrql);
}
