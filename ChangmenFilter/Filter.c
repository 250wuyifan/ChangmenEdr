/*
 * Filter.c — ChangmenFilter minifilter driver entry point.
 *
 * This is the main module for the filesystem minifilter.
 * It registers the filter with the Filter Manager on load
 * and unregisters it on unload. All callback registration
 * and communication port setup happens inside RegisterFSFilter().
 */

#include "DriverHeader.h"
#include "FsFilter.h"


BOOLEAN BypassCheckSign(PDRIVER_OBJECT pDriverObject)
{
#ifdef _WIN64
    typedef struct _KLDR_DATA_TABLE_ENTRY
    {
        LIST_ENTRY listEntry;
        ULONG64 __Undefined1;
        ULONG64 __Undefined2;
        ULONG64 __Undefined3;
        ULONG64 NonPagedDebugInfo;
        ULONG64 DllBase;
        ULONG64 EntryPoint;
        ULONG SizeOfImage;
        UNICODE_STRING path;
        UNICODE_STRING name;
        ULONG   Flags;
        USHORT  LoadCount;
        USHORT  __Undefined5;
        ULONG64 __Undefined6;
        ULONG   CheckSum;
        ULONG   __padding1;
        ULONG   TimeDateStamp;
        ULONG   __padding2;
    } KLDR_DATA_TABLE_ENTRY, * PKLDR_DATA_TABLE_ENTRY;
#else
    typedef struct _KLDR_DATA_TABLE_ENTRY
    {
        LIST_ENTRY listEntry;
        ULONG unknown1;
        ULONG unknown2;
        ULONG unknown3;
        ULONG unknown4;
        ULONG unknown5;
        ULONG unknown6;
        ULONG unknown7;
        UNICODE_STRING path;
        UNICODE_STRING name;
        ULONG   Flags;
    } KLDR_DATA_TABLE_ENTRY, * PKLDR_DATA_TABLE_ENTRY;
#endif

    PKLDR_DATA_TABLE_ENTRY pLdrData = (PKLDR_DATA_TABLE_ENTRY)pDriverObject->DriverSection;
    pLdrData->Flags = pLdrData->Flags | 0x20;

    return TRUE;
}

/*
 * DriverUnload — Called by the Filter Manager when the driver is being unloaded.
 *
 * Tears down the minifilter registration (callbacks, comm port, etc.)
 * via UnregisterFSFilter().
 */
VOID DriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
)
{

    UNREFERENCED_PARAMETER(DriverObject);

    NTSTATUS status;

    /* Unregister the filter — detaches from volumes and closes the comm port */
    status = UnregisterFSFilter();

    KdPrint(("[ ChangmenFilter ] Filter Unloaded\n"));

}

/*
 * DriverEntry — Minifilter driver entry point, called by the OS at load time.
 *
 * Registers the minifilter with the Filter Manager, which:
 *   1. Attaches to volumes
 *   2. Installs pre/post operation callbacks (create, write, set-info, close)
 *   3. Creates the communication port for agent connectivity
 */
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status;

    BypassCheckSign(DriverObject);

    /* Register the minifilter — sets up callbacks and comm port */
    status = RegisterFSFilter(DriverObject);
    KdPrint(("[ ChangmenFilter ] Filter Loaded\n"));

    return status;
}
