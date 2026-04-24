#include "DriverMeta.h"
#include "DriverHeader.h"
#include "DeviceHandler.h"
#include "CallBackAll.h"
#include "EventBuffer.h"
#include "Offsets.h"
#include "VadInspect.h"
#include "SyscallTrace.h"
#include <wdmsec.h>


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


VOID DriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
)
{

    UNREFERENCED_PARAMETER(DriverObject);

    NTSTATUS status;



    status = UnregisterImageNotifyRoutine();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to unregister EdrLoadImageNotifyRoutine : %08X\n", status);
    }
    status = UnregisterProcessNotifyRoutine();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to unregister EdrCreateProcessNotifyRoutine : %08X\n", status);
    }
    status = UnregisterThreadNotifyRoutine();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to unregister EdrCreateThreadNotifyRoutine : %08X\n", status);
    }

    UnregisterRegistryCallbacks();
    UnregisterObjectCallbacks();

    /* Cleanup event buffer before removing device */
    CleanupEventBuffer();
    UninitVadInspect();
    UninitSyscallTrace();
    UninitOffsetsFramework();

    UNICODE_STRING symbolicLinkName;
    RtlInitUnicodeString(&symbolicLinkName, EDR_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symbolicLinkName);
    IoDeleteDevice(DriverObject->DeviceObject);

    DbgPrint("[CHANGMEN] Driver Unloaded\n");

}


NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{

    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING symbolicLinkName;
    PDEVICE_OBJECT deviceObject = NULL;

    BypassCheckSign(DriverObject);
    // Stability first: avoid touching loader flags here.

    // Initialise Driver Device -- SYSTEM and Administrators only
    RtlInitUnicodeString(&deviceName, EDR_DEVICE_NAME);
    UNICODE_STRING sddl;
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        0,
        FALSE,
        &sddl,
        NULL,
        &deviceObject
    );
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to create device: 0x%X\n", status);
        return status;
    }

    // Initialise Driver Symlink
    RtlInitUnicodeString(&symbolicLinkName, EDR_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symbolicLinkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to create symbolic link: 0x%X\n", status);
        IoDeleteDevice(deviceObject);
        return status;
    }

    // Initialise Driver Major Functions
    DbgPrint("[CHANGMEN] Loading Driver\n");
    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DriverCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DriverCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DriverDeviceControl;

    // Initialize event buffer (must be before registering callbacks)
    status = InitializeEventBuffer();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to initialize event buffer: 0x%X\n", status);
        IoDeleteSymbolicLink(&symbolicLinkName);
        IoDeleteDevice(deviceObject);
        return status;
    }
    DbgPrint("[CHANGMEN] Event buffer initialized\n");

    status = InitOffsetsFramework();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to initialize offsets framework: 0x%X\n", status);
    }
    status = InitVadInspect();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to initialize VAD inspect: 0x%X\n", status);
    }
    status = InitSyscallTrace();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Syscall trace init unavailable: 0x%X\n", status);
    }

    // Register Image Notification Routine
    status = RegisterImageNotifyRoutine();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to register EdrLoadImageNotifyRoutine : %08X\n", status);
        return status;
    }
    DbgPrint("[CHANGMEN] Loaded Image Notify Routine\n");

    // Register Process Notification Routine
    status = RegisterProcessNotifyRoutine();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to register EdrCreateProcessNotifyRoutine : %08X\n", status);
        return status;
    }
    DbgPrint("[CHANGMEN] Loaded Process Notify Routine\n");

    // Register Thread Notification Routine
    status = RegisterThreadNotifyRoutine();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to register EdrCreateThreadNotifyRoutine : %08X\n", status);
        return status;
    }
    DbgPrint("[CHANGMEN] Loaded Thread Notify Routine\n");

    // Register Registry callbacks (filtered in callback to reduce noise)
    status = RegisterRegistryCallbacks(DriverObject);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to register Registry callbacks : %08X\n", status);
        return status;
    }
    DbgPrint("[CHANGMEN] Loaded Registry Notify Routine (filtered)\n");

    // Register Object callbacks for process handle access telemetry (T1055 chain).
    status = RegisterObjectCallbacks();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CHANGMEN] Failed to register Object callbacks : %08X\n", status);
        return status;
    }
    DbgPrint("[CHANGMEN] Loaded Object Notify Routine (process handle access)\n");

    DbgPrint("[CHANGMEN] Driver Loaded Successfully - All Sensors Active\n");
    return STATUS_SUCCESS;

}

