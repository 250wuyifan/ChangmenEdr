#include "DriverMeta.h"
#include "CallBackRegistry.h"
#include "EdrEvents.h"
#include "EventBuffer.h"

LARGE_INTEGER REGISTRY_CALLBACK_COOKIE = { 0 };

static BOOLEAN IsInterestingRegistryOp(_In_ REG_NOTIFY_CLASS c) {
    switch (c) {
    // Keep only write-like operations (reduce noise)
    case RegNtPostSetValueKey:
    case RegNtPostDeleteKey:
    case RegNtPostDeleteValueKey:
    case RegNtPostCreateKeyEx:
    case RegNtPostRenameKey:
    case RegNtPostSetInformationKey:
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOLEAN IsSensitiveRegistryPath(_In_ PCUNICODE_STRING path) {
    if (path == NULL || path->Buffer == NULL || path->Length == 0) {
        return FALSE;
    }

    // Monitor only sensitive prefixes (case-insensitive).
    // NOTE: These are kernel registry namespace paths (\\REGISTRY\\MACHINE\\...).
    static const UNICODE_STRING kSensitivePrefixes[] = {
        RTL_CONSTANT_STRING(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
        RTL_CONSTANT_STRING(L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services"),
        RTL_CONSTANT_STRING(L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"),
    };

    for (ULONG i = 0; i < RTL_NUMBER_OF(kSensitivePrefixes); ++i) {
        if (RtlPrefixUnicodeString(&kSensitivePrefixes[i], path, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

NTSTATUS EdrRegistryNotifyCallback(
    _In_ PVOID CallbackContext,
    _In_ PVOID Argument1,
    _In_ PVOID Argument2
) {
    UNREFERENCED_PARAMETER(CallbackContext);

    NTSTATUS status;
    PCUNICODE_STRING RegistryPath = NULL;
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PREG_POST_OPERATION_INFORMATION RegPostOperationInfo = (PREG_POST_OPERATION_INFORMATION)Argument2;

    // Filter 1: drop System process noise early.
    if (PsGetCurrentProcessId() == (HANDLE)4) {
        return STATUS_SUCCESS;
    }

    // Filter 2: keep only interesting write-like ops.
    if (!IsInterestingRegistryOp(notifyClass)) {
        return STATUS_SUCCESS;
    }

    // We only handle POST operations here; Argument2 must be a PREG_POST_OPERATION_INFORMATION.
    if (RegPostOperationInfo && MmIsAddressValid(RegPostOperationInfo->Object)) {
        status = CmCallbackGetKeyObjectIDEx(
            &REGISTRY_CALLBACK_COOKIE,
            RegPostOperationInfo->Object,
            NULL,
            &RegistryPath,
            0
        );

        if (!NT_SUCCESS(status) || RegistryPath == NULL || RegistryPath->Length == 0 ||
            !MmIsAddressValid(RegistryPath->Buffer)) {
            return STATUS_SUCCESS;
        }

        // Filter 3: keep only sensitive prefixes.
        if (!IsSensitiveRegistryPath(RegistryPath)) {
            CmCallbackReleaseKeyObjectIDEx(RegistryPath);
            return STATUS_SUCCESS;
        }

        // Emit event only after all filters pass (include path payload for local detection).
        EDR_REGISTRY_TELEMETRY tel;
        RtlZeroMemory(&tel, sizeof(tel));
        tel.Source = 4; /* registry */
        tel.Action = (ULONG)notifyClass;
        tel.ProcessId = (ULONG64)(ULONG_PTR)PsGetCurrentProcessId();
        tel.RelatedId = 0;
        tel.CreatorProcessId = 0;
        if (RegistryPath->Length > 0 && (RegistryPath->Length & (sizeof(WCHAR) - 1)) == 0) {
            ULONG maxChars = sizeof(tel.RegistryPath) / sizeof(WCHAR);
            ULONG nChars = RegistryPath->Length / sizeof(WCHAR);
            if (nChars > maxChars) {
                nChars = maxChars;
            }
            RtlCopyMemory(tel.RegistryPath, RegistryPath->Buffer, nChars * sizeof(WCHAR));
            tel.RegistryPathChars = nChars;
            tel.Flags |= 1;
        }
        PushEvent(&tel, sizeof(tel));

        DbgPrint("[CHANGMEN][REG][ZH] op=%lu path=%wZ\n", (ULONG)notifyClass, RegistryPath);
        CmCallbackReleaseKeyObjectIDEx(RegistryPath);
        return STATUS_SUCCESS;
    }

    return STATUS_SUCCESS;

};

NTSTATUS RegisterRegistryCallbacks(
	_In_ PVOID DriverObject
){

	UNICODE_STRING altitude;
	RtlInitUnicodeString(&altitude, DRIVER_ALTITUDE);

	return CmRegisterCallbackEx(
		EdrRegistryNotifyCallback,
		&altitude,
		DriverObject,
		NULL,
		&REGISTRY_CALLBACK_COOKIE,
		NULL
	);

}

NTSTATUS UnregisterRegistryCallbacks() {

	return CmUnRegisterCallback(REGISTRY_CALLBACK_COOKIE);

}