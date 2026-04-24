#include "DriverMeta.h"
#include "DriverHeader.h"
#include "EdrEvents.h"
#include "EventBuffer.h"

#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif
#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT 0x0010
#endif
#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME 0x0002
#endif

UNICODE_STRING altitude;
PVOID OBJECT_CALLBACK_HANDLE = NULL;
OB_CALLBACK_REGISTRATION OBJECT_CALLBACK_REGISTRATION;
OB_OPERATION_REGISTRATION OBJECT_OPERATION_REGISTRATIONS[2];

static BOOLEAN IsTargetLsass(_In_ PEPROCESS targetProcess) {
    if (targetProcess == NULL) {
        return FALSE;
    }
    PUNICODE_STRING imagePath = NULL;
    NTSTATUS status = SeLocateProcessImageName(targetProcess, &imagePath);
    if (!NT_SUCCESS(status) || imagePath == NULL || imagePath->Buffer == NULL) {
        return FALSE;
    }
    UNICODE_STRING pat;
    RtlInitUnicodeString(&pat, L"*\\lsass.exe");
    BOOLEAN isLsass = FsRtlIsNameInExpression(&pat, imagePath, TRUE, NULL) ? TRUE : FALSE;
    ExFreePool(imagePath);
    return isLsass;
}

OB_PREOP_CALLBACK_STATUS PreOperationCallback(
    _In_ PVOID RegContext,
    _In_ POB_PRE_OPERATION_INFORMATION OpInfo
){
    EDR_OBJECT_TELEMETRY tel;
    ACCESS_MASK desiredAccess = 0;
    ACCESS_MASK originalAccess = 0;
    ULONG flags = 0;

    UNREFERENCED_PARAMETER(RegContext);
    
    if (OpInfo == NULL) {
        DbgPrint("[CHANGMEN][OBJ][ZH] pre-op: OpInfo is NULL\n");
        return OB_PREOP_SUCCESS;
    }

    const BOOLEAN isProcessObject = (OpInfo->ObjectType == *PsProcessType);
    const BOOLEAN isThreadObject = (OpInfo->ObjectType == *PsThreadType);
    if (!isProcessObject && !isThreadObject) {
        return OB_PREOP_SUCCESS;
    }

    RtlZeroMemory(&tel, sizeof(tel));
    tel.Source = 5; /* object */
    tel.Action = (ULONG)OpInfo->Operation;
    tel.ProcessId = (ULONG64)(ULONG_PTR)PsGetCurrentProcessId();
    tel.RelatedId = 0;
    tel.CreatorProcessId = 0;
    tel.ObjectType = isProcessObject ? 1 : 2; /* process / thread */

    switch (OpInfo->Operation) {
    case OB_OPERATION_HANDLE_CREATE:
        desiredAccess = OpInfo->Parameters->CreateHandleInformation.DesiredAccess;
        originalAccess = OpInfo->Parameters->CreateHandleInformation.OriginalDesiredAccess;
        break;
    case OB_OPERATION_HANDLE_DUPLICATE:
        desiredAccess = OpInfo->Parameters->DuplicateHandleInformation.DesiredAccess;
        originalAccess = OpInfo->Parameters->DuplicateHandleInformation.OriginalDesiredAccess;
        break;
    default:
        break;
    }

    if (OpInfo->Object && isProcessObject) {
        PEPROCESS targetProcess = (PEPROCESS)OpInfo->Object;
        HANDLE targetProcessId = PsGetProcessId(targetProcess);
        tel.RelatedId = (ULONG64)(ULONG_PTR)targetProcessId;
        if (IsTargetLsass(targetProcess)) {
            flags |= 0x20; /* target is lsass */
        }
    } else if (OpInfo->Object && isThreadObject) {
        PETHREAD targetThread = (PETHREAD)OpInfo->Object;
        PEPROCESS targetProcess = IoThreadToProcess(targetThread);
        if (targetProcess) {
            tel.RelatedId = (ULONG64)(ULONG_PTR)PsGetProcessId(targetProcess);
        }
    }

    if (tel.RelatedId != 0 && tel.RelatedId != tel.ProcessId) {
        flags |= 0x1; /* remote */
    }
    if (isProcessObject) {
        if ((desiredAccess & PROCESS_VM_WRITE) != 0) {
            flags |= 0x2;
        }
        if ((desiredAccess & PROCESS_VM_OPERATION) != 0) {
            flags |= 0x4;
        }
        if ((desiredAccess & PROCESS_CREATE_THREAD) != 0) {
            flags |= 0x8;
        }
        if ((desiredAccess & PROCESS_VM_READ) != 0) {
            flags |= 0x10;
        }
    } else if (isThreadObject) {
        if ((desiredAccess & THREAD_SET_CONTEXT) != 0) {
            flags |= 0x40;
        }
        if ((desiredAccess & THREAD_SUSPEND_RESUME) != 0) {
            flags |= 0x80;
        }
    }
    const BOOLEAN injectLike = isProcessObject && ((flags & 0x1) != 0) && ((flags & 0x2) != 0) && ((flags & 0x4) != 0);
    const BOOLEAN credDumpLike = isProcessObject && ((flags & 0x1) != 0) && ((flags & 0x10) != 0) && ((flags & 0x20) != 0);
    const BOOLEAN threadHijackLike = isThreadObject && ((flags & 0x1) != 0) && ((flags & 0x40) != 0);
    tel.Flags = flags;
    tel.DesiredAccess = desiredAccess;
    tel.OriginalDesiredAccess = originalAccess;

    if (!injectLike && !credDumpLike && !threadHijackLike) {
        return OB_PREOP_SUCCESS;
    }

    PushEvent(&tel, sizeof(tel));
    return OB_PREOP_SUCCESS;

}

NTSTATUS RegisterObjectCallbacks() {

    RtlInitUnicodeString(&altitude, DRIVER_ALTITUDE);

    OBJECT_OPERATION_REGISTRATIONS[0].ObjectType = PsProcessType;
    OBJECT_OPERATION_REGISTRATIONS[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    OBJECT_OPERATION_REGISTRATIONS[0].PreOperation = PreOperationCallback;
    OBJECT_OPERATION_REGISTRATIONS[0].PostOperation = NULL;
    OBJECT_OPERATION_REGISTRATIONS[1].ObjectType = PsThreadType;
    OBJECT_OPERATION_REGISTRATIONS[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    OBJECT_OPERATION_REGISTRATIONS[1].PreOperation = PreOperationCallback;
    OBJECT_OPERATION_REGISTRATIONS[1].PostOperation = NULL;

    OBJECT_CALLBACK_REGISTRATION.Version = OB_FLT_REGISTRATION_VERSION;
    OBJECT_CALLBACK_REGISTRATION.OperationRegistrationCount = 2;
    OBJECT_CALLBACK_REGISTRATION.Altitude = altitude;
    OBJECT_CALLBACK_REGISTRATION.RegistrationContext = NULL;
    OBJECT_CALLBACK_REGISTRATION.OperationRegistration = OBJECT_OPERATION_REGISTRATIONS;

    return  ObRegisterCallbacks(&OBJECT_CALLBACK_REGISTRATION, &OBJECT_CALLBACK_HANDLE);

}

VOID UnregisterObjectCallbacks() {

    if (OBJECT_CALLBACK_HANDLE) {
        ObUnRegisterCallbacks(OBJECT_CALLBACK_HANDLE);
        OBJECT_CALLBACK_HANDLE = NULL;
        DbgPrint("[CHANGMEN][INFO][ZH] object callback unregistered\n");
    }

}