#include "DeviceHandler.h"
#include "EventBuffer.h"

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE (0x0001)
#endif

static NTSTATUS TerminateProcessByPid(_In_ ULONG64 pid) {
    if (pid == 0 || pid == 4) { // Idle/System
        return STATUS_ACCESS_DENIED;
    }
    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    HANDLE hProcess = NULL;
    status = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL, PROCESS_TERMINATE, *PsProcessType, KernelMode,
                                   &hProcess);
    if (NT_SUCCESS(status)) {
        status = ZwTerminateProcess(hProcess, STATUS_SUCCESS);
        ZwClose(hProcess);
    }
    ObDereferenceObject(process);
    return status;
}

NTSTATUS DriverCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject, 
    _In_ PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DriverDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR information = 0;
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG outputLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID systemBuffer = Irp->AssociatedIrp.SystemBuffer;

    switch (ioctlCode) {
    case IOCTL_EDR_PING:
        if (outputLength < sizeof(EDR_PING_RESPONSE) || systemBuffer == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        {
            EDR_STATISTICS stats = { 0 };
            PEDR_PING_RESPONSE response = (PEDR_PING_RESPONSE)systemBuffer;

            GetEventStatistics(&stats);
            response->Signature = 'CMEN';
            response->Version = 1;
            response->QueueDepth = stats.QueueDepth;
            information = sizeof(EDR_PING_RESPONSE);
            status = STATUS_SUCCESS;
        }
        break;

    case IOCTL_EDR_GET_STATS:
        if (outputLength < sizeof(EDR_STATISTICS) || systemBuffer == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        GetEventStatistics((PEDR_STATISTICS)systemBuffer);
        information = sizeof(EDR_STATISTICS);
        status = STATUS_SUCCESS;
        break;

    case IOCTL_EDR_READ_EVENTS:
        if (outputLength == 0 || systemBuffer == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        information = DrainEvents(systemBuffer, outputLength);
        status = STATUS_SUCCESS;
        break;

    case IOCTL_EDR_TERMINATE_PROCESS:
        if (outputLength < sizeof(EDR_TERMINATE_PROCESS_RESPONSE) || systemBuffer == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (irpSp->Parameters.DeviceIoControl.InputBufferLength < sizeof(EDR_TERMINATE_PROCESS_REQUEST) ||
            systemBuffer == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        {
            PEDR_TERMINATE_PROCESS_REQUEST req = (PEDR_TERMINATE_PROCESS_REQUEST)systemBuffer;
            PEDR_TERMINATE_PROCESS_RESPONSE resp = (PEDR_TERMINATE_PROCESS_RESPONSE)systemBuffer;
            ULONG64 pid = req->ProcessId;
            ULONG ver = req->Version;
            ULONG flags = req->Flags;

            RtlZeroMemory(resp, sizeof(*resp));
            resp->Version = 1;
            resp->ProcessId = pid;

            if (ver != 1 || flags != 0 || pid == 0) {
                resp->NtStatus = STATUS_INVALID_PARAMETER;
                status = STATUS_SUCCESS;
            } else {
                resp->NtStatus = TerminateProcessByPid(pid);
                status = STATUS_SUCCESS;
            }
            information = sizeof(EDR_TERMINATE_PROCESS_RESPONSE);
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}