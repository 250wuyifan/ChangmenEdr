#ifndef DEVICE_HANDLER_H
#define DEVICE_HANDLER_H

#include "DriverHeader.h"
#include "EdrEvents.h"

NTSTATUS DriverCreateClose(
	_In_ PDEVICE_OBJECT DeviceObject,
	_In_ PIRP Irp
);

NTSTATUS DriverDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp
);

#endif