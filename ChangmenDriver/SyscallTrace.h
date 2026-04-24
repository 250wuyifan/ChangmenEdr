#ifndef CHANGMEN_SYSCALL_TRACE_H
#define CHANGMEN_SYSCALL_TRACE_H

#include "DriverHeader.h"

NTSTATUS InitSyscallTrace();
VOID UninitSyscallTrace();
VOID SyscallTraceOnProcessCreate(_In_ HANDLE ProcessId);
VOID SyscallTraceOnThreadCreate(_In_opt_ PETHREAD Thread);
VOID SyscallTraceOnThreadExit(_In_opt_ PETHREAD Thread);

#endif
