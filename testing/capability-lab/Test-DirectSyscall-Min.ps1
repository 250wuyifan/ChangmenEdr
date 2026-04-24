<#
.SYNOPSIS
  最小化 direct syscall 触发脚本（用于验证 CHANGMEN 的 syscall 来源检测）。

.DESCRIPTION
  该脚本会：
  1) 从 ntdll!NtWriteVirtualMemory 解析 syscall ID；
  2) 在匿名可执行内存中构造 syscall stub；
  3) 直接执行该 stub 调用 NtWriteVirtualMemory（自写入当前进程内存）。

  由于执行入口 RIP 来自匿名内存，而不是 ntdll 映像，
  期望触发规则：Direct syscall source anomaly (RIP out of ntdll)。

  注意：当前驱动代码只监听 syscall ID 0x3A / 0x50（Win10 x64 常见）。
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Native {
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetModuleHandleA(string lpModuleName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAlloc(
        IntPtr lpAddress,
        UIntPtr dwSize,
        uint flAllocationType,
        uint flProtect);
}

[UnmanagedFunctionPointer(CallingConvention.StdCall)]
public delegate UInt32 NtWriteVirtualMemoryDelegate(
    IntPtr ProcessHandle,
    IntPtr BaseAddress,
    IntPtr Buffer,
    UIntPtr NumberOfBytesToWrite,
    out UIntPtr NumberOfBytesWritten
);
"@

function Get-SyscallIdFromNtdll {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FunctionName
    )

    $ntdll = [Native]::GetModuleHandleA("ntdll.dll")
    if ($ntdll -eq [IntPtr]::Zero) {
        throw "GetModuleHandleA(ntdll.dll) 失败"
    }

    $proc = [Native]::GetProcAddress($ntdll, $FunctionName)
    if ($proc -eq [IntPtr]::Zero) {
        throw "GetProcAddress($FunctionName) 失败"
    }

    # 典型 x64 ntdll stub:
    # 4C 8B D1             mov r10, rcx
    # B8 xx xx xx xx       mov eax, syscall_id
    # 0F 05                syscall
    # C3                   ret
    $b0 = [System.Runtime.InteropServices.Marshal]::ReadByte($proc, 0)
    $b1 = [System.Runtime.InteropServices.Marshal]::ReadByte($proc, 1)
    $b2 = [System.Runtime.InteropServices.Marshal]::ReadByte($proc, 2)
    $b3 = [System.Runtime.InteropServices.Marshal]::ReadByte($proc, 3)
    if ($b0 -ne 0x4C -or $b1 -ne 0x8B -or $b2 -ne 0xD1 -or $b3 -ne 0xB8) {
        throw "Nt stub 头不匹配，无法安全解析 syscall ID。"
    }

    $id = [System.Runtime.InteropServices.Marshal]::ReadInt32($proc, 4)
    return $id
}

Write-Host "[*] 准备 direct syscall 最小触发测试..."
$syscallId = Get-SyscallIdFromNtdll -FunctionName "NtWriteVirtualMemory"
Write-Host ("[+] NtWriteVirtualMemory syscall id = 0x{0:X}" -f $syscallId)

if ($syscallId -ne 0x3A) {
    Write-Warning "当前驱动仅硬编码监听 0x3A/0x50。你的 NtWriteVirtualMemory 不是 0x3A，可能不会出告警。"
}

# 构造匿名内存 syscall stub: mov r10,rcx; mov eax,id; syscall; ret
$stub = New-Object byte[] 11
$stub[0] = 0x4C
$stub[1] = 0x8B
$stub[2] = 0xD1
$stub[3] = 0xB8
$idBytes = [BitConverter]::GetBytes([int]$syscallId)
[Array]::Copy($idBytes, 0, $stub, 4, 4)
$stub[8] = 0x0F
$stub[9] = 0x05
$stub[10] = 0xC3

$MEM_COMMIT_RESERVE = 0x3000
$PAGE_EXECUTE_READWRITE = 0x40
$stubPtr = [Native]::VirtualAlloc([IntPtr]::Zero, [UIntPtr]11, $MEM_COMMIT_RESERVE, $PAGE_EXECUTE_READWRITE)
if ($stubPtr -eq [IntPtr]::Zero) {
    throw "VirtualAlloc(stub) 失败"
}
[System.Runtime.InteropServices.Marshal]::Copy($stub, 0, $stubPtr, $stub.Length)

$delegateType = [NtWriteVirtualMemoryDelegate]
$directNtWrite = [System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($stubPtr, $delegateType)

# 目标缓冲区（当前进程内存）
$target = [System.Runtime.InteropServices.Marshal]::AllocHGlobal(8)
[System.Runtime.InteropServices.Marshal]::WriteInt64($target, 0x1122334455667788L)

$srcBytes = [byte[]](0x41, 0x41, 0x41, 0x41)
$src = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($srcBytes.Length)
[System.Runtime.InteropServices.Marshal]::Copy($srcBytes, 0, $src, $srcBytes.Length)

$bytesWritten = [UIntPtr]::Zero
$status = $directNtWrite.Invoke([IntPtr](-1), $target, $src, [UIntPtr]($srcBytes.Length), [ref]$bytesWritten)

Write-Host ("[+] direct syscall status=0x{0:X8}, bytesWritten={1}" -f $status, $bytesWritten)
if ($status -eq 0) {
    Write-Host "[+] 触发调用成功。请回到 CHANGMEN TUI 观察 direct syscall 告警。"
} else {
    Write-Warning "调用返回非 0 状态，可能未成功触发。"
}
