# CHANGMEN 能力测试目录

这个目录用于集中存放本地检测能力验证脚本和样本。

## 当前内容

- `Start-Hollow.ps1`：进程空心化测试脚本（用于验证 VAD 相关检测）。
- `Test-DirectSyscall-Min.ps1`：最小 direct syscall 触发脚本（用于验证 `RIP 不在 ntdll` 告警）。
- `DirectSyscallNtWrite_Test.c`：C 版本最小 direct syscall 测试程序（可自行编译）。
- `DirectSyscallNtProtect_Test.c`：C 版本 NtProtectVirtualMemory direct syscall 测试程序。
- `DirectSyscallNtAlloc_Test.c`：C 版本 NtAllocateVirtualMemory(RWX) direct syscall 测试程序。
- `DirectSyscallNtRead_Test.c`：C 版本 NtReadVirtualMemory direct syscall 测试程序（lsass 读原语）。
- `DirectSyscallNtQueueApc_Test.c`：C 版本 NtQueueApcThread direct syscall 测试程序。
- `DirectSyscallNtSetContext_Test.c`：C 版本 NtSetContextThread direct syscall 测试程序。
- `DirectSyscallRemoteThreadPrimitives_Test.c`：双进程（挂起目标）远程线程 APC/SetContext direct syscall 组合测试。

## 建议测试流程

1. 启动 Agent（TUI）：

```powershell
ChangmenAgent.exe --local-only --tui
```

2. 新开一个 PowerShell，加载并运行空心化脚本：

```powershell
. .\Start-Hollow.ps1
Start-Hollow -Sponsor "C:\Windows\System32\notepad.exe" -Hollow "C:\Users\20174\Desktop\mimikatz.exe" -Verbose
```
ChangmenAgent.exe --local-only --tui
powershell -ExecutionPolicy Bypass -Command ". .\Start-Hollow.ps1; Start-Hollow -Sponsor C:\Windows\System32\notepad.exe -Hollow C:\Users\20174\Desktop\mimikatz.exe"

3. 在 TUI 中确认出现以下类型告警之一或多条：

- `VAD/PEB image base mismatch (hollowing/tampering)`（reasonCode=6）
- `VAD tree image base mismatch (hollowing/tampering)`（reasonCode=7）

## 备注

- 后续你可以把其他测试脚本（例如 direct syscall、远线程注入链路）也统一放在这个目录下。

## Direct Syscall 最小触发（新增）

1. 保证驱动和 Agent 已先启动，再新开一个 PowerShell（让新进程走到 `SyscallTraceOnProcessCreate`）。
2. 执行脚本：

```powershell
powershell -ExecutionPolicy Bypass -File .\Test-DirectSyscall-Min.ps1
```

3. 观察 TUI 告警，目标规则：

- `Direct syscall source anomaly (RIP out of ntdll)`

## C 版本 direct syscall（新增）

在 x64 Native Tools Command Prompt for VS 中执行：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallNtWrite_Test.c
DirectSyscallNtWrite_Test.exe
```

补充：验证 `NtProtectVirtualMemory (0x50)` 路径：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallNtProtect_Test.c
DirectSyscallNtProtect_Test.exe
```

补充：验证 `NtAllocateVirtualMemory` RWX 路径：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallNtAlloc_Test.c
DirectSyscallNtAlloc_Test.exe
```

补充：验证 `NtReadVirtualMemory`（lsass 读原语）：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallNtRead_Test.c
DirectSyscallNtRead_Test.exe
```

补充：验证 `NtQueueApcThread` 路径：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallNtQueueApc_Test.c
DirectSyscallNtQueueApc_Test.exe
```

补充：验证 `NtSetContextThread` 路径：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallNtSetContext_Test.c
DirectSyscallNtSetContext_Test.exe
```

补充：验证“远程线程 APC + SetContext”组合路径：

```bat
cl /nologo /W3 /O2 /EHsc DirectSyscallRemoteThreadPrimitives_Test.c
DirectSyscallRemoteThreadPrimitives_Test.exe
```

成功判定标准（Write/Protect 两个样本通用）：

- 样本控制台输出 `self pid`
- TUI/`changmen_findings.jsonl` 中出现同一个 `pid`
- 至少命中以下规则之一：
  - `Direct syscall source anomaly (RIP out of ntdll)`
  - `Executable writable memory allocation via syscall`
  - `Executable protection transition via syscall`
  - `APC queue syscall primitive (NtQueueApcThread/Ex)`
  - `Thread context tampering syscall (NtSetContextThread)`
  - （组合样本）看到同一轮中出现 APC 与 SetContext 两类告警
  - `Syscall stack return anomaly (possible stack spoofing)`（如命中则说明栈返回地址异常链触发）
  - `RET-gadget syscall origin anomaly (CET/stack evasion hint)`（如命中则说明 RET gadget 来源异常触发）
