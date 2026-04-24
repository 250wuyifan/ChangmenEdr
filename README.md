# CHANGMEN（Windows EDR）1.0

**CHANGMEN** 是一套 Windows 端点检测与响应（EDR）原型：内核驱动采集遥测，**ChangmenAgent** 在用户态读取事件、做本地检测，并可将 JSON 事件上报到你**自建**的 HTTP 服务。本仓库**不包含**现成云端工程；本地告警默认写入 **JSONL** 文件，便于审计与对接 SIEM。

> 免责声明：本项目面向研究/原型验证。内核组件存在风险，请仅在测试环境（虚拟机）使用并自行承担后果。

**适用环境（当前验证）**

- **系统**：Windows 10 **22H2 x64**

- **编译器/IDE**：Visual Studio **2022**

- **驱动开发**：Windows Driver Kit（WDK，建议与 VS2022 配套安装）

  ![e37d2d3cbe79532f28b1881b211116c0](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/e37d2d3cbe79532f28b1881b211116c0.png)

**能力概览**

- **本地检测（L1）**：规则、行为链评分、可解释策略（`local_policy.json`）
- **遥测**：进程 / 线程 / 镜像 / 注册表 / 对象 / VAD / syscall 等（取决于驱动与加载组件）；可选 **Minifilter** 文件事件、**WFP** 流事件
- **交付形态**：控制台或服务运行 Agent；`changmen_findings.jsonl` + 策略文件即可闭环

---

## 1. 仓库结构

| 路径 | 说明 |
|------|------|
| `ChangmenEDR.sln` | 主解决方案：驱动、Agent、Filter、Wfp |
| `ChangmenDriver/` | KMDF 内核驱动（EDR 主通道） |
| `ChangmenAgent/` | 用户态 Agent（`DeviceIoControl`、本地检测、可选 HTTP） |
| `ChangmenFilter/` | Minifilter；与 Agent 通过 `\\ChangmenFilterPort` 通信（**安装与虚拟机步骤见该目录下 `README.md`**） |
| `ChangmenWfp/` | WFP / callout 相关源码 |
| `ChangmenCommon/` | 共享头文件与协议常量 |
| `changmenQtSuite/` | 独立 Qt 工程，**不在** `ChangmenEDR.sln` 中 |
| `packages/` | NuGet 依赖（驱动工程会引用），勿随意删除 |
| `tools/` | 辅助脚本与策略示例（如 `local_policy.example.json`、`generate_offsets_win10.py`） |
| `testing/` | 小型实验与样本 |
| `bin/`、`obj/`、`x64/` | 编译输出；可删除后重新生成 |

根目录还有 `vcpkg.json`：若你在本机使用 **vcpkg 清单模式**，可按 Visual Studio / MSBuild 的 vcpkg 集成说明启用；**不启用清单时**可能出现 “manifest was disabled” 之类提示，一般不影响当前解决方案内已配置好的工程链接。

---

## 0. 开源与许可证

- **License**：Apache-2.0（见 `LICENSE`）
- **安全问题**：见 `SECURITY.md`
- **贡献**：见 `CONTRIBUTING.md`
- **版本记录**：见 `CHANGELOG.md`

## 2. 编译要求

1. **Visual Studio 2022**（工作负载：**使用 C++ 的桌面开发**）
2. **Windows Driver Kit (WDK)**（编译 `ChangmenDriver` / `ChangmenFilter` / `ChangmenWfp` 需要）
3. 打开 `ChangmenEDR.sln`，配置选 **x64**，**Release** 或 **Debug**

**Agent 默认输出路径**（以 `ChangmenAgent.vcxproj` 为准）：

- `bin\x64\Release\ChangmenAgent.exe`
- `bin\x64\Debug\ChangmenAgent.exe`

## 3. 运行前准备（务必先做）

### 3.1 测试机建议（强烈建议虚拟机）

- **管理员权限**：安装/启动驱动与筛选器需要管理员命令行。
- **测试签名模式**：未做正式签名的驱动在默认系统策略下可能无法加载。

```bat
bcdedit /set testsigning on
shutdown /r /t 0
```

### 3.2 必选组件与可选组件

- **必选：`ChangmenDriver`（EDR 主驱动）**
- **可选：`ChangmenFilter`（Minifilter 文件遥测）**
- **可选：`ChangmenWfp`（WFP 流遥测/阻断）**

未加载驱动时，Agent 会在打开设备失败处报错并退出，属预期现象。

---

## 4.驱动加载

编译好了之后，找到驱动，直接可以复制到测试机，回调驱动和WFP驱动直接就是正常加载驱动即可。

文件过滤驱动麻烦一点。

```cmd
cd /d C:\Test\ChangmenFilter
fltmc unload ChangmenFilter
fltmc unload Filter
pnputil /add-driver ChangmenFilter.inf /install
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances" /v DefaultInstance /t REG_SZ /d "ChangmenFilter Instance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances\ChangmenFilter Instance" /v Altitude /t REG_SZ /d "369100" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances\ChangmenFilter Instance" /v Flags /t REG_DWORD /d 0 /f
fltmc load ChangmenFilter
fltmc filters
```

## ![2cc91dc4025c8982945f62289ce704a5](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/2cc91dc4025c8982945f62289ce704a5.png)

## 5.功能介绍

主界面就是一个简单展示，有告警就会显示感叹号，没有就是安全。

有一个状态显示，就是看我们的驱动监控能力是否正常，是否正常加载启用。

![686a780a8483c9abc48cc5b5d53d6f62](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/686a780a8483c9abc48cc5b5d53d6f62.png)

这个就是启动我们的agent，这个下一个版本，可能做一个驱动保护agent的操作。

![0edabe804d983584a24d3d6d4a6cbf8c](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/0edabe804d983584a24d3d6d4a6cbf8c.png)

告警展示，做了聚合，高误报率下一版本仍需解决。

![efd28976aed2ba102b1968e2108eacec](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/efd28976aed2ba102b1968e2108eacec.png)

做了进程管理和结束进程的操作，使用的驱动层面终止进程。

![9b1a2af76a2031f65d77eca1e14abd90](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/9b1a2af76a2031f65d77eca1e14abd90.png)

使用WFP可以网络监控，并且做阻断，这个维护一个威胁情报比较有用。

![7eda09d3738575cab7c3d043517d6c38](https://cdn.jsdelivr.net/gh/250wuyifan/WaiLian250/img/7eda09d3738575cab7c3d043517d6c38.png)

## 6.检测能力与覆盖面（EDR 1.0）

本项目当前的“检测”主要是 **本地规则 + 行为链相关性（chain）**。输出以告警 JSONL 为主（`changmen_findings.jsonl`），并带可解释的 `context.decision`（策略允许/抑制/降噪/升权）。

### 1) 进程与可疑执行（Execution / Defense Evasion）

- **PPID/创建链异常**：例如 `PPID mismatch (possible spoof)`（启发式）
- **可疑落地与启动位置**：例如
  - `Process image path under user/system Temp (staging heuristic)`
  - `PowerShell image path under a Temp directory`
- **可疑命令行（LOLBin/编码倾向）**：例如 `Suspicious process command line (LOLBin/encoded)`

### 2) 注入与跨进程操作原语（Injection / Credential Access）

依赖对象回调/系统调用等信号，对常见“注入链路原语”给出告警或参与行为链加权，例如：

- **跨进程句柄/权限倾向**（VM_WRITE、CREATE_THREAD、THREAD_SET_CONTEXT 等）
- **远程线程**：`Remote thread create (cross-process) heuristic`
- **写入远程进程内存**：`Remote process VM write primitive (NtWriteVirtualMemory risk)`、`Large remote memory write syscall primitive`
- **APC 注入**：`APC queue syscall primitive (NtQueueApcThread/Ex)`
- **改线程上下文**：`Thread context tampering syscall (NtSetContextThread)`
- **疑似凭据读取**（启发式）：`Potential credential read via NtReadVirtualMemory`

### 3) Hollowing/映像篡改（VAD / Image Integrity）

通过 VAD/PEB/映像路径一致性信号识别典型 hollowing/tampering 线索，例如：

- `VAD/PEB image base mismatch (hollowing/tampering)`
- `VAD tree image base mismatch (hollowing/tampering)`
- `VAD process base missing (hollowing hint)`
- `VAD ntdll mapping anomaly`（`ntdll` 非 System32 映射等异常）

并支持多信号关联抬升为高置信告警：

- `Correlated hollowing chain (process+behavior+VAD)`（当行为原语 + VAD 不一致在时间窗内共同出现）

### 4) Direct Syscall / 规避对抗线索（Evasion）

- **syscall 源异常**：`Direct syscall source anomaly (RIP out of ntdll)`
- **内存执行相关 syscall**：
  - `Executable writable memory allocation via syscall`
  - `Executable protection transition via syscall`
- **栈/返回地址异常（规避线索）**：
  - `Syscall stack return anomaly (possible stack spoofing)`
  - `RET-gadget syscall origin anomaly (CET/stack evasion hint)`

### 5) DLL 劫持/旁加载线索（Persistence / Privilege Escalation）

- `DLL loaded from user-writable path (possible sideload/injection)`
- `Potential DLL hijack (path/name/signature correlation)`

### 6) 可选遥测（用于扩展检测面）

- **Minifilter 文件事件**：可用于落地/投递、可疑写入、勒索行为线索等（依赖 `ChangmenFilter` 组件；安装见 `ChangmenFilter/README.md`）
- **WFP 流事件与阻断**：可用于网络侧画像与阻断控制（当前仓库未提供可直接安装的 `ChangmenWfp.inf`；见 `ChangmenWfp/README.md`）

### 重要边界（请对外如实描述）

- 这是 **EDR 1.0 原型**：规则以启发式与相关性为主，并非“全量 ATT&CK 覆盖”。
- 误报/漏报与系统差异强相关：建议通过 `local_policy.json` 做环境化收敛（按签名、发布者、路径、命令行等抑制/降噪）。

