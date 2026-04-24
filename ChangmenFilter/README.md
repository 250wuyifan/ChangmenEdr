# ChangmenFilter 使用说明（虚拟机测试）

本文档对应原独立仓库 `Filter` 的中文说明，已按 **Changmen** 工程与文件名更新，覆盖：

- 与旧名的对照
- 宿主机编译
- 拷贝到虚拟机
- 安装与加载（推荐脚本 + 手工命令）
- DbgView 查看日志
- 与 **ChangmenAgent** 的通信口
- 常见问题排查
- 卸载清理

---

## 0. 旧工程对照（你改了哪些名字）

| 原来（独立 Filter 仓库） | 现在（本仓库） |
|---------------------------|----------------|
| `Filter.sln` / 工程名 `Filter` | 打开仓库根目录 **`ChangmenEDR.sln`**，工程 **`ChangmenFilter`** |
| `Filter.sys` | **`ChangmenFilter.sys`** |
| `Filter.inf` | **`ChangmenFilter.inf`** |
| 服务名 / `fltmc load` 名 `Filter` | **`ChangmenFilter`**（与 INF 中 `ServiceName` 一致） |
| 默认实例名等 | **`ChangmenFilter Instance`**，高度 **369100**（与 INF 一致） |
| 仅 DbgView 内核日志 | 另可通过 **`\\ChangmenFilterPort`** 把文件事件送给用户态 Agent（见下） |

加载驱动时请记住：**所有命令里的名字已从 `Filter` 换成 `ChangmenFilter`，文件也必须是 `ChangmenFilter.sys` + `ChangmenFilter.inf`。**

---

## 1. 环境准备

### 1.1 宿主机

- Visual Studio + **WDK**（可编译 Minifilter 内核驱动）
- 打开 **`ChangmenEDR.sln`**，选中工程 **ChangmenFilter**

### 1.2 虚拟机

- 管理员权限命令行
- 建议开启测试签名模式：

```bat
bcdedit /set testsigning on
shutdown /r /t 0
```

重启后继续下面步骤。

---

## 2. 编译驱动

在宿主机 Visual Studio 中：

1. 打开 **`ChangmenEDR.sln`**
2. 选择 **`Release | x64`**（或 `Debug | x64` 联调）
3. 在解决方案资源管理器中右键 **ChangmenFilter** → **生成**（或 **重新生成**）

成功后产物通常在工程目录下（以 x64 为例）：

- **`ChangmenFilter\x64\Release\ChangmenFilter.sys`**
- **`ChangmenFilter\x64\Release\ChangmenFilter.inf`**

（若你使用 `Debug` 配置，则路径中为 **`Debug`**。）

---

## 3. 拷贝到虚拟机

把以下文件放到虚拟机**同一目录**（示例：`C:\Test\ChangmenFilter`）：

- **`ChangmenFilter.sys`**
- **`ChangmenFilter.inf`**
- 本目录下的 **`install.cmd`**
- 本目录下的 **`uninstall.cmd`**

**注意：** `install.cmd` 从**脚本所在目录**读取 `ChangmenFilter.inf`；**`pnputil` 需要同目录下的 `ChangmenFilter.sys`** 作为驱动包的一部分参与安装（与你在旧 **`Filter`** 仓库里 **不写 `copy`、只靠 `pnputil /install`** 的行为一致：由 INF 把 `.sys` 部署到 `%SystemRoot%\System32\drivers\`）。

---

## 4. 安装并加载驱动（虚拟机）

### 4.1 推荐：一键脚本（管理员 CMD）

```bat
cd /d C:\Test\ChangmenFilter
install.cmd
```

脚本会依次：`fltmc unload ChangmenFilter`（忽略未加载）→ **`pnputil /add-driver ChangmenFilter.inf /install`** → **三条 `reg add` 写到 `HKLM\...\Services\ChangmenFilter\Instances\`**（与你旧 **`Filter`** 里 **`Services\Filter\Instances`** 完全同一套，只是改名）→ **`fltmc load ChangmenFilter`**。不写多余 `copy`。

### 4.2 成功标志

```bat
fltmc filters
```

输出中应出现 **`ChangmenFilter`**。

### 4.3 手工安装（与你旧 Filter 命令一一对应，只改名）

你在 **`C:\Test\Filter`** 里就是这样做的；这里只把 **`Filter` → `ChangmenFilter`**、**`Filter Instance` → `ChangmenFilter Instance`**：

```bat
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

**说明：** 源码里的 **`ChangmenFilter.inf`** 仍带 **`Parameters\Instances`**，只为 **WDK stampinf 通过（error 1323）**；**你机器上能 `fltmc load` 的那套，仍然是上面三条 `...\Services\ChangmenFilter\Instances\...`**，和以前 Filter 一样。**`install.cmd`** 已在 `pnputil` 之后自动执行这三条。

**从旧 Filter 换到 ChangmenFilter：** 两者默认高度都是 **369100**，**不能同时加载**。若 **`fltmc load ChangmenFilter`** 报 **`0x801f0011`（此高度已有实例）**，先执行 **`fltmc unload Filter`**，再 **`fltmc load ChangmenFilter`**。上面脚本里已加上 **`fltmc unload Filter`**；**`install.cmd`** 也会在开头尝试卸载两者。

**不要**再使用旧名 `Filter` 或旧文件 `Filter.sys` / `Filter.inf`，否则服务名、注册表项与 `fltmc` 列名都会对不上。

### 4.4 开发时反复替换 `ChangmenFilter.sys`（可选）

`pnputil` 安装后的 **`%SystemRoot%\System32\drivers\ChangmenFilter.sys`** 往往归 **TrustedInstaller** 所有；此时即使用**管理员** CMD 去 **`copy /y` 覆盖**，也可能出现 **「拒绝访问」**——这不是你没提权，而是 **不能随意覆盖系统已安装的驱动文件**。

做法任选其一：

- **改 INF 里的 `DriverVer` 后重新 `pnputil /install`**；或  
- **`fltmc unload`** 后，用 **`pnputil /delete-driver …`** 卸掉旧 OEM 包再装；或  
- 确需原地覆盖时，先对目标文件 **`takeown` / `icacls`**（仅建议在测试虚拟机、自己清楚风险时使用）。

---

## 5. 与 ChangmenAgent（用户态）

- 驱动通过 **`FltCreateCommunicationPort`** 暴露端口名 **`\\ChangmenFilterPort`**（头文件见仓库 **`ChangmenCommon\ChangmenFilterEdrEvents.h`**）。
- **ChangmenAgent** 在启用云端上报时，默认会连接该端口并把文件事件并入 EDR 上报；可用环境变量 **`CHANGMEN_ENABLE_FILTER=0`**（或 `false` / `off`）关闭。
- 若已加载 **ChangmenWfp.sys**，Agent 还会默认通过 **`\\.\MY_WFP_SYM_NAME`** 拉取网络流遥测（`sensor=wfp`）；可用 **`CHANGMEN_ENABLE_WFP_TELEMETRY=0`** 关闭。

---

## 6. 查看数据（DbgView）

### 6.1 DbgView 设置

1. 以管理员运行 DbgView  
2. 勾选 **Capture → Capture Kernel**、**Capture → Enable Verbose Kernel Output**

### 6.2 日志前缀

- 驱动框架与端口：**`[ ChangmenFilter ]`**（如加载、端口创建、Agent 连接）
- 部分文件回调里仍使用历史前缀：**`[ Filter ][CREATE]`**、**`[ Filter ][WRITE]`**、**`[ Filter ][RENAME]`**、**`[ Filter ][DELETE]`**、**`[ Filter ][CLOSE]`**（与旧仓库一致，便于沿用过滤习惯）

### 6.3 降噪与 EDR 范围

- **上报 / Agent / 云端**：`FsCreate` / `FsWrite` / `FsClose` / `FsSet` 在通过 **`ShouldExcludePath`**（空路径、PID 0/4、本 Agent 自身）后，会 **`SendFileEventToAgent`**，**不按桌面路径裁剪**。
- **DbgView 内核打印**：`ShouldLogDebugPath` **只控制 `KdPrint`**；在 **DBG 内核配置**下可对任意路径打印，**Release 默认关闭**，避免误导「只监控桌面」。

在 DbgView 里可用 Include：**`ChangmenFilter`** 或 **`[ Filter ]`**（仅当 DBG 打开时后者才多）。

---

## 7. 常见问题

### 7.0 `fltmc load ChangmenFilter` 报 `0x801f0011`（此高度已有实例）

说明：**同一高度（本驱动为 369100）上已经挂了别的 minifilter**。常见情况：测试机里还加载着旧工程 **`Filter`**（`fltmc filters` 里能看到 **Filter** 且高度 **369100**）。**同一台机子上只能留一个**，请先：

```bat
fltmc unload Filter
fltmc load ChangmenFilter
```

若不再需要旧 Filter，可再从 **`pnputil /enum-drivers`** 里删掉对应 OEM 包，避免以后误装。

### 7.1 `fltmc unload ChangmenFilter` 报 `0x801f0013`

含义：**当前本来就没有加载名为 ChangmenFilter 的筛选器**。第一次安装或未加载成功时会出现，**可以忽略**，继续后面的 `pnputil` / `install.cmd` 即可。

### 7.2 已是管理员，但 `copy` 到 `System32\drivers` 仍「拒绝访问」

常见于：**`pnputil /install` 已经成功把 `ChangmenFilter.sys` 装进了 `drivers`**，该文件归 **TrustedInstaller** 所有；你再执行 **`copy /y` 覆盖**时，**管理员也没有权直接改**（与是否管理员启动 CMD 无关）。

这与 **以前 Filter 的流程不矛盾**：你以前 **本来就没有 `copy` 这一步**；**`fltmc load` 前** 你一直有三条 **`reg`** 写到 **`Services\Filter\Instances`**。本仓库 **`install.cmd`** 已内置 **`pnputil` + 同名三条 `reg`（ChangmenFilter）+ `fltmc load`**，并去掉多余 `copy`。

若 **`fltmc load` 仍报 `0x80070002`**，先检查 **`pnputil` 是否真的把文件装进去了**（INF 与 **同目录** 的 `ChangmenFilter.sys` 是否齐全）：

```bat
dir "%SystemRoot%\System32\drivers\ChangmenFilter.sys"
```

若此处**没有文件**，再排查：是否未以管理员运行 **`pnputil`**、或 INF/路径错误。若有文件仍 load 失败，见 §7.3（实例/注册表）。

### 7.2b 非 TrustedInstaller：普通「拒绝访问」

若 **`dir` 都看不到** `ChangmenFilter.sys`，且你**从未**成功跑完 `pnputil`，则仍可能是 **未提升管理员** 或其它策略拦截；请用管理员 CMD 在 **含 INF+sys 的目录** 执行 **`install.cmd`** 或 §4.3 命令。

### 7.3 `dir` 能见到 `ChangmenFilter.sys`，但 `fltmc load` 仍报 `0x80070002`

先确认 **与你旧 Filter 相同的那条路径**（**`Services\ChangmenFilter\Instances`**）是否齐全：

```bat
reg query "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances"
```

若缺 **DefaultInstance** 或子键 **ChangmenFilter Instance**，请直接执行 §4.3 里三条 **`reg add`**（或重跑 **`install.cmd`**，其中已包含这三条）。

**`Parameters\Instances`**（INF 里为通过 stampinf 而写）与 **`Instances`**（你实际用来 **`fltmc load`** 的）是两条路径；**缺后面这条时就会像你遇到的那样：`sys` 在 `drivers` 里仍 80070002**。

若 **`Instances` 已齐仍失败**：再 **`pnputil /enum-drivers`** 清理旧 OEM 包、确认 **测试签名 / x64**、查 **`setupapi.dev.log`**。

### 7.4 DbgView 没日志

- 确认 **`fltmc filters`** 里已有 **ChangmenFilter**
- DbgView 管理员 + 已开内核捕获
- 在任意用户卷路径下新建/保存/重命名文件试一次（不限桌面）

### 7.5 Agent 收不到文件事件

- 确认 **`CHANGMEN_ENABLE_FILTER`** 未关闭  
- 确认先加载 **ChangmenFilter**，再启动 Agent（Agent 会重试连接端口）

---

## 8. 卸载驱动

虚拟机管理员 CMD：

```bat
cd /d C:\Test\ChangmenFilter
uninstall.cmd
```

脚本会 **`fltmc unload ChangmenFilter`** 并尝试删除 **`System32\drivers\ChangmenFilter.sys`**（若提示无法删除，多为 **TrustedInstaller** 权限，用下面 **`pnputil /delete-driver`** 卸包即可）。若要移除 OEM 驱动包：

```bat
pnputil /enum-drivers
pnputil /delete-driver oemXX.inf /uninstall /force
```

（将 `oemXX.inf` 换成列表里对应 **ChangmenFilter** 的一项。）

---

## 9. 建议的调试顺序

1. 宿主机重新生成 **ChangmenFilter**，确认 **`ChangmenFilter.sys` / `.inf` 时间戳最新**  
2. 覆盖拷贝到虚拟机（与 **install.cmd** 同目录）  
3. 管理员执行 **`install.cmd`**  
4. **`fltmc filters`** 确认 **ChangmenFilter**  
5. DbgView 看 **`[ ChangmenFilter ]` / `[ Filter ]`**  
6. 需要端到端时启动 **ChangmenAgent**，在云端或日志中验证文件事件  

---

## 10. 英文摘要（构建依赖）

Filesystem minifilter; user-mode connects to **`\\ChangmenFilterPort`**. Build: **ChangmenEDR.sln** → **ChangmenFilter**, **Release \| x64**, WDK + minifilter environment required.
