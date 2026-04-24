# CHANGMEN 内核驱动说明

本目录为 **CHANGMEN** 内核态驱动工程的核心代码（工程目录名可仍为历史名称，对外标识以 `DriverMeta.h` 为准）。  
驱动日志统一采用 `[CHANGMEN]` 前缀，并优先输出中文友好信息，便于调试和定位问题。

## 1. 总体架构

驱动采用经典 WDM/KMDF 兼容的入口与回调结构，核心由以下几部分组成：

- `Driver.c`：驱动入口与卸载流程（`DriverEntry` / `DriverUnload`）
- `DeviceHandler.c`：设备创建后的基础 IRP 处理（Create/Close）
- `CallBackRegistry.c`：注册表回调（`CmRegisterCallbackEx`）
- `CallBackObject.c`：对象回调（`ObRegisterCallbacks`，当前针对进程对象）
- `CallBackProcess.c`：进程创建/退出回调（代码已预留）
- `CallBackThread.c`：线程创建/退出回调（代码已预留）
- `CallBackImage.c`：镜像加载回调（代码已预留）

其中“预留”表示对应注册逻辑在 `Driver.c` 中默认注释，可按需求开启。

## 2. 驱动启动流程

`DriverEntry` 主要流程：

1. 初始化设备名与符号链接（来自 `DriverMeta.h`）
2. 调用 `IoCreateDevice` 创建设备对象
3. 调用 `IoCreateSymbolicLink` 创建设备符号链接
4. 绑定 `IRP_MJ_CREATE` / `IRP_MJ_CLOSE` 到 `DriverCreateClose`
5. 注册回调：
   - 注册表回调（已启用）
   - 对象回调（已启用）
   - 镜像/进程/线程回调（当前默认注释，可手动启用）
6. 输出加载成功日志

## 3. 驱动卸载流程

`DriverUnload` 主要流程：

1. 注销注册表回调
2. 注销对象回调
3. 删除符号链接
4. 删除设备对象
5. 输出卸载完成日志

## 4. 回调职责说明

- **注册表回调**：记录常见注册表操作类型与目标路径
- **对象回调**：记录进程对象句柄创建/复制行为
- **进程回调（预留）**：记录父子进程创建、进程退出
- **线程回调（预留）**：记录线程创建/退出
- **镜像回调（预留）**：记录进程加载镜像（DLL/EXE）信息

## 5. 日志规范（本次改造）

所有核心日志使用统一前缀：

`[CHANGMEN]`

示例：

- `[CHANGMEN][信息] 驱动加载成功`
- `[CHANGMEN][错误] 创建符号链接失败: 0xC0000034`
- `[CHANGMEN][注册表] 路径: \REGISTRY\MACHINE\...`

建议后续新增日志继续保持：

- 模块标签（如 `信息` / `错误` / `注册表` / `对象回调`）
- 中文语义优先
- 错误码统一输出十六进制

## 6. 调试与测试建议

1. 使用管理员权限启动加载/卸载命令
2. 开启测试签名模式后测试未正式签名驱动
3. 如出现 `拒绝访问`，优先检查：
   - 是否管理员权限
   - 测试签名状态
   - 内存完整性（HVCI）是否阻止测试驱动

## 7. 关键配置

定义位于 `DriverMeta.h`：

- 设备名：`\\Device\\ChangmenEdrDevice`
- 符号链接：`\\??\\ChangmenEDR`（用户态打开 `\\.\ChangmenEDR`）
- 回调高度（Altitude）：`369010`

---

如果后续你要继续“魔改”成更完整的 EDR 事件管线，可以在现有回调基础上增加：

- 事件过滤白名单
- 环形缓冲区上报
- 用户态通信（IOCTL）
- 日志级别动态开关
