# DLL Hijack Lab (C Only)

在 `x64 Native Tools Command Prompt for VS` 中执行：

```bat
cd /d c:\Users\20174\Downloads\ChangmenEdr\testing\dll-hijack-lab

cl /nologo /W3 /O2 Scenario1_NormalSystem32_Load.c
cl /nologo /W3 /O2 Scenario2_SideloadKnownName_Load.c
cl /nologo /W3 /O2 Scenario3_UnsignedOutOfWhitelist_Load.c
cl /nologo /W3 /O2 Scenario4_NoExportDisguised_Load.c
cl /nologo /W3 /O2 Scenario5_SectionSync_PreMap.c

cl /nologo /LD UnsignedProbe_dll.c /link /out:UnsignedProbe.dll
cl /nologo /LD NoExportProbe_dll.c /link /out:wininet.dll
```

运行：

```bat
Scenario1_NormalSystem32_Load.exe
Scenario2_SideloadKnownName_Load.exe
Scenario3_UnsignedOutOfWhitelist_Load.exe "%cd%\UnsignedProbe.dll"
Scenario4_NoExportDisguised_Load.exe "%cd%\wininet.dll"
Scenario5_SectionSync_PreMap.exe "%cd%\\wininet.dll"
```

预期：

- `Scenario1`：正常样本，通常不应高危。
- `Scenario2`：同名侧加载，倾向命中 `(2+3)`。
- `Scenario3`：白名单外 + 低信任，倾向命中 `(2+4)`。
- `Scenario4`：Minifilter 前置证据（无导出表伪装）。
- `Scenario5`：Minifilter `AcquireForSectionSynchronization` 映射阶段证据。
