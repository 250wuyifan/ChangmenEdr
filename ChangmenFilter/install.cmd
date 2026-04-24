@echo off
setlocal

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please run this script as Administrator.
    exit /b 1
)

set "SCRIPT_DIR=%~dp0"
set "INF_PATH=%SCRIPT_DIR%ChangmenFilter.inf"
set "SYS_SRC=%SCRIPT_DIR%ChangmenFilter.sys"
set "SYS_DST=%SystemRoot%\System32\drivers\ChangmenFilter.sys"

if not exist "%INF_PATH%" (
    echo [ERROR] Missing file: %INF_PATH%
    exit /b 1
)

if not exist "%SYS_SRC%" (
    echo [ERROR] Missing file: %SYS_SRC%
    echo         Build ChangmenFilter then place ChangmenFilter.sys next to this script ^(pnputil needs it beside the INF^).
    exit /b 1
)

echo [1/4] Unload ChangmenFilter + legacy "Filter" if present ^(same altitude 369100 - cannot coexist^)...
fltmc unload ChangmenFilter >nul 2>&1
fltmc unload Filter >nul 2>&1

echo [2/4] Install driver package ^(pnputil — same as old Filter^)...
pnputil /add-driver "%INF_PATH%" /install
if %errorlevel% neq 0 (
    echo [ERROR] pnputil failed.
    exit /b 1
)

echo [3/4] Instance keys under Services\ChangmenFilter\Instances ^(same layout as your old Filter script^)...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances" /v DefaultInstance /t REG_SZ /d "ChangmenFilter Instance" /f
if %errorlevel% neq 0 goto :RegFail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances\ChangmenFilter Instance" /v Altitude /t REG_SZ /d "369100" /f
if %errorlevel% neq 0 goto :RegFail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ChangmenFilter\Instances\ChangmenFilter Instance" /v Flags /t REG_DWORD /d 0 /f
if %errorlevel% neq 0 goto :RegFail

echo [4/4] Verify driver binary then fltmc load...
if not exist "%SYS_DST%" (
    echo [ERROR] After pnputil, expected driver missing: %SYS_DST%
    echo        Keep ChangmenFilter.sys in the same folder as ChangmenFilter.inf and re-run.
    exit /b 1
)

fltmc load ChangmenFilter
if %errorlevel% neq 0 (
    echo [ERROR] fltmc load ChangmenFilter failed.
    exit /b 1
)

echo [OK] ChangmenFilter loaded. Run ChangmenAgent with cloud + CHANGMEN_ENABLE_FILTER=1 ^(default^).
fltmc filters | findstr /i "ChangmenFilter"
exit /b 0

:RegFail
echo [ERROR] reg add failed ^(need Administrator^).
exit /b 1
