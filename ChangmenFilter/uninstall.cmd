@echo off
setlocal

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please run this script as Administrator.
    exit /b 1
)

echo [1/2] Unload ChangmenFilter...
fltmc unload ChangmenFilter
if %errorlevel% neq 0 (
    echo [WARN] fltmc unload returned %errorlevel% ^(filter may not be loaded^).
)

echo [2/2] Remove driver binary under System32\drivers ^(may fail if TrustedInstaller owns the file^)...
del /f /q "%SystemRoot%\System32\drivers\ChangmenFilter.sys" >nul 2>&1

echo [OK] Filter unloaded. To remove the OEM driver package, run: pnputil /enum-drivers
echo      then pnputil /delete-driver oemNNN.inf /uninstall /force for the ChangmenFilter entry.
exit /b 0
