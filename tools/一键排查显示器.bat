@echo off
setlocal
set "PS_SCRIPT=%~dp0diagnose-monitor.ps1"
if not exist "%PS_SCRIPT%" (
    echo diagnose-monitor.ps1 not found next to this script.
    echo Please keep diagnose-monitor.ps1 and this .bat in the same folder.
    pause
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%"
echo.
pause
endlocal
