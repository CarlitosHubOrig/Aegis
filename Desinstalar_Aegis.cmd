@echo off
setlocal
set "AEGIS_UNINSTALL=%LOCALAPPDATA%\Programs\Aegis\Desinstalar_Aegis.ps1"
if not exist "%AEGIS_UNINSTALL%" (
    echo No se encuentra la instalacion beta de Aegis.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%AEGIS_UNINSTALL%"
if errorlevel 1 pause
