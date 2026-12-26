@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File ".\smoke-test.ps1" %*
echo.
pause
