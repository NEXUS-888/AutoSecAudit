@echo off
rem Used by the files in launch\. Finds the project's Python (setting it up on first use) and runs
rem   tools\launcher.py <target>
setlocal
cd /d "%~dp0..\.."
title AutoSecAudit - %~1
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
  call "%~dp0setup.bat"
  if errorlevel 1 goto failed
)
"%PY%" tools\launcher.py %~1
if errorlevel 1 goto failed
exit /b 0

:failed
echo.
pause
exit /b 1
