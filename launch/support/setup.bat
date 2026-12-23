@echo off
rem Finds an installed Python and lets tools\launcher.py create .venv and install the packages.
setlocal
cd /d "%~dp0..\.."
where py >nul 2>nul && (py -3 tools\launcher.py setup & goto done)
where python >nul 2>nul && (python tools\launcher.py setup & goto done)
echo Python was not found. Install Python 3.10 or newer from https://www.python.org/downloads/
echo and tick "Add python.exe to PATH" in the installer.
exit /b 1
:done
exit /b %errorlevel%
