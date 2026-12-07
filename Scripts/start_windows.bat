@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "ROOT=%~dp0.."
cd /d "%ROOT%"

if defined PYTHON (
  "%PYTHON%" "%ROOT%\run.py" --target windows
  exit /b !ERRORLEVEL!
)

where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  py -3 "%ROOT%\run.py" --target windows
  exit /b !ERRORLEVEL!
)

where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  python "%ROOT%\run.py" --target windows
  exit /b !ERRORLEVEL!
)

echo Python 3.10 or newer was not found.
echo Install Python and enable "Add Python to PATH", then run this file again.
pause
exit /b 1
