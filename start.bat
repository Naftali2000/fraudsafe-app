@echo off
setlocal enabledelayedexpansion
title FraudSafe Server
cd /d "%~dp0"

echo(
echo   FraudSafe - starting up...
echo(

REM ===== Find a working Python (robust) =====
set "PY="
py -3 -c "import sys" >nul 2>nul && set "PY=py -3"
if not defined PY ( python -c "import sys" >nul 2>nul && set "PY=python" )
if not defined PY ( python3 -c "import sys" >nul 2>nul && set "PY=python3" )
if not defined PY (
  for /f "delims=" %%P in ('dir /b /s "%LOCALAPPDATA%\Python\pythoncore-*\python.exe" 2^>nul') do set "PY=%%P"
)
if not defined PY (
  for /f "delims=" %%P in ('dir /b /s "%LOCALAPPDATA%\Programs\Python\Python3*\python.exe" 2^>nul') do set "PY=%%P"
)
if not defined PY (
  echo   Python was not found on this computer.
  echo   Install it from https://www.python.org/downloads/
  echo   ^(tick "Add python.exe to PATH"^), then run this again.
  echo(
  pause & exit /b
)

echo   Using Python: %PY%
%PY% --version
echo(

echo   Checking dependencies (first run may take a minute)...
%PY% -m pip install -q -r requirements.txt
if errorlevel 1 (
  echo(
  echo   [X] Dependencies failed to install. Read the text above.
  echo(
  pause & exit /b
)

REM ===== Find this PC's network address (so a phone can reach it) =====
set "LANIP="
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do (
  if not defined LANIP set "LANIP=%%a"
)
if defined LANIP set "LANIP=!LANIP: =!"

REM Open the app on this PC automatically, once the server is actually ready.
if exist "%~dp0_open.bat" start "FraudSafe opener" cmd /c ""%~dp0_open.bat""

echo(
echo   =====================================================
echo    FraudSafe is running.  Keep this window open.
echo(
echo    On THIS computer:    http://127.0.0.1:8000
if defined LANIP echo    On your PHONE:       !LANIP!:8000
echo(
echo    Phone setup: install FraudSafe.apk, open it, and
echo    enter the PHONE address above on the Connect screen.
echo    (Phone and PC must be on the same Wi-Fi.)
echo(
echo    If the phone can't connect, Windows Firewall may ask
echo    to allow Python - click "Allow". Close this window
echo    to stop the server.
echo   =====================================================
echo(

%PY% -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
pause
