@echo off
setlocal enabledelayedexpansion
title FraudSafe Operator Console
cd /d "%~dp0"

echo(
echo   FraudSafe - operator console
echo(

REM ===== Find a working Python (same probe order as start.bat) =====
set "PY="
py -3 -c "import sys" >nul 2>nul && set "PY=py -3"
if not defined PY ( python -c "import sys" >nul 2>nul && set "PY=python" )
if not defined PY ( python3 -c "import sys" >nul 2>nul && set "PY=python3" )
if not defined PY (
  echo   [X] No Python found. Install Python 3.12+ and try again.
  echo(
  pause
  exit /b 1
)

REM ===== Database =====
REM The console reads whatever FRAUDSAFE_DATABASE_URL points at. Since Phase 8 the
REM store is fail-closed on Postgres - there is no file fallback - so this must be
REM set, and FRAUDSAFE_SECRET must match whatever encrypted those rows or every read
REM raises StoreCorruptionError (loud on purpose).
REM
REM Put your settings in console.env.bat next to this file, which is gitignored so a
REM database password never reaches the repo. Example contents:
REM
REM     set "FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://user:pw@host:5432/dbname"
REM     set "FRAUDSAFE_SECRET=the-same-secret-the-server-uses"
REM
REM %~dp0 (this script's own folder, trailing backslash included) rather than a bare
REM relative name: cmd would not resolve `call "console.env.bat"` and failed with the
REM quoted name echoed back, which reads exactly like a missing file.
if exist "%~dp0console.env.bat" (
  call "%~dp0console.env.bat"
) else (
  echo   [!] console.env.bat not found - no database configured.
  echo(
  echo       Create console.env.bat next to this file with:
  echo(
  echo         set "FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://user:pw@host:5432/db"
  echo         set "FRAUDSAFE_SECRET=your-secret"
  echo(
  echo       For PRODUCTION data use the Render database URL. Labels and exports
  echo       made against it are real.
  echo(
  pause
  exit /b 1
)

if "%FRAUDSAFE_DATABASE_URL%"=="" (
  echo   [X] console.env.bat did not set FRAUDSAFE_DATABASE_URL.
  echo(
  pause
  exit /b 1
)

set "PORT=8787"
if not "%~1"=="" set "PORT=%~1"

echo   Opening http://127.0.0.1:%PORT%
echo   Close this window to stop the console.
echo(

REM Give uvicorn a moment to bind before the browser asks for the page.
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:%PORT%"

%PY% tools\console.py --port %PORT%

echo(
echo   Console stopped.
pause
