@echo off
REM Waits until the FraudSafe server is actually up, then opens the browser.
for /L %%i in (1,1,40) do (
  powershell -NoProfile -Command "try{(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8000/api/health -TimeoutSec 1)|Out-Null;exit 0}catch{exit 1}" >nul 2>nul
  if not errorlevel 1 (
    start "" http://127.0.0.1:8000
    exit /b
  )
  timeout /t 1 >nul
)
