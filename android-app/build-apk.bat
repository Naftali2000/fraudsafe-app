@echo off
title FraudSafe - build Android APK
cd /d "%~dp0"

REM Toolchain installed by the setup session (JDK 21 + Android SDK, no Android Studio needed)
set "JAVA_HOME=%LOCALAPPDATA%\FraudSafe-build\jdk\jdk-21.0.11+10"
set "ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk"

if not exist "%JAVA_HOME%\bin\java.exe" (
  echo JDK not found at %JAVA_HOME%
  echo Re-run the toolchain setup or install Android Studio. See ..\BUILD-ANDROID.md
  pause & exit /b 1
)

echo Rebuilding web bundle from ..\frontend ...
call node copy-www.js || (pause & exit /b 1)

echo Syncing into the Android project ...
call npx cap sync android || (pause & exit /b 1)

echo Building APK (1-3 minutes) ...
cd android
call gradlew.bat assembleDebug --no-daemon || (pause & exit /b 1)
cd ..

copy /y "android\app\build\outputs\apk\debug\app-debug.apk" "..\..\FraudSafe.apk" >nul
echo(
echo   =====================================================
echo    Done!  APK saved as:  FraudSafe.apk
echo    (in the folder above fraudsafe-app)
echo   =====================================================
echo(
pause
