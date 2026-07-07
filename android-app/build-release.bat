@echo off
title FraudSafe - build SIGNED RELEASE (Play Store)
cd /d "%~dp0"

set "JAVA_HOME=%LOCALAPPDATA%\FraudSafe-build\jdk\jdk-21.0.11+10"
set "ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk"

if not exist "android\keystore.properties" (
  echo Missing android\keystore.properties (release signing config). See PUBLISH-PLAY-STORE.md
  pause & exit /b 1
)

echo Rebuilding web bundle from ..\frontend ...
call node copy-www.js || (pause & exit /b 1)
echo Syncing into the Android project ...
call npx cap sync android || (pause & exit /b 1)

echo Building SIGNED release bundle + apk ...
cd android
call gradlew.bat bundleRelease assembleRelease --no-daemon || (pause & exit /b 1)
cd ..

copy /y "android\app\build\outputs\bundle\release\app-release.aab" "..\..\FraudSafe.aab" >nul
copy /y "android\app\build\outputs\apk\release\app-release.apk" "..\..\FraudSafe-release.apk" >nul
echo(
echo   =====================================================
echo    Done!
echo    Upload to Play Store:  FraudSafe.aab
echo    Test on a phone:       FraudSafe-release.apk
echo    (both in the folder above fraudsafe-app)
echo   =====================================================
echo(
pause
