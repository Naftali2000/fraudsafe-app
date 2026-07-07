# FraudSafe — Android app

The Android app lives in `android-app/`. It is a **Capacitor** wrapper around the same
UI in `frontend/app.html` (one source of truth — no duplicated code). The app runs on
the phone and connects to your FraudSafe **server**: the computer running `start.bat`
on your Wi-Fi, or a hosted deployment (Render/Docker).

On first launch the app shows a **"Connect your shield"** screen — enter the server
address once (e.g. `192.168.1.20:8000`, shown in the black window when the server
starts). It registers the device, gets its secret token, and everything works exactly
like the web app: all six scan channels, family constellation, guardian alerts.

## Build the APK

**The toolchain is already installed on this PC** (JDK 21 at
`%LOCALAPPDATA%\FraudSafe-build\jdk`, Android SDK at `%LOCALAPPDATA%\Android\Sdk` —
no Android Studio needed). To rebuild after any change:

**Double-click `android-app\build-apk.bat`** — it rebuilds the web bundle from
`frontend/`, syncs, compiles, and drops a fresh `FraudSafe.apk` next to the
`fraudsafe-app` folder.

<details><summary>Manual / other machines (Android Studio route)</summary>

1. Install Android Studio — https://developer.android.com/studio
2. Open the folder `fraudsafe-app/android-app/android`, let Gradle sync.
3. ▶ Run with a USB-debugging phone attached, or Build → Build APK(s);
   output: `android-app/android/app/build/outputs/apk/debug/app-debug.apk`.
</details>

## After changing the frontend

The Android app bundles a copy of `frontend/app.html`. After any frontend edit:

```powershell
cd fraudsafe-app/android-app
npm run sync         # rebuilds www/ from ../frontend and syncs into the Android project
```

Then Run/Build again in Android Studio.

## Notes & current limitations

- **Server required**: family sync inherently needs a shared server. For use outside
  your home Wi-Fi, deploy the backend (render.yaml / Dockerfile are ready) and set
  `FRAUDSAFE_SECRET` in the environment; enter the https address in the app.
- **Live call listening**: the RECORD_AUDIO permission is declared, but Android's
  WebView does not ship the Web Speech API, so the 🎙 button falls back to "type what
  the caller said" inside the native app (it works in Chrome on Android via the web
  version). A native speech-recognition plugin
  (`@capacitor-community/speech-recognition`) is the upgrade path.
- **Play Store**: a release build needs signing — in Android Studio use
  Build → Generate Signed App Bundle, then upload the `.aab` in Play Console.
