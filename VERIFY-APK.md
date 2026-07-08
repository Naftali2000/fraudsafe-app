# Verifying the FraudSafe APK is genuine

Because the APK is distributed outside the Play Store, anyone receiving it should
be able to confirm it was signed by us and hasn't been tampered with. Every
genuine FraudSafe release APK is signed with this certificate:

```
Signer: CN=FraudSafe, OU=Family Shield, O=FraudSafe
SHA-256: 95:78:54:D7:0F:3F:4C:F6:4F:AF:C9:AD:C6:6D:49:02:5F:5B:43:A0:37:D8:4C:BD:FE:4C:28:A2:56:B4:60:AF
SHA-1:   23:B5:2F:4C:0A:77:DF:F7:45:AD:B3:76:0B:3D:E5:BD:59:AF:99:CB
```

## Easiest check — inside the app (no tools needed)

Open FraudSafe → **System → Data protection → "This app's fingerprint"**. The app
shows the SHA-256 of its *own* signing certificate. Compare it to the published
value for the version you installed:

- **Release / Play build** (`FraudSafe-release.apk`, Play Store):
  `95:78:54:D7:0F:3F:4C:F6:4F:AF:C9:AD:C6:6D:49:02:5F:5B:43:A0:37:D8:4C:BD:FE:4C:28:A2:56:B4:60:AF`
- **Debug/test build** (`FraudSafe.apk`, current sideload):
  `3C:4A:47:8D:F7:9A:C9:F1:94:8F:8D:7D:FD:DE:A7:4C:78:62:C6:10:6F:52:70:E6:0E:28:1C:06:09:B9:3B:5C`

If the fingerprint the app shows does not match the published value for your
build, the copy was tampered with — remove it. Because the app reports its own
signature, a fake can't fake a match.

## How to check (on a computer with the Android SDK)

```bash
apksigner verify --print-certs FraudSafe-release.apk
```

The printed `Signer #1 certificate SHA-256 digest` must match the value above.
If it doesn't, the file is not a genuine FraudSafe build — do not install it.

## Note

- The **debug** APK (older `FraudSafe.apk`) is signed with Android's generic
  debug key and is for local testing only. The **release** APK
  (`FraudSafe-release.apk`) and the Play `.aab` carry the certificate above.
- The signing keystore (`android-app/fraudsafe-upload.keystore`) never leaves the
  build machine; only the public certificate fingerprint is published here.
- Once the app is on the Play Store, verification is automatic — Google
  guarantees the signature, and this manual step is only needed for sideloaded
  copies.
