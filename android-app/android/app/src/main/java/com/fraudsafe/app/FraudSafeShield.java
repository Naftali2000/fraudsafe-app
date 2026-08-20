package com.fraudsafe.app;

import android.Manifest;
import android.app.role.RoleManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;

import androidx.core.app.ActivityCompat;
import androidx.core.app.NotificationManagerCompat;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import org.json.JSONObject;

/**
 * Bridge between the FraudSafe web UI and the native live-protection services.
 *
 * The UI calls configure() once connected (server + device token), then the
 * background services can scan on their own. The UI also reads status and opens
 * the OS permission screens for the three channels, and receives a "liveVerdict"
 * event to show an in-app warning when the app happens to be open.
 */
@CapacitorPlugin(name = "FraudSafeShield")
public class FraudSafeShield extends Plugin {

    private static FraudSafeShield instance;
    private android.webkit.WebView printWebView;   // held so it survives until the print UI reads it

    @Override
    public void load() {
        instance = this;
        Scanner.ensureChannel(getContext());
        // Registered up front, like the warning channel, so the person can find and tune
        // "Protection status" in Android's own Settings before it ever fires (FIX-11).
        LiveStatus.ensureChannel(getContext());
    }

    /**
     * Forward the FULL verdict JSON to the WebView, if it's open, so the
     * liveVerdict listener (app.html) opens the SAME verdict-detail view a tapped
     * alert opens — not just a toast (D-13 substrate). The web side reads
     * risk_level / plain_explanation etc. directly off the verdict object.
     */
    static void emit(JSONObject verdict) {
        if (instance == null || verdict == null) return;
        try {
            instance.notifyListeners("liveVerdict", JSObject.fromJSONObject(verdict));
        } catch (Exception ignored) { /* malformed verdict — skip the live event */ }
    }

    /** Legacy 5-field emit, retained for back-compat (the web listener still falls
     *  back to a toast for this shape when no full verdict is present). */
    static void emit(String risk, String channel, String appLabel, String sender, String explain) {
        if (instance == null) return;
        JSObject o = new JSObject();
        o.put("risk", risk);
        o.put("channel", channel);
        o.put("app", appLabel);
        o.put("sender", sender);
        o.put("explain", explain);
        instance.notifyListeners("liveVerdict", o);
    }

    @PluginMethod
    public void configure(PluginCall call) {
        Prefs.save(getContext(),
                call.getString("apiBase", ""),
                call.getString("deviceId", ""),
                call.getString("token", ""));
        Prefs.setLang(getContext(), call.getString("lang", "en"));
        call.resolve();
    }

    /**
     * Language-only update, so toggling EN/HE in the UI immediately changes the language
     * of warnings raised while the app is CLOSED. Separate from configure() because it
     * must not require (or disturb) the server credentials.
     */
    @PluginMethod
    public void setLang(PluginCall call) {
        Prefs.setLang(getContext(), call.getString("lang", "en"));
        // Re-stamp the notification channel so its name and description in Android's own
        // Settings screen switch language now, rather than at the next scam alert.
        Scanner.ensureChannel(getContext());
        LiveStatus.ensureChannel(getContext());
        call.resolve();
    }

    @PluginMethod
    public void setEnabled(PluginCall call) {
        Prefs.setEnabled(getContext(), call.getBoolean("enabled", false));
        call.resolve();
    }

    @PluginMethod
    public void getStatus(PluginCall call) {
        Context c = getContext();
        JSObject r = new JSObject();
        r.put("enabled", Prefs.enabled(c));
        r.put("configured", Prefs.configured(c));
        r.put("notifAccess", NotificationManagerCompat.getEnabledListenerPackages(c)
                .contains(c.getPackageName()));
        r.put("callScreen", callScreeningHeld());
        r.put("canPostNotif", Build.VERSION.SDK_INT < 33
                || ActivityCompat.checkSelfPermission(c, Manifest.permission.POST_NOTIFICATIONS)
                    == PackageManager.PERMISSION_GRANTED);
        call.resolve(r);
    }

    @PluginMethod
    public void openNotificationAccess(PluginCall call) {
        Intent i = new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        getContext().startActivity(i);
        call.resolve();
    }

    @PluginMethod
    public void requestNotifPost(PluginCall call) {
        if (Build.VERSION.SDK_INT >= 33 && getActivity() != null) {
            ActivityCompat.requestPermissions(getActivity(),
                    new String[]{Manifest.permission.POST_NOTIFICATIONS}, 7802);
        }
        call.resolve();
    }

    @PluginMethod
    public void getAppFingerprint(PluginCall call) {
        // The SHA-256 of the running app's signing certificate — lets the user
        // confirm this really is a genuine FraudSafe by comparing it to the
        // published value, without any external tool.
        JSObject o = new JSObject();
        try {
            android.content.pm.PackageManager pm = getContext().getPackageManager();
            String pkg = getContext().getPackageName();
            byte[] cert;
            if (Build.VERSION.SDK_INT >= 28) {
                android.content.pm.PackageInfo pi = pm.getPackageInfo(
                        pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
                cert = pi.signingInfo.getApkContentsSigners()[0].toByteArray();
            } else {
                android.content.pm.PackageInfo pi = pm.getPackageInfo(
                        pkg, android.content.pm.PackageManager.GET_SIGNATURES);
                cert = pi.signatures[0].toByteArray();
            }
            byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(cert);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02X:", b));
            if (sb.length() > 0) sb.setLength(sb.length() - 1);
            o.put("sha256", sb.toString());
        } catch (Exception e) {
            o.put("sha256", "");
        }
        call.resolve(o);
    }

    @PluginMethod
    public void getDeviceId(PluginCall call) {
        // A STABLE per-device id from Settings.Secure.ANDROID_ID: it survives reinstall,
        // update and "clear data" (the OS keeps it, not the app), and changes only on a
        // factory reset or a signing-key change. Used solely so the server can recognise a
        // returning phone and reuse its existing device row instead of creating a duplicate.
        // We return a ONE-WAY SHA-256 (salted with the package name) so the raw OS id never
        // leaves the device. Empty on any error / a known-bad shared value -> the server then
        // registers normally (no dedup), never collapsing distinct phones together.
        JSObject o = new JSObject();
        try {
            String aid = Settings.Secure.getString(
                    getContext().getContentResolver(), Settings.Secure.ANDROID_ID);
            if (aid == null || aid.isEmpty() || "9774d56d682e549c".equals(aid)) {
                o.put("fingerprint", "");
            } else {
                byte[] d = java.security.MessageDigest.getInstance("SHA-256")
                        .digest((getContext().getPackageName() + ":" + aid).getBytes("UTF-8"));
                StringBuilder sb = new StringBuilder();
                for (byte b : d) sb.append(String.format("%02x", b));
                o.put("fingerprint", sb.toString());
            }
        } catch (Exception e) {
            o.put("fingerprint", "");
        }
        call.resolve(o);
    }

    @PluginMethod
    public void runSelfTest(PluginCall call) {
        new Thread(() -> {
            String result = Scanner.selfTest(getContext());
            JSObject o = new JSObject();
            o.put("result", result);
            call.resolve(o);
        }).start();
    }

    /**
     * Write a text file (the user's data export) to the phone's public Downloads folder.
     *
     * The web layer's <a download> blob click is silently dropped by the Android WebView, so
     * "Get a copy" did nothing on the app. MediaStore.Downloads (API 29+) needs no storage
     * permission under scoped storage and drops the file straight into Downloads where the user
     * can find it. Resolves {saved:true, path:...} on success; {saved:false} otherwise, so the
     * UI can tell the truth instead of a blind "saved" toast. Runs off the main thread.
     */
    @PluginMethod
    public void saveFile(PluginCall call) {
        final String filename = call.getString("filename", "fraudsafe-export.json");
        final String mime = call.getString("mime", "application/json");
        final String data = call.getString("data", "");
        new Thread(() -> {
            JSObject o = new JSObject();
            try {
                if (Build.VERSION.SDK_INT >= 29) {
                    android.content.ContentResolver resolver = getContext().getContentResolver();
                    android.content.ContentValues values = new android.content.ContentValues();
                    values.put(android.provider.MediaStore.Downloads.DISPLAY_NAME, filename);
                    values.put(android.provider.MediaStore.Downloads.MIME_TYPE, mime);
                    values.put(android.provider.MediaStore.Downloads.IS_PENDING, 1);
                    android.net.Uri item = resolver.insert(
                            android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (item == null) throw new java.io.IOException("MediaStore insert failed");
                    try (java.io.OutputStream os = resolver.openOutputStream(item)) {
                        if (os == null) throw new java.io.IOException("openOutputStream failed");
                        os.write(data.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    }
                    values.clear();
                    values.put(android.provider.MediaStore.Downloads.IS_PENDING, 0);
                    resolver.update(item, values, null, null);
                    o.put("saved", true);
                    o.put("path", item.toString());
                } else {
                    o.put("saved", false);   // pre-scoped-storage: no permissionless Downloads write
                }
            } catch (Exception e) {
                o.put("saved", false);
            }
            call.resolve(o);
        }).start();
    }

    /**
     * Print an HTML document (the user's data-export record) to Android's print framework,
     * whose built-in "Save as PDF" gives the person a real PDF file. We render the HTML the
     * web layer built (trimmed to their data + our plain verdicts) in an off-screen WebView
     * and hand its PrintDocumentAdapter to the PrintManager. This keeps Hebrew/RTL correct
     * (the WebView renders it) with no PDF library and no bundled font.
     */
    @PluginMethod
    public void printHtml(PluginCall call) {
        final String html = call.getString("html", "");
        if (getActivity() == null) { JSObject o = new JSObject(); o.put("ok", false); call.resolve(o); return; }
        getActivity().runOnUiThread(() -> {
            try {
                final android.webkit.WebView wv = new android.webkit.WebView(getContext());
                wv.setWebViewClient(new android.webkit.WebViewClient() {
                    @Override
                    public void onPageFinished(android.webkit.WebView view, String url) {
                        try {
                            android.print.PrintManager pm = (android.print.PrintManager)
                                    getContext().getSystemService(Context.PRINT_SERVICE);
                            String job = "FraudSafe record";
                            pm.print(job, view.createPrintDocumentAdapter(job),
                                    new android.print.PrintAttributes.Builder().build());
                        } catch (Exception ignored) { }
                    }
                });
                printWebView = wv;   // hold a reference until the print UI has consumed it
                wv.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null);
                JSObject o = new JSObject(); o.put("ok", true); call.resolve(o);
            } catch (Exception e) {
                JSObject o = new JSObject(); o.put("ok", false); call.resolve(o);
            }
        });
    }

    @PluginMethod
    public void requestCallScreening(PluginCall call) {
        if (Build.VERSION.SDK_INT >= 29 && getActivity() != null) {
            RoleManager rm = (RoleManager) getContext().getSystemService(Context.ROLE_SERVICE);
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)
                    && !rm.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)) {
                Intent i = rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING);
                getActivity().startActivityForResult(i, 7803);
            }
        }
        call.resolve();
    }

    private boolean callScreeningHeld() {
        if (Build.VERSION.SDK_INT < 29) return false;
        RoleManager rm = (RoleManager) getContext().getSystemService(Context.ROLE_SERVICE);
        return rm != null && rm.isRoleHeld(RoleManager.ROLE_CALL_SCREENING);
    }
}
