package com.fraudsafe.app;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Small shared store for the live-protection services. The WebView (once the
 * user has connected the app to their FraudSafe server) writes the server
 * address + this device's credentials here, so the background services can
 * scan messages even when the app UI is closed.
 *
 * Only connection settings live here — never message content.
 */
final class Prefs {
    private static final String FILE = "fraudsafe";

    private static SharedPreferences p(Context c) {
        return c.getApplicationContext().getSharedPreferences(FILE, Context.MODE_PRIVATE);
    }

    static void save(Context c, String apiBase, String deviceId, String token) {
        p(c).edit()
            .putString("apiBase", apiBase)
            .putString("deviceId", deviceId)
            .putString("token", token)
            .apply();
    }

    static void setEnabled(Context c, boolean on) { p(c).edit().putBoolean("enabled", on).apply(); }
    static boolean enabled(Context c) { return p(c).getBoolean("enabled", false); }

    // The UI language, mirrored here so a background service — which has no WebView to ask —
    // can request the verdict in the language the person actually reads. Written on connect
    // and on every language toggle. English is the safe default: the server falls back to it.
    static void setLang(Context c, String lang) {
        p(c).edit().putString("lang", "he".equals(lang) ? "he" : "en").apply();
    }
    static String lang(Context c) { return p(c).getString("lang", "en"); }

    static String apiBase(Context c) { return p(c).getString("apiBase", ""); }
    static String deviceId(Context c) { return p(c).getString("deviceId", ""); }
    static String token(Context c) { return p(c).getString("token", ""); }

    static boolean configured(Context c) {
        return !apiBase(c).isEmpty() && !deviceId(c).isEmpty() && !token(c).isEmpty();
    }
}
