package com.fraudsafe.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Shared scanning core for the live-protection services.
 *
 * Given a captured incoming message (channel, sender, content) it sends the
 * text to the user's OWN FraudSafe server for a verdict and, if the verdict is
 * caution/danger, raises a heads-up warning notification before the person can
 * be tricked.
 *
 * Privacy: message text is sent only to the server the user connected to (which
 * they control) and is scanned in memory there; the server stores only the same
 * encrypted, 140-char-max preview as a manual scan. Nothing is recorded on the
 * phone, and messages that come back "safe" leave no trace.
 */
final class Scanner {

    private static final String CH_ID = "fraudsafe_live";
    private static final ExecutorService POOL = Executors.newFixedThreadPool(2);
    // De-dupe: the same message often arrives via several notifications.
    private static final ConcurrentHashMap<Integer, Long> RECENT = new ConcurrentHashMap<>();

    /** Fire-and-forget scan of an incoming message from a background service. */
    static void scan(final Context ctx, final String channel, final String sender,
                     final String content, final String appLabel) {
        if (content == null || content.trim().length() < 3) return;
        if (!Prefs.enabled(ctx) || !Prefs.configured(ctx)) return;

        int key = (channel + "|" + content).hashCode();
        long now = System.currentTimeMillis();
        Long seen = RECENT.get(key);
        if (seen != null && now - seen < 60_000) return;   // scanned in the last minute
        RECENT.put(key, now);
        if (RECENT.size() > 200) RECENT.clear();

        POOL.execute(() -> {
            try {
                JSONObject v = post(ctx, channel, sender, content);
                if (v == null) return;
                String risk = v.optString("risk_level", "safe");
                if ("safe".equals(risk)) return;   // no news is good news — stay silent
                String explain = v.optString("plain_explanation", "This message looks suspicious.");
                String action = v.optString("recommended_action", "");
                alert(ctx, risk, appLabel, sender, explain, action);
                FraudSafeShield.emit(risk, channel, appLabel, sender, explain);
            } catch (Exception ignored) { }
        });
    }

    /**
     * Diagnostic: runs the FULL live pipeline once against a known scam sample and
     * reports where it stands, so the user can see if live protection actually
     * works end to end. Returns: not_configured | server_unreachable | safe | the
     * risk level (and shows the real warning notification when risky).
     */
    static String selfTest(Context ctx) {
        if (!Prefs.configured(ctx)) return "not_configured";
        String sample = "URGENT: your parcel is held at customs. Pay the release fee now: "
                + "http://bit.ly/x3ap and read us the verification code we sent.";
        try {
            JSONObject v = post(ctx, "text", "FraudSafe self-test", sample);
            if (v == null) return "server_unreachable";
            String risk = v.optString("risk_level", "safe");
            if (!"safe".equals(risk)) {
                alert(ctx, risk, "self-test", "FraudSafe",
                        v.optString("plain_explanation", "Test scam detected."),
                        v.optString("recommended_action", ""));
            }
            return risk;
        } catch (Exception e) {
            return "server_unreachable";
        }
    }

    /** Number check for call screening. Returns true only for a confident danger. */
    static boolean isBlockedNumber(Context ctx, String number) {
        if (number == null || !Prefs.enabled(ctx) || !Prefs.configured(ctx)) return false;
        try {
            JSONObject v = post(ctx, "call", number, number);
            return v != null && "danger".equals(v.optString("risk_level", "safe"));
        } catch (Exception e) {
            return false;   // fail open — never block a call on an error
        }
    }

    private static JSONObject post(Context ctx, String channel, String sender, String content)
            throws Exception {
        String base = Prefs.apiBase(ctx).replaceAll("/+$", "");
        URL url = new URL(base + "/api/analyze");
        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setConnectTimeout(6000);
        c.setReadTimeout(6000);
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/json");
        c.setRequestProperty("X-Device-Id", Prefs.deviceId(ctx));
        c.setRequestProperty("X-Device-Token", Prefs.token(ctx));
        c.setDoOutput(true);

        JSONObject body = new JSONObject();
        body.put("channel", channel);
        body.put("content", content);
        if (sender != null && !sender.isEmpty()) body.put("sender", sender);
        try (OutputStream os = c.getOutputStream()) {
            os.write(body.toString().getBytes("UTF-8"));
        }
        if (c.getResponseCode() != 200) { c.disconnect(); return null; }

        java.io.InputStream in = c.getInputStream();
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        byte[] tmp = new byte[4096];
        int n;
        while ((n = in.read(tmp)) != -1) buf.write(tmp, 0, n);
        in.close();
        c.disconnect();
        return new JSONObject(buf.toString("UTF-8"));
    }

    private static void alert(Context ctx, String risk, String appLabel, String sender,
                              String explain, String action) {
        ensureChannel(ctx);
        boolean danger = "danger".equals(risk);
        String title = (danger ? "⚠ Likely scam" : "◈ Be careful")
                + (appLabel != null && !appLabel.isEmpty() ? " in " + appLabel : "");
        String bodyText = explain + (action != null && !action.isEmpty() ? "\n\n➤ " + action : "");

        Intent open = new Intent(ctx, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(ctx, 0, open, flags);

        NotificationCompat.Builder b = new NotificationCompat.Builder(ctx, CH_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(title)
                .setContentText(explain)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(bodyText))
                .setColor(danger ? Color.rgb(251, 113, 133) : Color.rgb(251, 191, 36))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setAutoCancel(true)
                .setContentIntent(pi);

        try {
            NotificationManagerCompat.from(ctx).notify((int) (System.currentTimeMillis() % 100000), b.build());
        } catch (SecurityException ignored) { /* POST_NOTIFICATIONS not granted yet */ }
    }

    static void ensureChannel(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CH_ID, "Scam warnings", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Warns you when an incoming message or call looks like a scam.");
            ch.enableVibration(true);
            NotificationManager nm = ctx.getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }
}
