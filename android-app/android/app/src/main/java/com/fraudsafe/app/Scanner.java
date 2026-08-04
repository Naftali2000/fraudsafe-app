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
    // LO-01: a conversation's notification is identified by its STABLE string TAG
    // (convKey), with this fixed numeric id — so two conversations can never collide
    // on a single 32-bit hashCode notification slot and replace each other's warning.
    private static final int NOTIF_ID = 1;
    private static final ExecutorService POOL = Executors.newFixedThreadPool(2);
    // D-05 dedup: one warning per app+conversation+content. A single updating/summary
    // notification (e.g. Telegram) keeps re-posting the SAME unread text — skip it when
    // the conversation's stored content hash is unchanged; a genuinely new message in the
    // same chat changes the hash and warns once more. Keyed on the stable convKey
    // (sbn.getKey()); cleared in onNotificationRemoved when the chat is read/dismissed.
    //
    // ME-03: each entry is {contentHash, lastSeenMillis} and carries a bounded TTL. The
    // previous version cleared an entry ONLY on onNotificationRemoved, dropping the old
    // ~60s expiry — so a scammer resending byte-identical text in the same thread before
    // the user opened the chat was silently never re-scanned. A repeat is now suppressed
    // only WITHIN DEDUP_TTL_MS; an identical lure that reappears after the TTL falls
    // through and is re-scanned (and can re-alert).
    private static final ConcurrentHashMap<String, long[]> CONV_HASH = new ConcurrentHashMap<>();
    private static final long DEDUP_TTL_MS = 60_000L;   // re-scan an identical resend after 60s

    /** Fire-and-forget scan of an incoming message from a background service. */
    static void scan(final Context ctx, final String convKey, final String channel,
                     final String sender, final String content, final String appLabel) {
        if (content == null || content.trim().length() < 3) return;
        if (!Prefs.enabled(ctx) || !Prefs.configured(ctx)) return;

        final String key = (convKey != null && !convKey.isEmpty()) ? convKey : (channel + "|" + content);
        int contentHash = (key + "|" + content).hashCode();
        long now = System.currentTimeMillis();
        long[] prev = CONV_HASH.get(key);
        // Skip only a byte-identical repeat seen WITHIN the TTL; an identical message that
        // reappears after DEDUP_TTL_MS falls through here and is re-scanned (ME-03).
        if (prev != null && prev[0] == contentHash && (now - prev[1]) < DEDUP_TTL_MS) return;
        CONV_HASH.put(key, new long[]{contentHash, now});
        if (CONV_HASH.size() > 200) CONV_HASH.clear();

        POOL.execute(() -> {
            try {
                JSONObject v = post(ctx, channel, sender, content);
                // FIX-11, UNFIXED — read this before assuming live protection degrades safely.
                // This return, and the bare `catch (Exception ignored)` below, are the ONLY
                // handling of an unreachable server: no verdict, no notification, no error.
                // The message is silently not checked, which to the person being scammed is
                // indistinguishable from "nothing was wrong". There is no offline fallback on
                // this path — this class contains zero references to the on-device engine,
                // even though the full compiled engine ships inside the APK at
                // assets/public/static/detection/. render.yaml used to claim the app "falls
                // back to the on-device engine when the server is unreachable"; that is true
                // of the foreground PWA only, and the claim has been corrected there.
                //
                // MEASURED, so the next person does not re-run it: the Render cold start this
                // was originally ranked "worst finding" on DID NOT REPRODUCE — 200 in 333 ms
                // after a deliberate 17-minute idle, identical to the warm follow-up. The real
                // exposure is ordinary unreachability (no signal, dead zone, server down, or
                // the 6 s connect/read timeouts below on a poor connection), not a sleeping
                // server. Not fixed here because it cannot be verified without an APK build
                // and a device, and because the naive fix — warning per unscanned message —
                // would produce a notification storm on every incoming message while offline;
                // it needs a throttled "live protection is offline" state, or the bundled
                // engine actually wired in.
                if (v == null) return;
                // D-01/D-04: obey the SERVER single-source alert policy. Only a
                // high-confidence, non-spam fraud (should_alert) interrupts the person
                // with a heads-up push; caution / spam / safe are never pushed.
                boolean shouldAlert = v.optBoolean("should_alert", false);
                String risk = v.optString("risk_level", "safe");
                if (shouldAlert) {
                    String explain = v.optString("plain_explanation", "This message looks suspicious.");
                    String action = v.optString("recommended_action", "");
                    alert(ctx, key, v, risk, appLabel, sender, explain, action);
                    FraudSafeShield.emit(v);            // push + open the same verdict live if the app is up
                } else if (!"safe".equals(risk)) {
                    // No push. A caution (or a spam/sub-floor danger the server suppressed)
                    // still surfaces in the open app's live view; a plain safe verdict stays
                    // silent — no news is good news.
                    FraudSafeShield.emit(v);
                }
            } catch (Exception ignored) { }
        });
    }

    /**
     * Called from the listener's onNotificationRemoved when a monitored chat is
     * opened or dismissed: drop the conversation's dedup state and cancel its
     * FraudSafe warning, so a later genuinely-new message can warn again and the
     * warning otherwise returns only on a tap (D-06/D-07).
     */
    static void clearConversation(Context ctx, String convKey) {
        if (convKey == null) return;
        CONV_HASH.remove(convKey);
        try {
            NotificationManagerCompat.from(ctx).cancel(convKey, NOTIF_ID);   // LO-01: cancel by the same string tag
        } catch (Exception ignored) { }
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
                alert(ctx, "fraudsafe-self-test", v, risk, "self-test", "FraudSafe",
                        v.optString("plain_explanation", "Test scam detected."),
                        v.optString("recommended_action", ""));
            }
            return risk;
        } catch (Exception e) {
            return "server_unreachable";
        }
    }

    /**
     * Number check for call screening. Returns the SERVER VERDICT (or null when we could
     * not get one), rather than a bare boolean, so the screener can tell the person why
     * the phone stayed quiet using the reason the server already computed — instead of
     * synthesising a sentence and paying for a second round trip to score it.
     *
     * Never throws: the caller is on the critical path of a ringing phone.
     */
    static JSONObject screenNumber(Context ctx, String number) {
        if (number == null || !Prefs.enabled(ctx) || !Prefs.configured(ctx)) return null;
        try {
            return post(ctx, "call", number, number);
        } catch (Throwable e) {
            return null;    // fail open — never block a call on an error
        }
    }

    /** Only a confident danger rejects a call; null / safe / caution all ring through. */
    static boolean isBlockingVerdict(JSONObject verdict) {
        return verdict != null && "danger".equals(verdict.optString("risk_level", "safe"));
    }

    /**
     * Tell the person a call was rejected, carrying the server's own bilingual reason.
     * Keyed per number so a repeat caller updates one notification instead of stacking.
     */
    static void alertBlockedCall(Context ctx, String number, JSONObject verdict) {
        if (verdict == null) return;
        String explain = verdict.optString("plain_explanation", "");
        if (explain.isEmpty()) return;      // no honest reason to show — stay silent
        alert(ctx, "call|" + number, verdict, "danger", "Call", number,
              explain, verdict.optString("recommended_action", ""));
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
        // Without this the server defaults to English, so every live warning a Hebrew
        // user got — the ones that arrive when the app is CLOSED and they are least able
        // to reason about it — was in a language they may not read. The UI stores the
        // chosen language on connect and on every toggle.
        body.put("lang", Prefs.lang(ctx));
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

    private static void alert(Context ctx, String convKey, JSONObject verdict, String risk,
                              String appLabel, String sender, String explain, String action) {
        ensureChannel(ctx);
        boolean danger = "danger".equals(risk);
        // The body already comes back in the user's language (post() sends lang); the title
        // is ours to write, so it has to follow — a Hebrew warning under an English headline
        // is exactly the moment of confusion a scam needs.
        boolean he = "he".equals(Prefs.lang(ctx));
        String title = (danger ? (he ? "⚠ ככל הנראה הונאה" : "⚠ Likely scam")
                               : (he ? "◈ זהירות" : "◈ Be careful"))
                + (appLabel != null && !appLabel.isEmpty()
                   ? (he ? " ב" + appLabel : " in " + appLabel) : "");
        String bodyText = explain + (action != null && !action.isEmpty() ? "\n\n➤ " + action : "");

        // LO-01 / D-06: the warning is keyed by the STABLE conversation string (convKey
        // as the notification tag, see notify() below) with the fixed NOTIF_ID, so it
        // still updates in place and clearConversation() cancels exactly this one —
        // without collapsing the whole identity into one 32-bit convKey.hashCode() where
        // two colliding conversations would silently overwrite each other's still-unread
        // warning.

        // D-08: the FULL verdict rides in the intent extras with a UNIQUE request code
        // (reqCode) — fixing the request-code-0 collision (Pitfall 6) where every tap
        // resolved to the latest extras. A hashCode collision on reqCode only mixes up
        // tap extras (the full verdict is ALSO in the notification), never the visible
        // warning. MainActivity hands the extra to window.__fsVerdict, which renders THAT
        // verdict with no server lookup (on-device privacy).
        int reqCode = convKey.hashCode();
        Intent open = new Intent(ctx, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        if (verdict != null) open.putExtra("fs_verdict", verdict.toString());
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(ctx, reqCode, open, flags);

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
            NotificationManagerCompat.from(ctx).notify(convKey, NOTIF_ID, b.build());   // stable string tag → updates in place
        } catch (SecurityException ignored) { /* POST_NOTIFICATIONS not granted yet */ }
    }

    static void ensureChannel(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // This name and description are what the person sees in Android's own
            // Settings > Notifications screen — the screen they visit to decide whether to
            // let FraudSafe interrupt them. Leaving it English-only asked a Hebrew-speaking
            // user to grant an important permission from a label they may not read.
            // Re-creating a channel with the SAME id updates the name and description in
            // place (importance and other user-tuned settings are preserved by Android), so
            // this follows a language toggle on the next call.
            boolean he = "he".equals(Prefs.lang(ctx));
            NotificationChannel ch = new NotificationChannel(
                    CH_ID, he ? "אזהרות הונאה" : "Scam warnings",
                    NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription(he
                    ? "מזהיר אותך כשהודעה או שיחה נכנסת נראית כמו הונאה."
                    : "Warns you when an incoming message or call looks like a scam.");
            ch.enableVibration(true);
            NotificationManager nm = ctx.getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }
}
