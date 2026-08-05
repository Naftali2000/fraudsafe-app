package com.fraudsafe.app;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The "we could not check this" channel — FIX-11.
 *
 * Scanner sends every captured message to the user's own server for a verdict. When
 * that round trip fails there is no verdict, and the pre-FIX-11 code simply returned:
 * no notification, no error, nothing. To the person being scammed, a message that was
 * never checked looked exactly like a message that came back clean. Silence read as
 * safety, which is the one thing it must never do.
 *
 * WHY THIS IS NOT ONE NOTIFICATION PER MESSAGE. The naive fix — "couldn't check this
 * message" each time — fires for EVERY incoming message from every monitored app
 * (MsgNotificationListener watches an allow-list of messengers) for as long as the
 * phone is offline. On a commute through a dead zone that is a notification storm,
 * and a storm is worse than the silence it replaces: people learn to swipe FraudSafe
 * away, and then the real scam warning gets swiped away with it.
 *
 * So the degraded state is ONE notification, in ONE slot, updated in place:
 *
 *   - a dedicated LOW-importance channel, separate from the scam-warning channel, so
 *     it never buzzes, never heads-up, and can never be mistaken for an alarm;
 *   - a single fixed tag + id, so N failures update one notification instead of
 *     stacking N of them — this is the anti-storm property, and it is what the
 *     device test exercises;
 *   - a count of DISTINCT conversations that went unchecked, so the number the person
 *     reads is honest rather than inflated by a messenger re-posting the same chat;
 *   - cleared the moment a scan succeeds again.
 *
 * It also distinguishes WHY, because the remedies are different and a person cannot
 * act on "something went wrong": no connection (wait / find signal), rejected
 * credentials (reconnect in the app — otherwise live protection is off forever and
 * nothing ever says so), or the server itself erroring.
 *
 * What this deliberately does NOT do: score the message on-device. The compiled engine
 * ships in the APK at assets/public/static/detection/, but reaching it needs a JS
 * runtime in this service or a Java port of 169 generated regexes — a third dialect
 * after Python re and JS RegExp, and a third arm on the parity gate. That is a project,
 * not a fix, and it is assessed in the PR rather than half-done here. Until it exists,
 * an unreachable server means the person is TOLD they are unprotected instead of being
 * quietly left to assume they are protected.
 */
final class LiveStatus {

    private static final String CH_ID = "fraudsafe_status";
    /** Fixed tag + id: every update lands in the SAME notification slot. */
    private static final String TAG = "fraudsafe-live-status";
    private static final int NOTIF_ID = 2;          // Scanner's scam warnings use id 1 + a per-chat tag

    static final int REASON_OFFLINE = 1;            // request never reached the server
    static final int REASON_AUTH    = 2;            // 401/403 — credentials rejected
    static final int REASON_SERVER  = 3;            // reached it, but it answered with an error

    /** Distinct conversations that went unchecked. Bounded: a stuck phone must not grow this forever. */
    private static final Set<String> UNCHECKED = ConcurrentHashMap.newKeySet();
    private static final int MAX_TRACKED = 200;

    private static final AtomicInteger SHOWN_COUNT  = new AtomicInteger(-1);
    private static final AtomicInteger SHOWN_REASON = new AtomicInteger(0);
    private static final AtomicLong    LAST_POST    = new AtomicLong(0);
    /** Re-post at most this often when neither the count nor the reason changed. */
    private static final long QUIET_MS = 10_000L;

    private LiveStatus() { }

    /**
     * A scan could not get a verdict. Records the conversation and shows (or updates)
     * the single offline notice.
     *
     * @param key    stable conversation key, so a messenger re-posting the same chat is
     *               counted once rather than inflating the number the person reads
     * @param reason one of REASON_*
     */
    static void unreachable(Context ctx, String key, int reason) {
        if (UNCHECKED.size() < MAX_TRACKED) UNCHECKED.add(key == null ? "?" : key);
        int count = UNCHECKED.size();

        // Post when there is something new to say (another chat went unchecked, or the
        // reason changed), otherwise at most once per QUIET_MS. Same slot either way —
        // this throttle saves churn, it is not what prevents the storm.
        boolean changed = SHOWN_COUNT.getAndSet(count) != count
                       || SHOWN_REASON.getAndSet(reason) != reason;
        long now = System.currentTimeMillis();
        if (!changed && (now - LAST_POST.get()) < QUIET_MS) return;
        LAST_POST.set(now);

        show(ctx, count, reason);
    }

    /**
     * A scan reached the server and got a verdict — live protection is working again.
     * Clears the notice and the unchecked tally.
     */
    static void reachable(Context ctx) {
        if (UNCHECKED.isEmpty() && SHOWN_COUNT.get() < 0) return;   // nothing to undo — stay cheap
        UNCHECKED.clear();
        SHOWN_COUNT.set(-1);
        SHOWN_REASON.set(0);
        LAST_POST.set(0);
        try {
            NotificationManagerCompat.from(ctx).cancel(TAG, NOTIF_ID);
        } catch (Exception ignored) { }
    }

    private static void show(Context ctx, int count, int reason) {
        ensureChannel(ctx);
        boolean he = "he".equals(Prefs.lang(ctx));

        String title = he ? "⚠ ההגנה בזמן אמת מושבתת" : "⚠ Live protection is offline";

        String body;
        String action;
        if (reason == REASON_AUTH) {
            body = he
                ? "FraudSafe לא הצליח להזדהות מול השרת שלך, ולכן " + count
                  + " " + (count == 1 ? "הודעה או שיחה" : "הודעות או שיחות") + " לא נבדקו."
                : "FraudSafe couldn't sign in to your server, so " + count
                  + (count == 1 ? " incoming message or call was" : " incoming messages or calls were")
                  + " not checked.";
            action = he ? "פתח את FraudSafe והתחבר מחדש." : "Open FraudSafe and reconnect.";
        } else if (reason == REASON_SERVER) {
            body = he
                ? "השרת של FraudSafe אינו מגיב, ולכן " + count
                  + " " + (count == 1 ? "הודעה או שיחה" : "הודעות או שיחות") + " לא נבדקו."
                : "Your FraudSafe server isn't responding, so " + count
                  + (count == 1 ? " incoming message or call was" : " incoming messages or calls were")
                  + " not checked.";
            action = he ? "ייתכן שהשרת אינו זמין זמנית." : "It may be temporarily down.";
        } else {
            body = he
                ? "FraudSafe לא הצליח להתחבר לשרת שלך, ולכן " + count
                  + " " + (count == 1 ? "הודעה או שיחה" : "הודעות או שיחות") + " לא נבדקו."
                : "FraudSafe couldn't reach your server, so " + count
                  + (count == 1 ? " incoming message or call was" : " incoming messages or calls were")
                  + " not checked.";
            action = he ? "בדוק את חיבור האינטרנט." : "Check your internet connection.";
        }
        // Said plainly, because this is the whole point of the notification: the person
        // must not read FraudSafe's silence as "nothing was wrong".
        String warn = he
            ? "הודעות שלא נבדקו אינן בהכרח בטוחות."
            : "Unchecked messages have not been cleared as safe.";
        String bodyText = body + "\n\n➤ " + action + "\n" + warn;

        Intent open = new Intent(ctx, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(ctx, TAG.hashCode(), open, flags);

        NotificationCompat.Builder b = new NotificationCompat.Builder(ctx, CH_ID)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(bodyText))
                .setColor(Color.rgb(148, 163, 184))     // slate: a status, not an alarm
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setOnlyAlertOnce(true)                 // updates must never re-buzz
                .setShowWhen(false)
                .setAutoCancel(false)                   // tapping opens the app; the state is still true
                .setContentIntent(pi);

        try {
            NotificationManagerCompat.from(ctx).notify(TAG, NOTIF_ID, b.build());
        } catch (SecurityException ignored) { /* POST_NOTIFICATIONS not granted yet */ }
    }

    /**
     * A separate LOW-importance channel from the scam warnings, so the person can silence
     * "you are offline" without silencing "this is a scam" — and so this can never buzz
     * or heads-up its way into looking like an alarm.
     */
    static void ensureChannel(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            boolean he = "he".equals(Prefs.lang(ctx));
            NotificationChannel ch = new NotificationChannel(
                    CH_ID, he ? "מצב ההגנה" : "Protection status",
                    NotificationManager.IMPORTANCE_LOW);
            ch.setDescription(he
                    ? "מודיע לך כאשר FraudSafe אינו מצליח לבדוק הודעות נכנסות."
                    : "Tells you when FraudSafe cannot check incoming messages.");
            ch.enableVibration(false);
            ch.setSound(null, null);
            NotificationManager nm = ctx.getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }
}
