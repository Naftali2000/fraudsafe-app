package com.fraudsafe.app;

import android.app.Notification;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.util.HashMap;
import java.util.Map;

/**
 * Live message monitor. Once the user grants "Notification access", this reads
 * incoming notifications from messaging / email / social apps as they arrive and
 * scans their text through the FraudSafe engine — the single legitimate way to
 * watch nearly every communication channel at once.
 *
 * It only looks at an allow-list of communication apps, ignores its own and
 * ongoing/group-summary notifications, and never touches stored message history.
 */
public class MsgNotificationListener extends NotificationListenerService {

    // package -> (human label, verdict channel)
    private static final Map<String, String[]> APPS = new HashMap<>();
    static {
        APPS.put("com.whatsapp",                     new String[]{"WhatsApp", "social"});
        APPS.put("com.whatsapp.w4b",                 new String[]{"WhatsApp", "social"});
        APPS.put("org.telegram.messenger",           new String[]{"Telegram", "social"});
        APPS.put("org.thunderdog.challegram",        new String[]{"Telegram", "social"});
        APPS.put("com.facebook.orca",                new String[]{"Messenger", "social"});
        APPS.put("com.instagram.android",            new String[]{"Instagram", "social"});
        APPS.put("com.snapchat.android",             new String[]{"Snapchat", "social"});
        APPS.put("com.viber.voip",                   new String[]{"Viber", "social"});
        APPS.put("org.telegram.plus",                new String[]{"Telegram", "social"});
        APPS.put("com.google.android.gm",            new String[]{"Gmail", "email"});
        APPS.put("com.microsoft.office.outlook",     new String[]{"Outlook", "email"});
        APPS.put("com.google.android.apps.messaging",new String[]{"Messages", "text"});
        APPS.put("com.android.messaging",            new String[]{"Messages", "text"});
        APPS.put("com.samsung.android.messaging",    new String[]{"Messages", "text"});
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        try {
            if (sbn == null) return;
            String pkg = sbn.getPackageName();
            String[] meta = APPS.get(pkg);
            if (meta == null) return;                       // not a monitored app
            Notification n = sbn.getNotification();
            if (n == null) return;
            if ((n.flags & Notification.FLAG_ONGOING_EVENT) != 0) return;
            if ((n.flags & Notification.FLAG_GROUP_SUMMARY) != 0) return;

            Bundle x = n.extras;
            if (x == null) return;
            CharSequence sender = x.getCharSequence(Notification.EXTRA_TITLE);
            CharSequence text = x.getCharSequence(Notification.EXTRA_BIG_TEXT);
            if (text == null) text = x.getCharSequence(Notification.EXTRA_TEXT);
            if (text == null) {
                CharSequence[] lines = x.getCharSequenceArray(Notification.EXTRA_TEXT_LINES);
                if (lines != null && lines.length > 0) text = lines[lines.length - 1];
            }
            if (text == null) return;

            Scanner.scan(getApplicationContext(), meta[1],
                    sender == null ? null : sender.toString(),
                    text.toString(), meta[0]);
        } catch (Exception ignored) { }
    }

    @Override
    public void onNotificationRemoved(StatusBarNotification sbn) { /* not needed */ }
}
