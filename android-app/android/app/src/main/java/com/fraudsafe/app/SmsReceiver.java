package com.fraudsafe.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.telephony.SmsMessage;

/**
 * Live SMS monitor. Catches incoming text messages the instant they arrive and
 * scans them, so a smishing text is flagged before the person opens it.
 * Multipart messages from the same sender are stitched back together.
 */
public class SmsReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        try {
            if (intent == null || !"android.provider.Telephony.SMS_RECEIVED".equals(intent.getAction()))
                return;
            if (!Prefs.enabled(context)) return;

            Bundle bundle = intent.getExtras();
            if (bundle == null) return;
            Object[] pdus = (Object[]) bundle.get("pdus");
            if (pdus == null || pdus.length == 0) return;
            String format = bundle.getString("format");

            StringBuilder body = new StringBuilder();
            String sender = null;
            for (Object pdu : pdus) {
                SmsMessage sms = (android.os.Build.VERSION.SDK_INT >= 23 && format != null)
                        ? SmsMessage.createFromPdu((byte[]) pdu, format)
                        : SmsMessage.createFromPdu((byte[]) pdu);
                if (sms == null) continue;
                if (sender == null) sender = sms.getOriginatingAddress();
                body.append(sms.getMessageBody());
            }
            String text = body.toString();
            if (text.trim().isEmpty()) return;

            Scanner.scan(context.getApplicationContext(), "text", sender, text, "SMS");
        } catch (Exception ignored) { }
    }
}
