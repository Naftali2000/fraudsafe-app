package com.fraudsafe.app;

import android.telecom.Call;
import android.telecom.CallScreeningService;

/**
 * Incoming-call defense. Once the user grants FraudSafe the call-screening role,
 * Android hands us the caller's number BEFORE the phone rings. We check it
 * against the user's (and their family guardian's) blocklist on the server and
 * silently reject known scam numbers.
 *
 * This never accesses call audio — Android forbids that for third-party apps,
 * and recording a call without consent is illegal in many places. Number
 * screening is the sanctioned, safe boundary. On any error we fail OPEN so a
 * legitimate call is never blocked by mistake.
 */
public class CallScreener extends CallScreeningService {

    @Override
    public void onScreenCall(Call.Details details) {
        boolean block = false;
        try {
            String number = null;
            if (details.getHandle() != null) number = details.getHandle().getSchemeSpecificPart();
            if (number != null && details.getCallDirection() == Call.Details.DIRECTION_INCOMING) {
                final String num = number;
                final boolean[] result = {false};
                Thread t = new Thread(() -> result[0] = Scanner.isBlockedNumber(getApplicationContext(), num));
                t.start();
                t.join(4000);              // short wait; if the server is slow we let the call through
                block = result[0];
                if (block) Scanner.scan(getApplicationContext(), "call|" + num, "call", num,
                        "Incoming call from a number on your scam blocklist: " + num, "Call");
            }
        } catch (Exception ignored) { }

        CallResponse.Builder b = new CallResponse.Builder();
        if (block) {
            b.setDisallowCall(true);
            b.setRejectCall(true);
            b.setSkipCallLog(false);
            b.setSkipNotification(false);
        }
        respondToCall(details, b.build());
    }
}
