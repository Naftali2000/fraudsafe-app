package com.fraudsafe.app;

import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.telecom.Call;
import android.telecom.CallScreeningService;

import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Incoming-call defense. Once the user grants FraudSafe the call-screening role,
 * Android hands us the caller's number BEFORE the phone rings. We check it
 * against the user's (and their family guardian's) blocklist on the server and
 * silently reject known scam numbers.
 *
 * This never accesses call audio — Android forbids that for third-party apps,
 * and recording a call without consent is illegal in many places. Number
 * screening is the sanctioned, safe boundary.
 *
 * FAIL OPEN, ALWAYS. A legitimate call must never be lost because our server was
 * slow, unreachable, or threw. Three separate things enforce that here:
 *
 *   1. We respond off the main thread. onScreenCall arrives on the main thread,
 *      so the previous Thread.join(4000) froze the UI thread of the app process
 *      for up to four seconds on every incoming call — an ANR waiting to happen
 *      on the cheap, slow handsets this app exists for.
 *   2. A watchdog responds "allow" if the lookup has not finished within
 *      DECISION_BUDGET_MS, comfortably inside the framework's own screening
 *      window. Whoever gets there first wins; RESPONDED makes it exactly once,
 *      because responding twice to one call is an IllegalStateException.
 *   3. We catch Throwable, not Exception. Details.getCallDirection() is API 29+
 *      while minSdk is 24, so on Android 7-9 the old code threw NoSuchMethodError
 *      — an Error, which `catch (Exception)` does NOT catch. The screener died
 *      before ever calling respondToCall, on exactly the ageing phones our users
 *      are most likely to be holding. SDK_INT now guards the call site.
 */
public class CallScreener extends CallScreeningService {

    /** Well inside the framework's screening window, so we answer rather than get timed out. */
    private static final long DECISION_BUDGET_MS = 3_000L;

    private static final ExecutorService POOL = Executors.newFixedThreadPool(2);

    @Override
    public void onScreenCall(Call.Details details) {
        final AtomicBoolean responded = new AtomicBoolean(false);
        final Handler main = new Handler(Looper.getMainLooper());

        // (2) The watchdog. Posted BEFORE any work that could throw, so a crash on the
        //     path below still lets the call ring through instead of stranding it.
        final Runnable watchdog = () -> respond(details, responded, false);
        main.postDelayed(watchdog, DECISION_BUDGET_MS);

        String number = null;
        boolean incoming = false;
        try {
            if (details.getHandle() != null) number = details.getHandle().getSchemeSpecificPart();
            incoming = isIncoming(details);
        } catch (Throwable ignored) { /* (3) fall through and allow */ }

        if (number == null || number.isEmpty() || !incoming) {
            main.removeCallbacks(watchdog);
            respond(details, responded, false);
            return;
        }

        final String num = number;
        POOL.execute(() -> {
            JSONObject verdict = null;
            try {
                verdict = Scanner.screenNumber(getApplicationContext(), num);
            } catch (Throwable ignored) { /* fail open */ }
            main.removeCallbacks(watchdog);                 // Handler is thread-safe
            boolean block = Scanner.isBlockingVerdict(verdict);
            if (block) {
                // Tell the person WHY their phone stayed quiet, using the verdict we already
                // hold. This used to route a synthesised English sentence back through
                // Scanner.scan() as if it were an incoming message — the server scored that
                // sentence (usually "safe"), should_alert came back false, and the blocked
                // call was silently swallowed with no notification at all.
                try { Scanner.alertBlockedCall(getApplicationContext(), num, verdict); }
                catch (Throwable ignored) { }
            }
            respond(details, responded, block);
        });
    }

    /**
     * Details.getCallDirection() is API 29+. Below that a CallScreeningService is only
     * ever invoked for incoming calls, so the missing API is not ambiguity — it is the
     * answer. The SDK_INT guard keeps the 29-only call site from being reached on older
     * runtimes (the constant itself is a compile-time int and inlines safely).
     */
    private static boolean isIncoming(Call.Details details) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return true;
        return details.getCallDirection() == Call.Details.DIRECTION_INCOMING;
    }

    /** Exactly one response per call, from whichever path arrives first. */
    private void respond(Call.Details details, AtomicBoolean responded, boolean block) {
        if (!responded.compareAndSet(false, true)) return;
        CallResponse.Builder b = new CallResponse.Builder();
        if (block) {
            b.setDisallowCall(true);
            b.setRejectCall(true);
            b.setSkipCallLog(false);        // the person can still see who tried
            b.setSkipNotification(false);
        }
        try {
            respondToCall(details, b.build());
        } catch (Throwable ignored) { /* already gone / responded — nothing left to do */ }
    }
}
