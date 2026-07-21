package com.fraudsafe.app;

import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import com.getcapacitor.BridgeActivity;

import org.json.JSONObject;

/**
 * FraudSafe main activity.
 *
 * Adds a "share target": any text shared to FraudSafe from another app
 * (WhatsApp, Messages, Gmail, a browser…) is handed to the web UI, which
 * opens the scanner and analyzes it immediately. The text is processed in
 * memory only — nothing is stored beyond the normal (encrypted, truncated)
 * scan log, and no background listening of any kind takes place.
 */
public class MainActivity extends BridgeActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        registerPlugin(FraudSafeShield.class);
        super.onCreate(savedInstanceState);
        handleShare(getIntent());
        handleVerdict(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShare(intent);
        handleVerdict(intent);
    }

    private void handleShare(Intent intent) {
        if (intent == null || !Intent.ACTION_SEND.equals(intent.getAction())) return;
        String type = intent.getType();
        if (type == null || !type.startsWith("text/")) return;
        String text = intent.getStringExtra(Intent.EXTRA_TEXT);
        if (text == null || text.trim().isEmpty()) return;
        // Pass the FULL JS expression; deliver() no longer wraps it in __fsShare.
        // JSONObject.quote produces a safely escaped JS string literal.
        deliver("window.__fsShare(" + JSONObject.quote(text) + ")", 0);
    }

    /**
     * A tapped warning notification carries the verdict JSON in the "fs_verdict"
     * extra (Scanner sets it). Hand it straight to the WebView's window.__fsVerdict,
     * which renders THAT specific verdict's detail view directly from the JSON — no
     * server lookup, no re-scan (D-08 on-device privacy). It is evaluated as its own
     * expression, NOT wrapped in __fsShare, so its boolean return is never coerced
     * into a fresh POST /api/analyze that would overwrite the correct verdict.
     */
    private void handleVerdict(Intent intent) {
        if (intent == null) return;
        String vj = intent.getStringExtra("fs_verdict");
        if (vj == null || vj.isEmpty()) return;
        deliver("window.__fsVerdict(" + JSONObject.quote(vj) + ")", 0);
    }

    /**
     * Retry until the web app has booted, then evaluate the given JS expression.
     * Generalized: it runs the FULL expression passed in (window.__fsShare(...) for
     * a shared text, window.__fsVerdict(...) for a tapped-alert verdict) — it does
     * NOT hardcode a __fsShare wrapper, so a verdict is rendered directly and never
     * double-wrapped. The ?'ok':'no' truthy probe is only the "WebView booted"
     * signal that ends the retry loop.
     */
    private void deliver(final String expr, final int attempt) {
        if (attempt > 20) return;
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (bridge == null || bridge.getWebView() == null) {
                deliver(expr, attempt + 1);
                return;
            }
            bridge.getWebView().evaluateJavascript(
                "(function(){try{return (" + expr + ")?'ok':'no'}catch(e){return 'no'}})()",
                value -> {
                    if (value == null || !value.contains("ok")) deliver(expr, attempt + 1);
                });
        }, attempt == 0 ? 600 : 700);
    }
}
