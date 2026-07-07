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
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShare(intent);
    }

    private void handleShare(Intent intent) {
        if (intent == null || !Intent.ACTION_SEND.equals(intent.getAction())) return;
        String type = intent.getType();
        if (type == null || !type.startsWith("text/")) return;
        String text = intent.getStringExtra(Intent.EXTRA_TEXT);
        if (text == null || text.trim().isEmpty()) return;
        // JSONObject.quote produces a safely escaped JS string literal.
        deliver(JSONObject.quote(text), 0);
    }

    /** Retry until the web app has booted and accepts the shared text. */
    private void deliver(final String quoted, final int attempt) {
        if (attempt > 20) return;
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (bridge == null || bridge.getWebView() == null) {
                deliver(quoted, attempt + 1);
                return;
            }
            bridge.getWebView().evaluateJavascript(
                "(function(){try{return window.__fsShare&&window.__fsShare(" + quoted + ")?'ok':'no'}catch(e){return 'no'}})()",
                value -> {
                    if (value == null || !value.contains("ok")) deliver(quoted, attempt + 1);
                });
        }, attempt == 0 ? 600 : 700);
    }
}
