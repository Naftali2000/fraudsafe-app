package com.fraudsafe.app;

import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import androidx.activity.OnBackPressedCallback;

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
        installBackHandler();
        handleShare(getIntent());
        handleVerdict(getIntent());
    }

    /**
     * Hardware Back must walk BACK through the app's screens, not drop out of the app on
     * the first press. The web layer keeps its own screen history (history.pushState per
     * navigation + a popstate handler; see app.html go()/navTo()/boot()). Capacitor does
     * NOT bridge the Android back button to that history on its own, so without this the
     * press falls straight through to "leave the app" — which is exactly the reported bug.
     *
     * We register an OnBackPressedCallback (correct on Android 13+ predictive back too):
     * if the WebView can go back, go back one entry — that fires popstate and the app
     * navigates to the previous section. Only when it cannot (already at the home screen)
     * do we disable ourselves and re-dispatch, letting the default behaviour leave the app.
     */
    private void installBackHandler() {
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                android.webkit.WebView wv = (bridge != null) ? bridge.getWebView() : null;
                if (wv != null && wv.canGoBack()) {
                    wv.goBack();
                } else {
                    setEnabled(false);
                    getOnBackPressedDispatcher().onBackPressed();
                }
            }
        });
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
        // jsQuote() produces a safely escaped JS string literal (LO-02: incl. the
        // Unicode line/paragraph separators org.json.JSONObject.quote leaves raw).
        deliver("window.__fsShare(" + jsQuote(text) + ")", 0);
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
        deliver("window.__fsVerdict(" + jsQuote(vj) + ")", 0);
    }

    /**
     * Quote a string into a JS string literal for evaluateJavascript(). org.json's
     * JSONObject.quote() emits valid JSON, which permits a RAW U+2028 LINE SEPARATOR or
     * U+2029 PARAGRAPH SEPARATOR inside a string; a pre-ES2019 JS parser treats either as
     * a line terminator and throws a SyntaxError when the quoted text is spliced into the
     * expression handed to evaluateJavascript(). Each is rewritten to its six-character
     * JavaScript unicode-escape (valid in JSON and JS alike), so no raw separator ever
     * reaches the JS string literal regardless of what an attacker-controlled
     * content_preview / shared text contains (LO-02, defense-in-depth).
     */
    private static String jsQuote(String s) {
        String q = JSONObject.quote(s);
        // Matched by CODE POINT so no raw separator character appears in this source file.
        StringBuilder out = new StringBuilder(q.length());
        for (int i = 0; i < q.length(); i++) {
            char c = q.charAt(i);
            if (c == 0x2028) out.append("\\u2028");
            else if (c == 0x2029) out.append("\\u2029");
            else out.append(c);
        }
        return out.toString();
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
