/* FraudSafe on-device signed-feed client (Phase 10, OFFLINE-03).
 *
 * Syncs the server's Ed25519-signed threat-feed bundle to the device, verifies it against a PINNED
 * public key before it is ever trusted, refuses unsigned and downgrade bundles, persists the
 * last-good copy, and reports honest staleness. This is the client half of URL-02/OFFLINE-03; the
 * server half is backend/feeds/ (build -> sign -> serve from memory).
 *
 * THE TRUST MODEL. The device does not trust the server. It trusts the PINNED KEY. The bundle
 * arrives over HTTPS from a host the user typed in themselves, which is exactly the position where
 * a wrong or hostile host is indistinguishable from the right one — so the signature, not the
 * transport, is what makes the data safe to score with. `verify()` runs over the EXACT bytes served,
 * never over a re-serialized parse, because re-serializing is how a signature check silently starts
 * validating something other than what arrived.
 *
 * FAIL CLOSED, ALWAYS. Every failure path keeps the last-good bundle and returns a reason:
 *   - WebCrypto has no Ed25519 (an old, un-updated Android WebView) -> refuse, never accept unverified;
 *   - signature does not verify -> refuse;
 *   - version <= the stored version -> refuse (replay / rollback, T-05-02);
 *   - oversized, malformed, or unreachable -> refuse.
 * A refusal is never an error the user sees. The device keeps scoring with the rules-only engine,
 * which is what it does today, and the staleness note tells the truth about how old its data is.
 *
 * URL HASHING IS THE LOAD-BEARING CONTRACT. `urlHash` MUST produce byte-identical output to
 * backend/detection/feed_intel._url_hash, or every lookup silently misses and the feed contributes
 * nothing while appearing to work. `new URL()` is deliberately NOT used: it percent-encodes path
 * characters and resolves dot segments, where Python's urlparse leaves them alone, so the two would
 * disagree on exactly the hostile URLs that matter most. The parser below mirrors urlparse's
 * splitting instead, and tests/test_feed_client_parity.py runs a shared corpus through BOTH runtimes
 * and fails the build on the first disagreement.
 *
 * Loads with no build step: CommonJS `require` under Node, or plain <script src> in the WebView
 * (publishes globalThis.FRAUDSAFE_FEED).
 */
"use strict";

(function (root, factory) {
  const mod = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.FRAUDSAFE_FEED = mod;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {

  // ---- the pin -------------------------------------------------------------
  // The public half of the key whose private half signs bundles server-side. Changing the server's
  // backend/feeds/bundle.py PINNED_PUBKEY_B64 without changing this one means every device silently
  // refuses every bundle forever — so tests/test_feed_client_parity.py reads BOTH constants and
  // fails the build if they differ. Do not "fix" a refusal by loosening verification.
  // Reassignable ONLY so tests can pin an in-test keypair, exactly as the Python suite reassigns
  // bundle.PINNED_PUBKEY_B64. It is read at verify time, never cached. Nothing in the app writes it;
  // an attacker able to write it already has script execution on this origin and does not need to.
  let PINNED_PUBKEY_B64 = "Vw9VzSrd/nQyRhMH+GpyiqJ7EcbCumJSepvgDBpHRi0=";

  const STORE_KEY = "fs_feed_bundle_v1";
  const MAX_BUNDLE_BYTES = 3 * 1024 * 1024;   // localStorage is ~5 MB/origin; refuse before we blow it
  const STALE_AFTER_DAYS = 7;                 // the server rebuilds on every boot; a week is generous
  const SIG_BYTES = 64;                       // Ed25519 detached signature length, exactly

  // ---- small helpers -------------------------------------------------------
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function subtle() {
    const c = (typeof globalThis !== "undefined" && globalThis.crypto) || null;
    return c && c.subtle ? c.subtle : null;
  }

  // ---- URL canonicalization (mirrors feed_intel._canonical EXACTLY) --------
  // Python: _normalize prepends http:// when there is no scheme; urlparse then yields a lowercased
  // hostname (userinfo and port stripped), a raw path, and a raw query. We split by hand rather than
  // use `new URL` so no re-encoding or dot-segment resolution can creep in.
  const HOST_OK = /^(?:[a-z0-9._-]+|\[[0-9a-f:]+\])$/;

  function splitUrl(url) {
    let s = String(url == null ? "" : url);
    if (!/^https?:\/\//i.test(s)) s = "http://" + s;          // _normalize
    const afterScheme = s.slice(s.indexOf("://") + 3);
    // The authority ends at the first '/', '?' or '#'.
    let end = afterScheme.length;
    for (let i = 0; i < afterScheme.length; i++) {
      const ch = afterScheme[i];
      if (ch === "/" || ch === "?" || ch === "#") { end = i; break; }
    }
    let authority = afterScheme.slice(0, end);
    const rest = afterScheme.slice(end);
    const at = authority.lastIndexOf("@");                     // strip userinfo
    if (at !== -1) authority = authority.slice(at + 1);
    let host = authority;
    if (host.startsWith("[")) {
      // Python's urlparse(...).hostname UNWRAPS an IPv6 literal — it returns "2001:db8::1", not
      // "[2001:db8::1]". That unwrapped form then fails url_intel._host's own `[a-z0-9._-]+` test
      // (colons), so the server hashes every IPv6 URL to "" and the bracketed branch of its regex
      // is unreachable. Mirror that exactly. Keeping the brackets here — the "obviously correct"
      // reading — made JS hash IPv6 URLs the server never hashes, which the parity gate caught.
      // Parity with the server is the contract; diverging to be "more right" breaks every lookup.
      const close = host.indexOf("]");
      host = close === -1 ? host.slice(1) : host.slice(1, close);
    } else {
      const colon = host.indexOf(":");                        // strip :port
      if (colon !== -1) host = host.slice(0, colon);
    }
    host = host.toLowerCase();
    // Split the remainder into path / query, dropping the fragment (urlparse keeps them apart).
    let path = rest, query = "";
    const hash = path.indexOf("#");
    if (hash !== -1) path = path.slice(0, hash);
    const q = path.indexOf("?");
    if (q !== -1) { query = path.slice(q + 1); path = path.slice(0, q); }
    return { host: host, path: path, query: query };
  }

  /** The validated host, or "" for anything that is not a plausible one (mirrors url_intel._host). */
  function host(url) {
    const p = splitUrl(url);
    return HOST_OK.test(p.host) ? p.host : "";
  }

  /** The canonical string both runtimes hash (mirrors feed_intel._canonical). "" when not a host. */
  function canonical(url) {
    const p = splitUrl(url);
    if (!HOST_OK.test(p.host)) return "";
    let canon = p.host + p.path.replace(/\/+$/, "");           // Python: (path or "").rstrip("/")
    if (p.query) canon += "?" + p.query;
    return canon;
  }

  /** SHA-256 hex of the canonical URL — the bundle's key. "" when the URL is not a host. */
  async function urlHash(url) {
    const canon = canonical(url);
    if (!canon) return "";
    const s = subtle();
    if (!s) return "";
    const digest = await s.digest("SHA-256", new TextEncoder().encode(canon));
    return Array.from(new Uint8Array(digest)).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  // ---- verification --------------------------------------------------------
  /** True iff `sig` is a valid Ed25519 signature over `bytes` under the PINNED key.
   *  Returns false — never throws, never "assume ok" — when Ed25519 is unavailable. */
  async function verifyBytes(bytes, sig) {
    const s = subtle();
    if (!s || sig.length !== SIG_BYTES) return false;
    try {
      const key = await s.importKey("raw", b64ToBytes(PINNED_PUBKEY_B64),
                                    { name: "Ed25519" }, false, ["verify"]);
      return await s.verify("Ed25519", key, sig, bytes) === true;
    } catch (e) {
      return false;         // no Ed25519 in this WebView, or a malformed key: refuse, keep last-good
    }
  }

  // ---- persistence ---------------------------------------------------------
  function storage() {
    try { return (typeof localStorage !== "undefined") ? localStorage : null; } catch (e) { return null; }
  }

  function loadStored() {
    const ls = storage();
    if (!ls) return null;
    try {
      const raw = ls.getItem(STORE_KEY);
      if (!raw) return null;
      const rec = JSON.parse(raw);
      if (!rec || typeof rec.version !== "number" || !rec.bundle_b64) return null;
      return rec;
    } catch (e) { return null; }
  }

  function persist(rec) {
    const ls = storage();
    if (!ls) return false;
    try { ls.setItem(STORE_KEY, JSON.stringify(rec)); return true; }
    catch (e) { return false; }   // quota exceeded / private mode: this cycle still works in memory
  }

  // ---- the live read model -------------------------------------------------
  const FEED = {
    version: 0,
    built_at: 0,
    cache: null,          // {sha256hex: dateadded_unix} — null until a bundle is verified
    entries: 0,
    status: "empty",      // empty | ok | stale
    detail: "no bundle yet"
  };

  function adopt(parsed) {
    FEED.version = parsed.version;
    FEED.built_at = parsed.built_at || 0;
    FEED.cache = parsed.url_hashes || {};
    FEED.entries = Object.keys(FEED.cache).length;
    refreshStaleness();
  }

  function ageDays() {
    if (!FEED.built_at) return null;
    return (Date.now() / 1000 - FEED.built_at) / 86400;
  }

  function refreshStaleness() {
    const age = ageDays();
    if (FEED.cache === null) { FEED.status = "empty"; FEED.detail = "no bundle yet"; return; }
    if (age !== null && age > STALE_AFTER_DAYS) {
      FEED.status = "stale";
      FEED.detail = "threat list is " + Math.floor(age) + " days old";
    } else {
      FEED.status = "ok";
      FEED.detail = "threat list v" + FEED.version + " (" + FEED.entries + " entries)";
    }
  }

  /** Restore the last-good bundle from storage WITHOUT re-verifying? No — re-verify.
   *  Local storage is not a trust boundary: anything with script access to the origin could have
   *  rewritten it. The stored bytes go through the same signature check as a fresh download. */
  async function restore() {
    const rec = loadStored();
    if (!rec) return { ok: false, reason: "nothing stored" };
    const bytes = b64ToBytes(rec.bundle_b64);
    const sig = b64ToBytes(rec.sig_b64 || "");
    if (!(await verifyBytes(bytes, sig))) {
      const ls = storage();
      if (ls) { try { ls.removeItem(STORE_KEY); } catch (e) { /* best effort */ } }
      return { ok: false, reason: "stored bundle failed verification — discarded" };
    }
    let parsed;
    try { parsed = JSON.parse(new TextDecoder().decode(bytes)); }
    catch (e) { return { ok: false, reason: "stored bundle is not valid JSON" }; }
    adopt(parsed);
    return { ok: true, version: FEED.version, entries: FEED.entries };
  }

  /** Fetch -> verify -> version-check -> adopt -> persist. Never throws; returns a reason on refusal. */
  async function sync(apiBase, fetchImpl) {
    const f = fetchImpl || (typeof fetch !== "undefined" ? fetch : null);
    if (!f) return { ok: false, reason: "no fetch available" };
    const base = String(apiBase || "").replace(/\/+$/, "");
    let bytes, sig;
    try {
      const [rb, rs] = await Promise.all([f(base + "/api/feed-bundle"), f(base + "/api/feed-bundle.sig")]);
      if (!rb.ok || !rs.ok) return { ok: false, reason: "server has no bundle yet" };
      bytes = new Uint8Array(await rb.arrayBuffer());
      sig = new Uint8Array(await rs.arrayBuffer());
    } catch (e) {
      return { ok: false, reason: "unreachable" };          // offline is normal, not an error
    }
    if (bytes.length > MAX_BUNDLE_BYTES) return { ok: false, reason: "bundle too large — refused" };
    if (!(await verifyBytes(bytes, sig))) {
      return { ok: false, reason: "signature did not verify — refused" };
    }
    let parsed;
    try { parsed = JSON.parse(new TextDecoder().decode(bytes)); }
    catch (e) { return { ok: false, reason: "bundle is not valid JSON — refused" }; }
    if (!parsed || typeof parsed.version !== "number") {
      return { ok: false, reason: "bundle has no version — refused" };
    }
    // Version-monotonic downgrade refusal (OFFLINE-03 / T-05-02). A validly-signed OLD bundle is
    // still an attack: it rolls the device back to before a scam URL was known.
    if (parsed.version <= FEED.version) {
      return { ok: false, reason: "not newer than v" + FEED.version + " — refused" };
    }
    adopt(parsed);
    persist({ version: parsed.version, bundle_b64: bytesToB64(bytes), sig_b64: bytesToB64(sig) });
    return { ok: true, version: FEED.version, entries: FEED.entries };
  }

  /** Is this exact URL in the verified feed? Returns its dateadded unix ts, or null.
   *  Pure cache read — never fetches, never verifies, safe on the verdict path. */
  async function lookup(url) {
    if (!FEED.cache) return null;
    const h = await urlHash(url);
    if (!h) return null;
    const ts = FEED.cache[h];
    return typeof ts === "number" ? ts : null;
  }

  function state() {
    refreshStaleness();
    return { version: FEED.version, built_at: FEED.built_at, entries: FEED.entries,
             status: FEED.status, detail: FEED.detail, age_days: ageDays() };
  }

  function _reset() {                       // tests only
    FEED.version = 0; FEED.built_at = 0; FEED.cache = null; FEED.entries = 0;
    FEED.status = "empty"; FEED.detail = "no bundle yet";
  }

  return {
    get PINNED_PUBKEY_B64() { return PINNED_PUBKEY_B64; },
    set PINNED_PUBKEY_B64(v) { PINNED_PUBKEY_B64 = String(v || ""); },
    STALE_AFTER_DAYS: STALE_AFTER_DAYS,
    MAX_BUNDLE_BYTES: MAX_BUNDLE_BYTES,
    canonical: canonical,
    host: host,
    urlHash: urlHash,
    verifyBytes: verifyBytes,
    restore: restore,
    sync: sync,
    lookup: lookup,
    state: state,
    _reset: _reset
  };
});
