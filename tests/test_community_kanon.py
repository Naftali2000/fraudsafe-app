"""FraudSafe community-feed k-anonymity invariants (LEARN-04 + LEARN-05, Phase 7 Plan 03).

The `/api/community` feed is the ONE place the app publishes cross-device
aggregates to the public internet. Before this plan it shipped a fabricated
"+38% today" demo feed (a CLAUDE.md honesty violation); this test is the
executable contract for the honest replacement. It pins, as invariants a
promise cannot, the properties that make a real community feed safe to publish:

  • K-ANON SURFACING (LEARN-05 / D-11): a scam family — or a social-engineering
    tactic — surfaces ONLY once >= k = 5 DISTINCT reporting devices have seen it.
    Below k the feed says status "not_enough_data" (the honest-unknown idiom that
    mirrors /api/metrics `available:false`), NEVER a fabricated number (D-08).
  • DISTINCT-DEVICE COUNT (D-05 / T-07-12): the feed counts DISTINCT salted device
    pseudonyms, not report volume — one device reporting five times can never
    inflate a trend past the threshold on its own.
  • NO RAW TEXT ON THE FEED PLANE (D-10 / T-07-13, canary-enforced): the served
    aggregate AND the persisted community ledger carry only salted hex, public
    SSOT family/tactic ids + SSOT labels, counts, and coarse ages — never a
    message-derived string. Each report is fed a unique canary phrase and we prove
    it appears nowhere in the response nor in the persisted community ledger.
  • BOTH AXES THIS PHASE (D-07): family AND tactic trends ship together, same
    salted / k=5-gated / aggregate-only mechanism; tactic extraction is
    INDEPENDENT of the (client-supplied, often-None) family field.
  • SPAM SUPPRESSION (T-07-17): a `class: spam` family with >= 5 devices does NOT
    appear in the threat feed (mirror of the should_alert spam mute).
  • COARSE FRESHNESS (T-07-14): `as_of` is a coarse bucket, never an exact
    per-reporter timestamp that could de-anonymize a small bucket.

Plain-assert, dual-entry (run() + def test_*), DATA_DIR-isolated before importing
backend, mirroring tests/test_review_export.py.

Run standalone:   py tests/test_community_kanon.py
Or with pytest:   py -m pytest tests/test_community_kanon.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

# Isolation seam — MUST run before importing backend (FRAUDSAFE_DATA_DIR is read
# at import time), and no stray API key can turn anything into a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-kanon-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Phase 8 (BACKEND-01): this suite exercises REAL store operations, which are now
# Postgres-backed. It skips loudly without FRAUDSAFE_DATABASE_URL; CI always sets one.
import dbtest  # noqa: E402

import backend.detection.adaptive as adaptive                       # noqa: E402
from backend import security                                        # noqa: E402
from backend.detection._generated.taxonomy import (                 # noqa: E402
    FAMILY_BY_ID,
    TACTIC_SIGNALS,
)

# Real SSOT ids so the surfacing / suppression cases exercise the public labels.
FRAUD_FAMILY = next(fid for fid, f in FAMILY_BY_ID.items() if f.get("class") == "fraud")
SPAM_FAMILY = next(fid for fid, f in FAMILY_BY_ID.items() if f.get("class") == "spam")

# A coarse-freshness enum — as_of must be one of these buckets, never a raw epoch.
COARSE = {"today", "this_week", "this_month", "older"}

# Text with ZERO tactic-regex triggers, so a family-only case does not also
# populate the tactic axis (kept deliberately nonsensical).
PLAIN = "wombat plorbat zigzwritten znamuko blorptuple"
# A phrase whose only social-engineering signal is urgency ("urgent" / "act now").
URGENT = "This is urgent, act now before it is gone"


# ---- helpers ---------------------------------------------------------------
def _pristine():
    """A pristine adaptive singleton on a throwaway data dir (mirrors
    eval_harness._reset_adaptive) AND rebinds the module singleton so the
    call-time `from .detection.adaptive import MODEL` inside the endpoint reads
    THIS ledger."""
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-kanon-"))
    adaptive._DATA_DIR = d
    adaptive._MODEL_FILE = d / "adaptive_model.json"
    m = adaptive.AdaptiveModel()
    adaptive.MODEL = m
    return m, d


class _FakeClient:
    def __init__(self, host: str) -> None:
        self.host = host


class _FakeRequest:
    """Duck-typed Request — the endpoint only reads request.client.host."""
    def __init__(self, host: str = "127.0.0.1") -> None:
        self.client = _FakeClient(host)


def _serve(lang: str = "en"):
    """Call the real /api/community handler function directly (aggregate-only,
    unauthenticated) and return its JSON dict."""
    from backend.main import community
    return community(_FakeRequest(), lang=lang)


def _walk_strings(obj):
    """Every string VALUE anywhere in a JSON-ish structure. Dict KEYS are the
    fixed response schema (trends/status/axis/key/label/count/as_of), not
    message-derived content — the separate canary sweep over the whole JSON
    already proves no raw text hides in a key."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _walk_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _walk_strings(v)


def _persisted_feed_blob() -> str:
    """The persisted community ledger sub-structures as plaintext JSON (decrypted
    if encrypted). Scoped to the FEED plane (community + community_tactics) — the
    detection plane (weights/vocab/pending) legitimately holds message-derived
    indicators and is a separate, already-encrypted concern."""
    raw = adaptive._MODEL_FILE.read_bytes()
    try:
        plain = security.decrypt(raw)
        plain = plain.decode("utf-8") if isinstance(plain, (bytes, bytearray)) else plain
    except Exception:
        plain = raw.decode("utf-8", "replace")
    d = json.loads(plain)
    return (json.dumps(d.get("community", {}), ensure_ascii=False)
            + json.dumps(d.get("community_tactics", {}), ensure_ascii=False))


def _items(trends, axis):
    return [t for t in trends if t.get("axis") == axis]


def _item_shape_ok(it) -> bool:
    """Every surfaced item carries ONLY {axis, key, label, count, as_of} with an
    SSOT key, the matching SSOT label, an int count, and a coarse as_of."""
    if set(it.keys()) != {"axis", "key", "label", "count", "as_of"}:
        return False
    if it["axis"] == "family":
        if it["key"] not in FAMILY_BY_ID or it["label"] != FAMILY_BY_ID[it["key"]]["name"]:
            return False
    elif it["axis"] == "tactic":
        if it["key"] not in TACTIC_SIGNALS or it["label"] != TACTIC_SIGNALS[it["key"]][2]:
            return False
    else:
        return False
    return isinstance(it["count"], int) and it["as_of"] in COARSE


# ---- invariants ------------------------------------------------------------
def test_below_k_not_enough():
    """4 distinct devices — and, separately, ONE device reporting 5 times — both
    stay below the surfacing threshold: no family item, endpoint honest-unknown."""
    m, _ = _pristine()
    for i in range(4):                                    # 4 < k
        m.ingest_report(PLAIN, family=FRAUD_FAMILY, device_id=f"dev{i}")
    trends = m.community_trends(k=5, window_days=30)
    assert _items(trends, "family") == [], "4 distinct devices must NOT surface a family"
    resp = _serve()
    assert resp["status"] == "not_enough_data", "below k the endpoint must be honest-unknown"
    assert resp["trends"] == [], "no fabricated items below k"

    # One noisy device cannot inflate a trend: 5 reports, ONE pseudonym.
    m2, _ = _pristine()
    for _ in range(5):                                    # volume 5, distinct 1
        m2.ingest_report(PLAIN, family=FRAUD_FAMILY, device_id="loud-solo-device")
    assert _items(m2.community_trends(k=5, window_days=30), "family") == [], \
        "distinct-device count, not report volume (T-07-12)"


def test_at_k_surfaces():
    """The 5th DISTINCT device makes the family surface as a well-formed item."""
    m, _ = _pristine()
    for i in range(5):                                    # exactly k
        m.ingest_report(PLAIN, family=FRAUD_FAMILY, device_id=f"dev{i}")
    fam = _items(m.community_trends(k=5, window_days=30), "family")
    assert len(fam) == 1 and fam[0]["key"] == FRAUD_FAMILY, "5 distinct devices surface the family"
    it = fam[0]
    assert _item_shape_ok(it), f"bad item shape: {it}"
    assert it["count"] == 5 and it["label"] == FAMILY_BY_ID[FRAUD_FAMILY]["name"]
    assert it["as_of"] == "today", "fresh reports read as the coarse 'today' bucket"
    resp = _serve()
    assert resp["status"] == "ok"
    assert any(t["axis"] == "family" and t["key"] == FRAUD_FAMILY for t in resp["trends"])


def test_spam_suppressed():
    """A class:spam family with >= 5 distinct devices never reaches the threat feed."""
    m, _ = _pristine()
    for i in range(6):                                    # comfortably over k
        m.ingest_report(PLAIN, family=SPAM_FAMILY, device_id=f"dev{i}")
    trends = m.community_trends(k=5, window_days=30)
    assert all(t["key"] != SPAM_FAMILY for t in trends), "spam family must be suppressed (T-07-17)"
    assert SPAM_FAMILY not in json.dumps(_serve(), ensure_ascii=False)


def test_tactic_axis_surfaces():
    """D-07 tactic axis: the urgency tactic surfaces at k, and — crucially —
    surfaces with family=None, proving tactic extraction is INDEPENDENT of the
    client-supplied family field."""
    # Below k → no tactic item.
    lo, _ = _pristine()
    for i in range(4):
        lo.ingest_report(URGENT, family=None, device_id=f"dev{i}")
    assert _items(lo.community_trends(k=5, window_days=30), "tactic") == [], \
        "urgency below k must not surface"

    # At k, family=None throughout → the tactic axis still populates.
    hi, _ = _pristine()
    for i in range(5):
        hi.ingest_report(URGENT, family=None, device_id=f"dev{i}")
    tac = _items(hi.community_trends(k=5, window_days=30), "tactic")
    assert any(t["key"] == "urgency" for t in tac), "urgency tactic must surface at k with family=None"
    urg = next(t for t in tac if t["key"] == "urgency")
    assert _item_shape_ok(urg) and urg["count"] == 5
    assert urg["label"] == TACTIC_SIGNALS["urgency"][2], "tactic label is the SSOT lever description"
    resp = _serve()
    assert resp["status"] == "ok"
    assert any(t["axis"] == "tactic" and t["key"] == "urgency" for t in resp["trends"])


def test_no_raw_text():
    """Canary proof (D-10): a unique phrase fed with every report appears NOWHERE
    in the served response nor in the persisted community ledger, on EITHER axis,
    and every served string is an SSOT id/label, an enum, or a coarse bucket."""
    canary = "zqxwvcanaryunlikelyphrasexyz"
    text = f"{canary} urgent act now"                     # carries a family AND a tactic
    m, _ = _pristine()
    for i in range(5):
        m.ingest_report(text, family=FRAUD_FAMILY, device_id=f"dev{i}")

    trends = m.community_trends(k=5, window_days=30)
    # Both axes present in the one combined list (D-07).
    assert _items(trends, "family") and _items(trends, "tactic"), "both axes must surface"
    for it in trends:
        assert _item_shape_ok(it), f"leaky/oddly-shaped item: {it}"

    resp = _serve()
    served = json.dumps(resp, ensure_ascii=False)
    assert canary not in served, "raw message text must never reach the served feed"
    assert canary not in _persisted_feed_blob(), "raw text must never reach the persisted ledger"

    # Every served string is an axis/status enum, an SSOT id, an SSOT label, or a
    # coarse bucket — nothing message-derived.
    ssot_labels = ({f["name"] for f in FAMILY_BY_ID.values()}
                   | {sig[2] for sig in TACTIC_SIGNALS.values()})
    allowed = ({"family", "tactic", "ok", "not_enough_data"}
               | set(COARSE) | set(FAMILY_BY_ID) | set(TACTIC_SIGNALS) | ssot_labels)
    for s in _walk_strings(resp):
        assert s in allowed, f"unexpected non-SSOT string on the feed plane: {s!r}"


def test_family_axis_is_server_derived():
    """H-02: the community FAMILY ledger is credited from the SERVER's family (the
    engine's classification of the OWNED verdict), never the client's req.fraud_family.
    A device that reports innocuous content while tagging it with a DIFFERENT real
    family id must not seed that family on the feed — the ledger records the server's
    family, so ~5 registered devices can no longer fabricate a 'trending scam family'."""
    from backend import store
    from backend.schema import Verdict, ReportRequest
    from backend.main import report

    m, _ = _pristine()
    mislabel = next(fid for fid, f in FAMILY_BY_ID.items()
                    if f.get("class") == "fraud" and fid != FRAUD_FAMILY)
    reg = store.register_device("h02-device")
    dev_id, token = reg["device_id"], reg["token"]
    # A verdict THIS device actually received, whose ENGINE family is FRAUD_FAMILY.
    store.add_log(Verdict(id="h02-verdict", channel="text", risk_level="danger",
                          confidence=0.9, fraud_family=FRAUD_FAMILY), dev_id)
    # The device owns the verdict but MISLABELS the family in the request body.
    report(ReportRequest(target="scammer", verdict_id="h02-verdict",
                         content="thanks for lunch yesterday, it was lovely",
                         fraud_family=mislabel),
           _FakeRequest(), x_device_id=dev_id, x_device_token=token)

    assert FRAUD_FAMILY in m.community, "the server-derived family must be credited to the ledger"
    assert mislabel not in m.community, "the client's mislabeled fraud_family must NOT be credited (H-02)"
    assert len(set(m.community[FRAUD_FAMILY]["reporters"])) == 1, "exactly one reporting device credited"


def test_he_labels_served():
    """M-04: with lang='he' the feed serves the SSOT Hebrew labels the endpoint had been
    dropping — family `name_he` and the tactic 4-tuple's index 3 — not the English ones.
    The default lang='en' path is unchanged, and the endpoint threads `?lang=` again."""
    m, _ = _pristine()
    fam_he = next(fid for fid, f in FAMILY_BY_ID.items()
                  if f.get("class") == "fraud" and f.get("name_he"))
    text = "This is urgent, act now before it is gone"     # carries a family AND the urgency tactic
    for i in range(5):
        m.ingest_report(text, family=fam_he, device_id=f"dev{i}")

    he = m.community_trends(k=5, window_days=30, lang="he")
    fam_item = next(t for t in he if t["axis"] == "family" and t["key"] == fam_he)
    assert fam_item["label"] == FAMILY_BY_ID[fam_he]["name_he"], \
        "family label must be the SSOT Hebrew name under lang=he"
    tac_item = next((t for t in he if t["axis"] == "tactic" and t["key"] == "urgency"), None)
    assert tac_item is not None and tac_item["label"] == TACTIC_SIGNALS["urgency"][3], \
        "tactic label must be the SSOT Hebrew lever (4-tuple index 3) under lang=he"

    en = m.community_trends(k=5, window_days=30, lang="en")
    fam_en = next(t for t in en if t["axis"] == "family" and t["key"] == fam_he)
    assert fam_en["label"] == FAMILY_BY_ID[fam_he]["name"], "default lang=en still serves the English label"

    resp = _serve(lang="he")
    assert resp["status"] == "ok"
    assert any(t.get("label") == FAMILY_BY_ID[fam_he]["name_he"] for t in resp["trends"]), \
        "the endpoint must thread ?lang=he through to the Hebrew labels"


def test_empty_salt_fails_closed():
    """L-03: the k-anon aggregate rests entirely on the salt in salted('dev:'+id). If no
    server secret is configured (security.secret_salt() == ""), the stored pseudonyms are
    unsalted and dictionary-guessable — so the feed fails closed (publishes nothing; the
    endpoint reports the honest not_enough_data) rather than serve a guessable aggregate."""
    m, _ = _pristine()
    for i in range(6):                                    # comfortably over k with a real salt
        m.ingest_report(PLAIN, family=FRAUD_FAMILY, device_id=f"dev{i}")
    assert _items(m.community_trends(k=5, window_days=30), "family"), "sanity: surfaces with a real salt"

    orig = security.secret_salt
    security.secret_salt = lambda: ""                     # simulate cryptography-absent + no key file
    try:
        assert m.community_trends(k=5, window_days=30) == [], \
            "an empty salt must suppress the WHOLE feed (fail closed)"
        assert _serve()["status"] == "not_enough_data", \
            "the endpoint reports the honest not-enough-data when the k-anon salt is empty"
    finally:
        security.secret_salt = orig


# ---- dual entry ------------------------------------------------------------
CHECKS = [
    test_below_k_not_enough,
    test_at_k_surfaces,
    test_spam_suppressed,
    test_tactic_axis_surfaces,
    test_no_raw_text,
    test_family_axis_is_server_derived,
    test_he_labels_served,
    test_empty_salt_fails_closed,
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_community_kanon")
    dbtest.reset_schema()
    failures: list[str] = []
    for c in CHECKS:
        try:
            c()
        except AssertionError as e:
            failures.append(f"{c.__name__}: {e}")
        except Exception as e:                            # noqa: BLE001 — surface any error as a failure
            failures.append(f"{c.__name__}: {type(e).__name__}: {e}")
    if failures:
        print("Community k-anon invariants FAILED:")
        for f in failures:
            print("  -", f)
        return 1
    print(f"Community k-anon invariants OK - {len(CHECKS)} checks "
          "(k=5 surfacing family+tactic, distinct-device dedup, canary no-raw-text, "
          "spam suppression, coarse freshness).")
    return 0


if __name__ == "__main__":
    sys.exit(run())
