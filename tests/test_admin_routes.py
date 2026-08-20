"""Operator-dashboard admin surface invariants (backend/admin.py).

Run standalone (no pytest needed):   py tests/test_admin_routes.py
Or with pytest:                      py -m pytest tests/test_admin_routes.py

The admin router is the web deployment of the local console's read panels plus TWO
audited writes (staging a review label, and pruning registration-orphan devices).
These tests hold its security contract:

  • GATE-404 — unset token, wrong token: both 404 (never 401 — the routes' existence
    is not confirmed), and a good token passes with Cache-Control: no-store;
  • WRITE-SURFACE — the router carries EXACTLY the two known POST routes and no route
    path contains "export": corpus export stays the local CLI + git + CI path (D-03),
    and neither write can reach the corpus or adaptive weights;
  • PRUNE — dry-run lists orphans and deletes nothing; a confirmed run removes a 0-scan
    familyless device; the age floor protects a just-registered device;
  • LABEL-BY-SEQ — the happy path stages a CLI-compatible label, keeps the payload's
    review_status and the row's status COLUMN in agreement (the export path reads
    payloads), and appends exactly one audit row per action;
  • CALIB-05 — a scam label whose family does not resolve is refused 400;
  • PARK-STAYS-PENDING (D-05.1) — "unsure" keeps review_status=="pending" so the
    consent-revocation purge still covers parked rows; a parked row IS purged;
  • EXPORTED-FINAL — a row already exported refuses any further label (409);
  • READ-ONLY-EVIDENCE (D-14) — the evidence route leaves the adaptive model's
    stats byte-identical (suggest_readonly's observe=False boundary).
"""
from __future__ import annotations

import copy
import os
import sys
import tempfile
from pathlib import Path

os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-admin-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ["FRAUDSAFE_ADMIN_TOKEN"] = "test-admin-token"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402

# Capture availability BEFORE importing backend.main: its _load_dotenv() can pull
# FRAUDSAFE_DATABASE_URL out of the repo .env, and a suite that then "just runs" would
# write test devices into — and reset_schema() would DROP — whatever database that names
# (the documented export workflow points those very vars at production). Only an env var
# the operator set EXPLICITLY counts as consent to touch a database.
_DB_EXPLICITLY_CONFIGURED = dbtest.available()

from fastapi.testclient import TestClient                # noqa: E402

from backend import admin, repository, store             # noqa: E402
from backend.detection import adaptive, review_capture   # noqa: E402
from backend.main import app                             # noqa: E402
from backend.schema import Verdict                       # noqa: E402

client = TestClient(app)
GOOD = {"X-Admin-Token": "test-admin-token"}


def _seed_queue_row(content: str = "Your parcel is held: pay the fee at http://scam-fee.example now") -> int:
    """Enqueue one consented capture and return its DB seq."""
    reg = store.register_device("admin-test-phone")
    store.set_training_consent(reg["device_id"], True)
    ok = review_capture.enqueue(reg["device_id"], content,
                                {"fraud_family": "smishing_delivery", "risk_level": "danger"},
                                "text", "en", rate_limit=False, origin="contribute")
    assert ok, "seed enqueue refused — encryption unavailable or queue full"
    rows = store._run(lambda: repository.read_review_queue_with_seq())
    return rows[-1]["seq"]


# ---- gate -------------------------------------------------------------------
def test_gate_404_and_no_store():
    assert client.get("/api/admin/overview").status_code == 404
    assert client.get("/api/admin/overview", headers={"X-Admin-Token": "wrong"}).status_code == 404
    r = client.get("/api/admin/overview", headers=GOOD)
    assert r.status_code == 200, r.text
    assert r.headers.get("cache-control") == "no-store"
    # unset token -> gate closes entirely (fail closed), then restore for later tests
    tok = os.environ.pop("FRAUDSAFE_ADMIN_TOKEN")
    try:
        assert client.get("/api/admin/overview", headers=GOOD).status_code == 404
    finally:
        os.environ["FRAUDSAFE_ADMIN_TOKEN"] = tok


# ---- surface shape ----------------------------------------------------------
def test_write_routes_are_label_and_prune_no_export():
    # Two audited writes now: staging a review label, and pruning registration-orphan
    # devices. NEITHER can reach the corpus/adaptive weights, and there is still NO export
    # route — corpus export stays the local CLI + git + CI path (D-03).
    posts = sorted(r.path for r in admin.router.routes if "POST" in getattr(r, "methods", set()))
    assert posts == ["/api/admin/devices/prune", "/api/admin/queue/{seq}/label"], posts
    assert not any("export" in r.path for r in admin.router.routes), \
        "an export route on the admin surface would put corpus writes on the internet (D-03)"


def test_prune_dry_run_reports_then_confirmed_deletes_orphan():
    # An orphan: registered, 0 scans, no family. Dry-run must list it and delete nothing;
    # the confirmed run must actually remove it.
    reg = store.register_device("prune-orphan-xyz")
    did = reg["device_id"]
    r = client.post("/api/admin/devices/prune", headers=GOOD,
                    json={"dry_run": True, "min_age_hours": 0})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["dry_run"] is True and b["would_delete"] >= 1
    assert did in [d["id"] for d in b["devices"]], "dry-run should list the orphan"
    assert store.verify_device(did, reg["token"]) is not None, "dry-run must NOT delete"
    r2 = client.post("/api/admin/devices/prune", headers=GOOD,
                     json={"dry_run": False, "min_age_hours": 0})
    assert r2.status_code == 200, r2.text
    assert did in r2.json()["device_ids"]
    assert store.verify_device(did, reg["token"]) is None, "confirmed run must delete the orphan"


def test_prune_keeps_family_and_recent_devices():
    # A device that just registered is protected by min_age_hours; a fresh orphan under the
    # age floor must NOT be swept.
    reg = store.register_device("prune-too-fresh")
    r = client.post("/api/admin/devices/prune", headers=GOOD,
                    json={"dry_run": True, "min_age_hours": 24})
    assert r.status_code == 200, r.text
    assert reg["device_id"] not in [d["id"] for d in r.json()["devices"]], \
        "a device created seconds ago must be protected by the age floor"


def test_prune_opt_in_sweeps_dead_family_keeps_live():
    # DEAD family: head + member, nobody ever scanned — pure churn. With the opt-in, BOTH go.
    dead_head = store.register_device("dead-head")
    dead_fam = store.create_family(dead_head["device_id"], "Dead Fam")
    dead_member = store.register_device("dead-member")
    store.join_family(dead_member["device_id"], dead_fam["code"])
    # LIVE family: 0-scan guardian, but a member HAS scanned — a real, used family.
    live_head = store.register_device("live-head")
    live_fam = store.create_family(live_head["device_id"], "Live Fam")
    live_member = store.register_device("live-member")
    store.join_family(live_member["device_id"], live_fam["code"])
    store.add_log(Verdict(channel="text", risk_level="danger", confidence=0.9),
                  live_member["device_id"])                       # marks the family live

    # Default: NO family device is prunable.
    ids = [d["id"] for d in client.post("/api/admin/devices/prune", headers=GOOD,
           json={"dry_run": True, "min_age_hours": 0}).json()["devices"]]
    for did in (dead_head["device_id"], dead_member["device_id"], live_head["device_id"]):
        assert did not in ids, "family devices are protected without the opt-in"

    # Opt-in: the DEAD family is swept entirely; the LIVE family survives in full.
    ids2 = [d["id"] for d in client.post("/api/admin/devices/prune", headers=GOOD,
            json={"dry_run": True, "min_age_hours": 0, "include_family_members": True}).json()["devices"]]
    assert dead_head["device_id"] in ids2, "0-scan head of a dead family is swept"
    assert dead_member["device_id"] in ids2, "0-scan member of a dead family is swept"
    assert live_head["device_id"] not in ids2, "a family with an active member keeps its 0-scan head"
    assert live_member["device_id"] not in ids2, "an active member is never pruned"


def test_prune_max_scans_threshold():
    # A device with ONE scan (the "re-registered, did a scan, re-registered again" churn):
    # kept at the default max_scans=0, swept at max_scans=1.
    reg = store.register_device("one-scan-churn")
    store.add_log(Verdict(channel="text", risk_level="danger", confidence=0.9), reg["device_id"])
    ids0 = [d["id"] for d in client.post("/api/admin/devices/prune", headers=GOOD,
            json={"dry_run": True, "min_age_hours": 0}).json()["devices"]]
    assert reg["device_id"] not in ids0, "a scanned device is kept at the default max_scans=0"
    ids1 = [d["id"] for d in client.post("/api/admin/devices/prune", headers=GOOD,
            json={"dry_run": True, "min_age_hours": 0, "max_scans": 1}).json()["devices"]]
    assert reg["device_id"] in ids1, "a 1-scan device is swept at max_scans=1"


# ---- label lifecycle --------------------------------------------------------
def test_label_by_seq_stages_and_audits():
    seq = _seed_queue_row()
    before = len(client.get("/api/admin/labels/audit?limit=1000", headers=GOOD).json())

    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "scam", "family": "smishing_delivery",
                          "channel": "text", "lang": "en"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "confirmed"
    lab = body["label"]
    assert lab["verdict"] == "scam" and lab["family"] == "smishing_delivery"
    assert set(lab) >= {"verdict", "family", "channel", "lang", "critical", "confirmed_ts"}, \
        "label shape must stay CLI-export compatible (review_queue.py confirm())"

    # payload/column agreement: the PAYLOAD (what export reads) must say confirmed too
    row = next(x for x in store._run(lambda: repository.read_review_queue_with_seq())
               if x["seq"] == seq)
    assert row["review_status"] == "confirmed", \
        "payload review_status must match the status column, or export skips web labels"

    audits = client.get("/api/admin/labels/audit?limit=1000", headers=GOOD).json()
    assert len(audits) == before + 1
    a = audits[0]                                    # newest-first
    assert a["queue_seq"] == seq and a["action"] == "label" and a["verdict"] == "scam"
    assert a["prev_status"] == "pending" and a["new_status"] == "confirmed"
    assert a["source"] == "web" and a["token_fp"]

    # unlabel returns it to pending (payload + column), one more audit row
    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "unlabel", "channel": "text", "lang": "en"})
    assert r.status_code == 200 and r.json()["status"] == "pending"
    row = next(x for x in store._run(lambda: repository.read_review_queue_with_seq())
               if x["seq"] == seq)
    assert row["review_status"] == "pending" and not row.get("label")


def test_scam_family_must_resolve():
    seq = _seed_queue_row()
    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "scam", "family": "definitely_not_a_family",
                          "channel": "text", "lang": "en"})
    assert r.status_code == 400 and "resolve" in r.json()["detail"]
    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "scam", "channel": "text", "lang": "en"})
    assert r.status_code == 400, "scam with no family at all must refuse"


def test_park_stays_pending_and_purgeable():
    content = "Maybe-spam text that the reviewer parks http://unclear.example"
    reg = store.register_device("park-test-phone")
    store.set_training_consent(reg["device_id"], True)
    assert review_capture.enqueue(reg["device_id"], content,
                                  {"fraud_family": None, "risk_level": "caution"},
                                  "text", "en", rate_limit=False)
    seq = store._run(lambda: repository.read_review_queue_with_seq())[-1]["seq"]

    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "unsure", "channel": "text", "lang": "en"})
    assert r.status_code == 200
    row = next(x for x in store._run(lambda: repository.read_review_queue_with_seq())
               if x["seq"] == seq)
    assert row["review_status"] == "pending" and row.get("parked"), \
        "park must be a payload flag on a still-pending row (D-05.1)"

    # the consent-revocation purge MUST still cover the parked row
    removed = store._run(lambda: repository.purge_pending_for(reg["device_id"]))
    assert removed >= 1
    assert not any(x["seq"] == seq
                   for x in store._run(lambda: repository.read_review_queue_with_seq()))


def test_exported_rows_are_final():
    seq = _seed_queue_row()
    client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                json={"verdict": "scam", "family": "smishing_delivery",
                      "channel": "text", "lang": "en"})
    # simulate the CLI export marking it exported (positional writer, CLI's own path)
    q = store._run(lambda: repository.read_review_queue())
    for rec in q:
        if rec.get("review_status") == "confirmed":
            rec["review_status"] = "exported"
    store._run(lambda: repository.write_review_queue(q))

    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "benign", "channel": "text", "lang": "en"})
    assert r.status_code == 409, "an exported row's label is final — ground truth already shipped"


def test_unknown_seq_is_400():
    r = client.post("/api/admin/queue/999999/label", headers=GOOD,
                    json={"verdict": "benign", "channel": "text", "lang": "en"})
    assert r.status_code == 400


def test_false_positive_stores_benign_with_fp_flag():
    seq = _seed_queue_row("Reminder: your clinic appointment is tomorrow at 10:00")
    r = client.post(f"/api/admin/queue/{seq}/label", headers=GOOD,
                    json={"verdict": "false_positive", "channel": "text", "lang": "en"})
    assert r.status_code == 200
    lab = r.json()["label"]
    # exports as the benign hard-negative the FPR budget needs; fp preserved for measurement
    assert lab["verdict"] == "benign" and lab["fp"] is True and lab["family"] is None
    a = client.get("/api/admin/labels/audit?limit=1", headers=GOOD).json()[0]
    assert a["fp"] is True and a["verdict"] == "benign"


def test_non_ascii_token_fails_closed_not_500():
    """CR-04: a non-ASCII X-Admin-Token must 404 like any mismatch — never raise (a 500
    amid uniform 404s would itself be an existence oracle). httpx refuses to SEND such a
    header, so the gate dependency is exercised directly with a minimal Request."""
    from fastapi import HTTPException
    from starlette.requests import Request
    scope = {"type": "http", "method": "GET", "path": "/api/admin/overview",
             "headers": [], "query_string": b"", "scheme": "http",
             "server": ("test", 80), "client": ("192.0.2.1", 1234)}
    try:
        admin._admin(Request(scope), x_admin_token="brüken-ü")
        assert False, "gate must refuse a non-matching token"
    except HTTPException as e:
        assert e.status_code == 404


# ---- resilience: an orphaned/undecryptable row must not 500 the dashboard ----
def test_overview_survives_an_undecryptable_row():
    """A past FRAUDSAFE_SECRET change orphans rows no key can decrypt. The per-device app
    path stays fail-loud (BACKEND-06), but the operator dashboard's all-tenant scan must
    SKIP such a row and report it, not 500 (the production symptom that took the page down)."""
    import asyncio
    async def _seed_bad():
        async with repository._session() as s:
            async with s.begin():
                s.add(repository.Device(id="corrupt-" + os.urandom(4).hex(), token_hash=None,
                                        created_at=0.0, payload=b"not-fernet-not-json-garbage"))
    store._run(lambda: _seed_bad())

    # strict per-device path still raises loud — the BACKEND-06 promise is unchanged
    try:
        store._run(lambda: repository.list_devices())
        assert False, "strict list_devices must still fail loud on a corrupt row"
    except repository.StoreCorruptionError:
        pass

    # tolerant operator scan skips it and counts it
    good, bad = store._run(lambda: repository.list_devices_operator())
    assert bad >= 1

    r = client.get("/api/admin/overview", headers=GOOD)
    assert r.status_code == 200, r.text
    assert r.json()["unreadable_rows"] >= 1
    # and the pages that scan rows survive too
    assert client.get("/api/admin/devices", headers=GOOD).status_code == 200
    assert client.get("/api/admin/verdicts", headers=GOOD).status_code == 200
    assert client.get("/api/admin/queue?status=all", headers=GOOD).status_code == 200


# ---- read-only evidence (D-14) ----------------------------------------------
def test_evidence_leaves_adaptive_untouched():
    seq = _seed_queue_row("Verify your account now at http://bank-alerts.example or it will be locked")
    snap = copy.deepcopy(adaptive.MODEL.stats())
    r = client.get(f"/api/admin/queue/{seq}/evidence", headers=GOOD)
    assert r.status_code == 200, r.text
    v = r.json()["verdict"]
    assert "risk_level" in v and "signals" in v
    assert adaptive.MODEL.stats() == snap, \
        "the evidence route must not move adaptive state (suggest_readonly observe=False)"


# ---- runner -----------------------------------------------------------------
def run() -> int:
    if not _DB_EXPLICITLY_CONFIGURED:
        return dbtest.skip("test_admin_routes")     # loud skip, exit 0 — never .env-surprise a DB
    dbtest.reset_schema()                           # pristine tables (incl. label_audit) for this run
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("  PASS", name)
            except AssertionError as e:
                fails += 1
                print("  FAIL", name, "—", e)
    return fails


if __name__ == "__main__":
    raise SystemExit(run())
