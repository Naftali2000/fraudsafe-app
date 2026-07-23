"""Promotion-gate invariants for the operator CLI (LEARN-02 / D-01 / D-02).

`tools/review_queue.py promote` turns a corroborated/confirmed indicator into a
SHIPPED detection change — it writes ground truth. That privilege is only safe if
a TEST, not a promise, holds these invariants (this is the boundary where a
candidate delta could blow the defended false-positive budget):

  • EVAL-GATE + REVERT (D-01, the whole point): `promote()` appends a versioned
    delta into the drift-gated SSOT (`detection-data/indicators.yaml`), recompiles,
    then runs the SACRED `tests/eval_harness.py`. If the harness rejects the change
    (rc != 0 — an FPR/recall regression), `promote()` REFUSES: it `SystemExit`s AND
    reverts indicators.yaml + every recompiled `_generated` artifact to their prior
    bytes. A refused promotion leaves the repo SSOT byte-for-byte clean.
  • COMMIT-ON-PASS (D-01): a delta the harness accepts (rc == 0) persists — the
    top-level `version:` integer is bumped and the recompiled `RULESET_VERSION`
    rolls — so the operator commits ONE atomic, version-stamped change.
  • ROLLBACK (D-02): `rollback()` reverts detection-data to the prior committed
    `RULESET_VERSION` and recompiles, so `_generated` + the stamp return to the
    prior release. Versioning + rollback ride the existing content-hash version.
  • REALITY: the DEFAULT (un-injected) eval runner really targets
    `tests/eval_harness.py` via `sys.executable` — the gate is a real subprocess,
    not a stub the CLI can wave through. Proven by inspecting the constructed argv.
  • SACRED / BYTE-IDENTITY: `tests/eval_harness.py` is INVOKED, never edited —
    asserted with `git diff --exit-code tests/eval_harness.py`.

SAFETY: every check runs inside `_ssot_guard()`, which snapshots indicators.yaml +
both `_generated` trees at entry and restores them in a `finally`, so a bug can
never leave the real repo SSOT dirty. The eval harness itself is a per-`promote`
INJECTABLE seam (`eval_runner=`), so the refuse/commit cases are deterministic and
fast — they do not shell out to the ~minute-long real harness (the REALITY check
proves the DEFAULT seam is nonetheless real).

Plain-assert, dual-entry (`run()` + `def test_*`), DATA_DIR-isolated before
importing backend.store — mirrors tests/test_review_export.py.

Run standalone:   py tests/test_promote_gate.py
Or with pytest:   py -m pytest tests/test_promote_gate.py
"""
from __future__ import annotations

import contextlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# Isolation seam — MUST run before importing backend.store (DATA_DIR is read at
# import time), and no stray API key can turn anything into a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-promote-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

import tools.review_queue as rq                        # noqa: E402  (the CLI under test)

try:                                                    # PyYAML is a build-time dep (compiler uses it)
    import yaml                                          # noqa: E402
except ImportError:                                     # pragma: no cover
    yaml = None


# ---- the real SSOT surfaces a promotion touches ----------------------------
INDICATORS_YAML = _ROOT / "detection-data" / "indicators.yaml"
CALIBRATION_PY = _ROOT / "backend" / "detection" / "_generated" / "calibration.py"
_GEN_DIRS = [
    _ROOT / "backend" / "detection" / "_generated",
    _ROOT / "frontend" / "detection" / "_generated",
]
_GEN_SUFFIXES = (".py", ".js", ".json")


# ---- test-owned snapshot/restore (works even in RED, before rq grows the seam) ----
def _snapshot() -> dict:
    """Byte snapshot of indicators.yaml + both _generated trees. Test-owned so the
    SAFETY guard holds even when rq.promote / rq._snapshot_ssot do not exist yet."""
    snap: dict[Path, bytes] = {INDICATORS_YAML: INDICATORS_YAML.read_bytes()}
    for d in _GEN_DIRS:
        for p in sorted(d.iterdir()):
            if p.is_file() and p.suffix in _GEN_SUFFIXES:
                snap[p] = p.read_bytes()
    return snap


def _restore(snap: dict) -> None:
    for p, b in snap.items():
        if not p.exists() or p.read_bytes() != b:
            p.write_bytes(b)


@contextlib.contextmanager
def _ssot_guard():
    """Snapshot the real SSOT, run the block, and ALWAYS restore in a finally — so no
    check can leave detection-data/indicators.yaml or _generated/* dirty."""
    snap = _snapshot()
    try:
        yield
    finally:
        _restore(snap)


def _ruleset_version() -> str:
    """Read RULESET_VERSION from the _generated FILE (never import — a prior import in
    this process would shadow the freshly recompiled stamp)."""
    m = re.search(r"RULESET_VERSION\s*=\s*'([^']+)'", CALIBRATION_PY.read_text(encoding="utf-8"))
    return m.group(1) if m else ""


# ---- candidate deltas ------------------------------------------------------
# A schema-valid rail whose regex matches ubiquitous benign words at a high weight:
# a GENUINE FPR blow-out if it ever shipped. The refuse case injects rc=1 so the
# test is deterministic and fast, but the fixture is an honest regressor.
REGRESSOR_SPEC = {
    "id": "promote_gate_regressor",
    "kind": "rail",
    "weight": 0.9,
    "regex": r"\b(account|the|your)\b",
    "flags": ["i"],
    "evidence": {
        "en": "TEST-ONLY regressor: matches common benign words to blow the FPR budget.",
        "he": "אינדיקטור בדיקה בלבד: תואם מילים נפוצות ותקינות כדי לחרוג מתקציב ההתרעות השגויות.",
    },
}
# A schema-valid rail matching a nonsense token present in no real message — it
# compiles + rolls RULESET_VERSION with zero detection effect (a clean pass fixture).
BENIGN_SPEC = {
    "id": "promote_gate_benign_noop",
    "kind": "rail",
    "weight": 0.2,
    "regex": r"\bzzqprobetoken9x7\b",
    "flags": ["i"],
    "evidence": {
        "en": "TEST-ONLY benign no-op: matches a nonsense probe token in no real message.",
        "he": "אינדיקטור בדיקה בלבד ללא השפעה: תואם מזהה חסר משמעות שאינו קיים באף הודעה אמיתית.",
    },
}


# ---- the invariants --------------------------------------------------------
def check_promote_refuses_on_regression(fails: list[str]) -> None:
    # D-01: an eval-rejected delta (rc != 0) is REFUSED and fully reverted. This is
    # proven WITHOUT the guard's help — promote() must restore the SSOT itself.
    prior_yaml = INDICATORS_YAML.read_bytes()
    prior_ver = _ruleset_version()
    raised = False
    try:
        rq.promote(dict(REGRESSOR_SPEC), eval_runner=lambda: 1)   # inject a regression verdict
    except SystemExit:
        raised = True
    if not raised:
        fails.append("promote did not SystemExit when the eval harness rejected the delta (rc=1)")
    if INDICATORS_YAML.read_bytes() != prior_yaml:
        fails.append("promote left detection-data/indicators.yaml DIRTY after a refused promotion (revert failed)")
    if _ruleset_version() != prior_ver:
        fails.append("promote left _generated dirty after refusal — RULESET_VERSION changed on a refused promotion")


def check_promote_commits_on_pass(fails: list[str]) -> None:
    # D-01: an eval-accepted delta (rc == 0) persists — version bumped, stamp rolled.
    prior_doc = yaml.safe_load(INDICATORS_YAML.read_text(encoding="utf-8"))
    prior_v = int(prior_doc.get("version", 1))
    prior_ver = _ruleset_version()
    ret = rq.promote(dict(BENIGN_SPEC), eval_runner=lambda: 0)     # inject a pass verdict
    doc = yaml.safe_load(INDICATORS_YAML.read_text(encoding="utf-8"))
    ids = [i.get("id") for i in doc.get("indicators", [])]
    if "promote_gate_benign_noop" not in ids:
        fails.append("promote(pass) did not append the candidate indicator into indicators.yaml")
    if int(doc.get("version", 0)) <= prior_v:
        fails.append("promote(pass) did not bump the top-level indicators.yaml version integer")
    new_ver = _ruleset_version()
    if new_ver == prior_ver:
        fails.append("promote(pass) did not roll RULESET_VERSION (recompile missing or ineffective)")
    if ret and ret != new_ver:
        fails.append("promote(pass) returned a RULESET_VERSION that disagrees with the recompiled artifact")


def check_rollback_restores_prior(fails: list[str]) -> None:
    # D-02: rollback reverts detection-data to the prior committed RULESET_VERSION
    # and recompiles. Simulate an (uncommitted) promotion, then roll back to HEAD.
    v0 = _ruleset_version()
    y0 = INDICATORS_YAML.read_bytes()
    rq.promote(dict(BENIGN_SPEC), eval_runner=lambda: 0)
    if _ruleset_version() == v0:
        fails.append("setup: promote(pass) failed to change RULESET_VERSION before rollback")
    v_back = rq.rollback(to="HEAD")
    if _ruleset_version() != v0:
        fails.append("rollback did not restore the prior committed RULESET_VERSION")
    if INDICATORS_YAML.read_bytes() != y0:
        fails.append("rollback did not restore detection-data/indicators.yaml to the committed bytes")
    if v_back and v_back != v0:
        fails.append("rollback returned a stamp that disagrees with the restored artifact")


def check_rollback_restores_all_yaml(fails: list[str]) -> None:
    # H-01: rollback snapshots EVERY tracked detection-data/*.yaml, so a recompile
    # failure AFTER the multi-file `git checkout` restores ALL of them — not just
    # indicators.yaml (the old snapshot only covered indicators.yaml, leaving the
    # other four checked-out to `to` = a half-reverted, mixed-version SSOT).
    from tools import compile_detection
    yamls = [_ROOT / y for y in rq._tracked_detection_yaml()]
    if len(yamls) < 2:
        fails.append("expected multiple tracked detection-data/*.yaml files to exercise H-01")
        return
    original = {p: p.read_bytes() for p in yamls}
    try:
        # Dirty every tracked yaml with a UNIQUE sentinel (so a per-file restore is
        # detectable), then force the recompile to fail so rollback hits its restore
        # path AFTER `git checkout` has already reverted the working tree.
        dirty = {}
        for i, p in enumerate(yamls):
            b = original[p] + ("\n# H-01 sentinel %d\n" % i).encode()
            p.write_bytes(b)
            dirty[p] = b
        orig_main = compile_detection.main
        compile_detection.main = lambda *a, **k: 1        # inject a post-checkout recompile failure
        raised = False
        try:
            rq.rollback(to="HEAD")
        except RuntimeError:
            raised = True
        finally:
            compile_detection.main = orig_main
        if not raised:
            fails.append("rollback did not raise when the post-checkout recompile failed")
        for p in yamls:
            if p.read_bytes() != dirty[p]:
                fails.append("rollback left %s NOT byte-restored after a failed recompile — "
                             "a half-reverted SSOT (H-01)" % p.name)
    finally:
        for p, b in original.items():                     # always return the real SSOT to committed bytes
            if p.read_bytes() != b:
                p.write_bytes(b)


def check_default_runner_is_real(fails: list[str]) -> None:
    # REALITY: the un-injected eval runner shells out to tests/eval_harness.py via
    # sys.executable — the gate is a real subprocess, not a stub.
    cmd = rq._eval_harness_cmd()
    if not cmd or cmd[0] != sys.executable:
        fails.append("default eval runner does not launch tests/eval_harness.py via sys.executable")
    tail = str(cmd[-1]).replace("\\", "/") if cmd else ""
    if not tail.endswith("tests/eval_harness.py"):
        fails.append("default eval runner does not target tests/eval_harness.py")


def check_harness_byte_identical(fails: list[str]) -> None:
    # SACRED: the promotion gate NEVER edits the harness it obeys.
    r = subprocess.run(["git", "diff", "--exit-code", "tests/eval_harness.py"],
                       cwd=str(_ROOT), capture_output=True)
    if r.returncode != 0:
        fails.append("tests/eval_harness.py is not byte-identical — the sacred gate was modified")


# ---- runner ----------------------------------------------------------------
CHECKS = [
    ("promote REFUSES + reverts on an eval regression (D-01)", check_promote_refuses_on_regression),
    ("promote commits + rolls the version on a pass (D-01)", check_promote_commits_on_pass),
    ("rollback restores the prior committed version (D-02)", check_rollback_restores_prior),
    ("rollback restores ALL detection-data/*.yaml on recompile failure (H-01)", check_rollback_restores_all_yaml),
    ("default eval runner really targets eval_harness.py (real gate)", check_default_runner_is_real),
    ("tests/eval_harness.py stays byte-identical (sacred)", check_harness_byte_identical),
]


def run() -> int:
    if yaml is None:                                    # pragma: no cover
        print("PyYAML unavailable — cannot exercise the promotion gate.")
        return 1
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            with _ssot_guard():
                check(fails)
        except BaseException as exc:                    # RED: promote/rollback undefined -> clean fail
            fails.append(f"{name}: raised {type(exc).__name__}: {exc}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print("  x " + f)
        return 1
    print(f"\nPromotion-gate invariants OK - {len(CHECKS)} checks (LEARN-02, D-01/D-02).")
    return 0


# ---- pytest entry points ---------------------------------------------------
def test_promote_refuses_on_regression():
    f: list[str] = []
    with _ssot_guard():
        check_promote_refuses_on_regression(f)
    assert f == []


def test_promote_commits_on_pass():
    f: list[str] = []
    with _ssot_guard():
        check_promote_commits_on_pass(f)
    assert f == []


def test_rollback_restores_prior():
    f: list[str] = []
    with _ssot_guard():
        check_rollback_restores_prior(f)
    assert f == []


def test_rollback_restores_all_yaml():
    f: list[str] = []
    with _ssot_guard():
        check_rollback_restores_all_yaml(f)
    assert f == []


def test_default_runner_is_real():
    f: list[str] = []
    check_default_runner_is_real(f)
    assert f == []


def test_harness_byte_identical():
    f: list[str] = []
    check_harness_byte_identical(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
