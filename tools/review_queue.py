"""FraudSafe operator review + export CLI — the human gate OUT of the queue.

This is the EXPORT half of the LEARN-01 capture substrate (the ingress half is
`backend/detection/review_capture.py`, 03-02). Beta captures land in an
encrypted `review_queue.json` as `review_status="pending"` with the engine
verdict stored only as a SUGGESTION. This tool is the ONLY sanctioned path from
that queue into `tests/corpus.py` (the eval ground truth), and it runs OFFLINE.

Why a local operator CLI and not an HTTP endpoint (RESEARCH Open-Q 4 / V4):
review + export WRITE ground truth, so they are privileged. Exposing them as an
authenticated route would add an admin-authz surface to a consumer app; instead
export is a git-committed change reviewed in CI anyway, so a local CLI is both
safer and sufficient. There is deliberately NO `/api` route for review/export.

The three security invariants this tool enforces:

  • Human review gate = the corpus-poisoning defense (CALIB-05 / D-04). A case
    enters the corpus ONLY on an explicit per-case human confirmation. The engine
    verdict merely PRE-FILLS a suggestion to speed review; it is NEVER auto-
    accepted as the label. A malicious tester can flood the queue but can never
    reach the corpus.
  • Export is DELIBERATE, never automatic. `export` is a separate command that
    refuses any record whose `review_status` is not `confirmed` — pending and
    suggested captures are ignored. Export is append-only: it never rewrites an
    existing corpus case.
  • PII re-scrub at the git boundary (defense-in-depth over the capture-time
    scrub, D-05.4). `export` re-runs the SAME `review_capture.scrub_recipient_pii`
    on each captured message before it is written to the git-committed corpus:
    recipient-side PII (greeting name / email / long ID runs) is stripped, the
    scammer's artifacts (URL / phone / wallet / handle) are kept — they are the
    detection signal. One scrub implementation, applied at two boundaries.

Run it:

    py tools/review_queue.py list                     # pending captures + suggestions
    py tools/review_queue.py confirm 3 --family smishing_delivery --channel text --lang en
    py tools/review_queue.py confirm 4 --channel text --lang en --benign
    py tools/review_queue.py export                   # append confirmed -> tests/corpus.py

Confirmed cases are appended as the corpus 6-tuple
`(text, channel, sender, family_hint, lang, "beta-confirmed")` — `beta-confirmed`
is in `tests.corpus.ALLOWED_PROVENANCE` and, being human-confirmed, never starts
with "engine" (the machine-checkable form of CALIB-05).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

# Repo root on the path so `py tools/review_queue.py ...` runs as a script and
# `import tools.review_queue` works (tools/ is a PEP-420 namespace package).
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from backend import store, security                              # noqa: E402
# The ONE PII scrub, reused at the export boundary (defense-in-depth, D-05.4).
from backend.detection.review_capture import scrub_recipient_pii  # noqa: E402
from backend.detection.fraud_taxonomy import FAMILY_BY_ID         # noqa: E402
# CRITICAL_FAMILIES = the critical-family space; all_cases lets us accept every
# family the corpus already recognises (a couple, e.g. loan_grant/quishing, are
# corpus labels not present in the compiled taxonomy).
from tests.corpus import CRITICAL_FAMILIES, all_cases            # noqa: E402


# ---- constants -------------------------------------------------------------
# Exported beta captures carry this provenance. It is in ALLOWED_PROVENANCE and
# is human-confirmed, so it can never be an "engine*" (engine-derived) label.
PROVENANCE = "beta-confirmed"
CORPUS_PATH = _ROOT / "tests" / "corpus.py"   # default export target; tests override it


# ---- the valid human-label space -------------------------------------------
def _valid_families() -> set[str]:
    """A confirmed scam family must RESOLVE (CALIB-05 / D-01): it is either a
    compiled taxonomy family or a family the corpus already uses. This rejects a
    typo or garbage label without rejecting an established corpus family; the
    engine's own suggestion still has to be re-typed by the human to be used."""
    fams = set(FAMILY_BY_ID.keys())
    fams |= {c["family"] for c in all_cases() if c.get("family")}
    return fams


def is_critical(family: str | None) -> bool:
    """A confirmed family is critical iff it is in CRITICAL_FAMILIES (the same
    rule tests/corpus.all_cases applies)."""
    return bool(family and family in CRITICAL_FAMILIES)


# ---- encrypted-queue persistence (reuse store's Fernet-at-rest writer) -------
def _load_queue() -> list:
    return store.read_review_queue()


def _save_queue(queue: list) -> None:
    """Persist the queue through the SAME encrypted writer capture used. Fail
    CLOSED if encryption is unavailable — the queue holds message content and must
    never be written in plaintext (mirrors store.enqueue_review's guard)."""
    if security.encryption_status() != "encrypted_at_rest":
        raise RuntimeError(
            "refusing to persist the review queue unencrypted — it holds message content")
    # Was `store._write(store.REVIEW_QUEUE_FILE, queue)` — both the writer and the
    # constant were removed by the Phase-8 Postgres migration, so this raised
    # AttributeError on every confirm/export. `store.write_review_queue` is the
    # replacement and keeps the same fail-closed encryption guard on its own side.
    store.write_review_queue(queue)


# ---- list: show pending captures with the engine SUGGESTION -----------------
def list_pending(queue: list | None = None) -> list[tuple[int, dict]]:
    """Every still-pending capture with its stable full-queue index (the index
    `confirm` takes). The engine verdict is shown clearly as a SUGGESTION."""
    queue = _load_queue() if queue is None else queue
    return [(i, rec) for i, rec in enumerate(queue)
            if rec.get("review_status") == "pending"]


def _fmt_ts(ts: object) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(float(ts)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "????-??-??"


def _print_list(queue: list | None = None) -> int:
    pend = list_pending(queue)
    if not pend:
        print("No pending captures in the review queue.")
        return 0
    print("Pending captures — the engine verdict is a SUGGESTION; YOU confirm the label:\n")
    for i, rec in pend:
        sug = rec.get("engine_suggestion") or {}
        print("  [%d] captured %s   channel=%s lang=%s"
              % (i, _fmt_ts(rec.get("capture_ts")), rec.get("channel"), rec.get("lang")))
        print("       engine SUGGESTS: family=%s risk=%s   (a hint only — NOT the label)"
              % (sug.get("family"), sug.get("risk")))
        print("       content: %s" % (rec.get("content", "")[:180]))
    print("\nConfirm one (you supply the family — the engine never assigns it):")
    print("  py tools/review_queue.py confirm <index> --family <id> --channel <ch> --lang <en|he>")
    print("  py tools/review_queue.py confirm <index> --channel <ch> --lang <en|he> --benign")
    return 0


# ---- confirm: record the HUMAN label (distinct from engine_suggestion) ------
def confirm(index: int, family: str | None, channel: str, lang: str,
            verdict: str = "scam", queue: list | None = None) -> dict:
    """Record a human-confirmed label on one queue case and mark it `confirmed`.

    The label is written under a NEW `label` key, kept DISTINCT from the engine's
    `engine_suggestion` — the engine NEVER assigns this (CALIB-05 / D-04). A scam
    verdict REQUIRES a family that resolves against the taxonomy; a benign verdict
    clears the family (corpus benigns carry no family_hint). Nothing is exported
    here — export is a separate, deliberate command."""
    persist = queue is None
    queue = _load_queue() if queue is None else queue
    if not 0 <= index < len(queue):
        raise IndexError("no queue record at index %d (see `list`)" % index)
    rec = queue[index]
    if rec.get("review_status") == "exported":
        raise ValueError("record [%d] was already exported to the corpus" % index)

    verdict = "benign" if verdict == "benign" else "scam"
    if verdict == "scam":
        if not family or family not in _valid_families():
            raise ValueError(
                "family %r does not resolve against the taxonomy — a confirmed label "
                "must be a real family (CALIB-05)" % family)
    else:
        family = None   # benign cases carry no family_hint (matches corpus.BENIGN)

    rec["review_status"] = "confirmed"
    rec["label"] = {                       # HUMAN-confirmed, distinct from engine_suggestion
        "verdict": verdict,                # "scam" | "benign"
        "family": family,                  # taxonomy id, or None for benign
        "channel": channel,                # human confirms/corrects the channel
        "lang": lang,                      # human confirms/corrects the language
        "critical": is_critical(family),
        "confirmed_ts": time.time(),
    }
    if persist:
        _save_queue(queue)
    return rec


# ---- export: append confirmed cases to the corpus 6-tuple (deliberate) ------
def _row_literal(row: tuple) -> str:
    """A corpus 6-tuple as a valid Python source line. `repr` escapes quotes and
    keeps unicode (Hebrew) readable — the corpus's own literal style."""
    text, channel, sender, family, lang, prov = row
    return "(%r, %r, %r, %r, %r, %r)" % (text, channel, sender, family, lang, prov)


def _append_corpus(target: Path, rows_scam: list[tuple], rows_benign: list[tuple]) -> None:
    """Append-only: extend SCAMS/BENIGN via `+=` blocks at EOF. This never touches
    an existing case, and `all_cases()` reads the lists at call time so appended
    rows are picked up. No per-row date is written — the corpus's time holdout is
    derived from append ORDER, and the 6-tuple carries no date field (03-03)."""
    parts = [
        "",
        "",
        "# ---- beta-confirmed captures exported by tools/review_queue.py ----",
        "# Human-confirmed queue captures; recipient PII re-scrubbed at this boundary.",
        "# Append-only — existing cases are never rewritten.",
    ]
    for label, rows in (("SCAMS", rows_scam), ("BENIGN", rows_benign)):
        if not rows:
            continue
        parts.append("%s += [" % label)
        parts.extend("    %s," % _row_literal(r) for r in rows)
        parts.append("]")
    with target.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(parts) + "\n")


def export(target: str | Path = CORPUS_PATH, queue: list | None = None) -> list[tuple]:
    """Append every CONFIRMED case to the corpus target as a 6-tuple, then mark it
    exported so a re-run never double-appends. Refuses (skips) any record whose
    `review_status` is not `confirmed` — no auto-export of pending/suggested. The
    captured content is RE-SCRUBBED here (defense-in-depth) before it is written.

    `target` is parameterised so tests point at a temp file; the default is the
    real corpus. Returns the exported rows (empty if nothing was confirmed)."""
    persist = queue is None
    queue = _load_queue() if queue is None else queue

    rows_scam: list[tuple] = []
    rows_benign: list[tuple] = []
    exported_idx: list[int] = []
    for i, rec in enumerate(queue):
        if rec.get("review_status") != "confirmed":
            continue                       # deliberate: only human-confirmed cases cross
        label = rec.get("label")
        if not label:
            continue
        # Defense-in-depth: the SAME capture-time scrub, re-run at the git boundary.
        scrubbed = scrub_recipient_pii(rec.get("content", ""))
        row = (scrubbed, label.get("channel"), rec.get("sender"),
               label.get("family"), label.get("lang"), PROVENANCE)
        (rows_benign if label.get("verdict") == "benign" else rows_scam).append(row)
        exported_idx.append(i)

    rows = rows_scam + rows_benign
    if not rows:
        return []

    _append_corpus(Path(target), rows_scam, rows_benign)
    for i in exported_idx:                  # idempotent: confirmed -> exported
        queue[i]["review_status"] = "exported"
    if persist:
        _save_queue(queue)
    return rows


# ---- promote / rollback: the eval-gated, versioned release plane (LEARN-02) --
# Writing shipped detection ground truth is privileged, so — exactly like export
# above — it stays a LOCAL, offline CLI with NO HTTP surface (D-03). A promotion is
# ONE atomic, version-stamped change: append a schema-valid delta into the drift-
# gated SSOT (detection-data/indicators.yaml), recompile so RULESET_VERSION rolls,
# then run the SACRED eval harness (tests/eval_harness.py) and SHIP on rc==0 /
# REFUSE + revert on rc!=0. The harness is INVOKED, never edited (D-01): it is the
# FPR/recall safety net (MAX_FPR 0.04, MIN_RECALL_DANGER 0.95), and a candidate that
# would regress it must not ship. rollback rides the same content-hash version + git:
# revert detection-data to the prior committed RULESET_VERSION and recompile (D-02).
# See 07-RESEARCH Pattern 3 + Pitfall 4 (recompile is step 3, never skipped) and
# detection-data/schema/indicators.schema.json (the delta contract).

INDICATORS_YAML = _ROOT / "detection-data" / "indicators.yaml"
_CALIBRATION_ARTIFACT = _ROOT / "backend" / "detection" / "_generated" / "calibration.py"
# The SSOT surface a promotion mutates: the hand-authored source + every artifact the
# compiler regenerates from it. Snapshotted before a delta and restored on refusal so
# a refused promotion NEVER leaves the working tree dirty.
_SSOT_GENERATED_DIRS = (
    _ROOT / "backend" / "detection" / "_generated",
    _ROOT / "frontend" / "detection" / "_generated",
)
_SSOT_GENERATED_SUFFIXES = (".py", ".js", ".json")
_INDICATOR_KINDS = ("rail", "url", "linguistic", "struct")   # detection-data schema enum


def _eval_harness_cmd() -> list[str]:
    """The exact argv the gate runs: the sacred harness, a fresh interpreter, repo root.

    Factored out so a test can prove the DEFAULT runner is a REAL subprocess against
    tests/eval_harness.py — not a stub the CLI could wave through."""
    return [sys.executable, str(_ROOT / "tests" / "eval_harness.py")]


def _run_eval_harness() -> int:
    """Run the SACRED gate as a subprocess and return its 0/1 exit code.

    tests/eval_harness.py's __main__ does sys.exit(run()), so the child returncode IS
    the FPR/recall verdict. The harness is INVOKED here, never imported or edited
    (D-01). Injectable via promote(eval_runner=...) so tests are deterministic; the
    default — this function — is the real gate."""
    return subprocess.run(_eval_harness_cmd(), cwd=str(_ROOT)).returncode


def _snapshot_ssot(extra_paths: tuple[Path, ...] = ()) -> dict[Path, bytes]:
    """Byte snapshot of indicators.yaml + every generated artifact (+ any `extra_paths`).
    The revert/rollback primitive: a refused promotion — or a rollback whose recompile
    fails after a multi-file git checkout — restores this verbatim so the SSOT stays clean.

    `extra_paths` lets rollback() widen the snapshot to EVERY tracked detection-data/*.yaml
    it reverts (calibration / normalize / tactics / taxonomy, not just indicators.yaml), so a
    post-checkout recompile failure can never leave a half-reverted, mixed-version SSOT with
    indicators.yaml at its prior bytes while the other four sit at the checked-out ref (H-01)."""
    snap: dict[Path, bytes] = {}
    for p in (INDICATORS_YAML, *extra_paths):
        if p.exists():
            snap[p] = p.read_bytes()
    for d in _SSOT_GENERATED_DIRS:
        if not d.is_dir():
            continue
        for p in sorted(d.iterdir()):
            if p.is_file() and p.suffix in _SSOT_GENERATED_SUFFIXES:
                snap[p] = p.read_bytes()
    return snap


def _restore_ssot(snap: dict[Path, bytes]) -> None:
    """Write every snapshotted file back to its exact prior bytes (idempotent — skips a
    file already identical). The counterpart to _snapshot_ssot, reused by promote's
    refusal path AND rollback's failure guard."""
    for p, b in snap.items():
        if not p.exists() or p.read_bytes() != b:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b)


def _read_ruleset_version() -> str:
    """The current RULESET_VERSION stamp, read from the generated calibration artifact on
    DISK — never imported, since a stale in-process import would shadow a fresh recompile."""
    if not _CALIBRATION_ARTIFACT.exists():
        return ""
    m = re.search(r"RULESET_VERSION\s*=\s*'([^']+)'",
                  _CALIBRATION_ARTIFACT.read_text(encoding="utf-8"))
    return m.group(1) if m else ""


def _yaml_squote(s: str) -> str:
    """A single-quoted YAML scalar in indicators.yaml's own idiom (a literal single quote
    is doubled). Keeps unicode (Hebrew) readable and unescaped."""
    return "'" + str(s).replace("'", "''") + "'"


def _render_indicator_entry(spec: dict) -> list[str]:
    """Render one candidate indicator as YAML list-item lines (2-space indent) matching the
    hand-authored file style. The output is re-parsed AND schema-validated before it is ever
    written (see _validate_candidate), so a rendering slip aborts the promotion instead of
    corrupting the SSOT."""
    lines = [f"  - id: {spec['id']}",
             f"    kind: {spec['kind']}",
             f"    weight: {spec['weight']}"]
    if spec.get("regex") is not None:
        lines.append(f"    regex: {_yaml_squote(spec['regex'])}")
        if spec.get("flags"):
            lines.append(f"    flags: [{', '.join(spec['flags'])}]")
        if spec.get("target"):
            lines.append(f"    target: {spec['target']}")
    else:
        import yaml
        lines.append(f"    heuristic: {spec['heuristic']}")
        params_yaml = yaml.safe_dump({"params": spec.get("params") or {}},
                                     allow_unicode=True, sort_keys=False,
                                     default_flow_style=False)
        lines.extend("    " + ln for ln in params_yaml.rstrip("\n").split("\n"))
    ev = spec.get("evidence") or {}
    lines.append("    evidence:")
    lines.append(f"      en: {_yaml_squote(ev.get('en', ''))}")
    lines.append(f"      he: {_yaml_squote(ev.get('he', ''))}")
    return lines


def _build_indicators_with_delta(spec: dict) -> str:
    """Return indicators.yaml's full text with the candidate appended to the `indicators:`
    list and the top-level `version:` integer bumped — preserving the file's comments,
    ordering and line-ending style (the SSOT is hand-authored; a promotion must not reflow
    it). Purely a string transform; validation + the disk write happen in promote()."""
    raw = INDICATORS_YAML.read_bytes()
    nl = "\r\n" if b"\r\n" in raw else "\n"
    text = raw.decode("utf-8")
    ends_nl = text.endswith("\n")
    lines = text.splitlines()

    # 1. bump the first top-level `version: N` (column 0) — the release version integer.
    bumped = False
    for i, ln in enumerate(lines):
        m = re.match(r"^(version:\s*)(\d+)\s*$", ln)
        if m:
            lines[i] = f"{m.group(1)}{int(m.group(2)) + 1}"
            bumped = True
            break
    if not bumped:
        raise ValueError("indicators.yaml has no top-level `version:` integer to bump")

    # 2. find the `indicators:` list and the first column-0 token that ends it (a top-level
    #    key or comment — every in-list comment is 2-space indented, so this is unambiguous).
    ind_idx = next((i for i, ln in enumerate(lines) if re.match(r"^indicators:\s*$", ln)), None)
    if ind_idx is None:
        raise ValueError("indicators.yaml has no top-level `indicators:` list")
    block_end = len(lines)
    for j in range(ind_idx + 1, len(lines)):
        if lines[j] and not lines[j][0].isspace():
            block_end = j
            break

    # 3. insert AFTER the last non-blank line in the block (keeps the trailing blank lines and
    #    the brands-section comment beneath the list intact), separated by one blank line.
    insert_at = ind_idx + 1
    for j in range(ind_idx + 1, block_end):
        if lines[j].strip():
            insert_at = j + 1

    new_lines = lines[:insert_at] + [""] + _render_indicator_entry(spec) + lines[insert_at:]
    body = nl.join(new_lines)
    return body + nl if ends_nl else body


def _prevalidate_spec(spec: dict) -> None:
    """Fast, human-legible field checks BEFORE any disk mutation (the authoritative gate is
    the schema, applied to the assembled file in _validate_candidate). Mirrors the schema's
    id shape / kind enum / weight range / bilingual-evidence / regex-XOR-heuristic rules."""
    sid = spec.get("id", "")
    if not isinstance(sid, str) or not re.fullmatch(r"[a-z0-9_]+", sid):
        raise ValueError(f"indicator id {sid!r} must match ^[a-z0-9_]+$")
    if spec.get("kind") not in _INDICATOR_KINDS:
        raise ValueError(f"kind must be one of {_INDICATOR_KINDS}, got {spec.get('kind')!r}")
    try:
        weight = float(spec["weight"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("weight must be a number in [0, 1]")
    if not 0.0 <= weight <= 1.0:
        raise ValueError(f"weight {weight} out of range [0, 1]")
    ev = spec.get("evidence") or {}
    if not ((ev.get("en") or "").strip() and (ev.get("he") or "").strip()):
        raise ValueError("evidence.en AND evidence.he are REQUIRED — a human authors the "
                         "plain-language reason; there is no fabricated evidence (D-03)")
    has_regex = spec.get("regex") is not None
    has_heuristic = spec.get("heuristic") is not None
    if has_regex == has_heuristic:
        raise ValueError("provide EXACTLY ONE of regex or heuristic (schema oneOf)")
    if has_heuristic and not spec.get("params"):
        raise ValueError("a heuristic indicator requires params")


def _validate_candidate(new_text: str, spec: dict) -> None:
    """Parse the assembled file and validate it against the SAME schema the compiler enforces
    (detection-data/schema/indicators.schema.json) BEFORE it touches disk — so an invalid
    candidate is refused, never written. Also asserts the entry round-tripped exactly once (a
    rendering/escaping slip cannot slip a malformed entry through)."""
    import yaml
    from tools import compile_detection
    doc = yaml.safe_load(new_text)
    if not isinstance(doc, dict) or not isinstance(doc.get("indicators"), list):
        raise ValueError("candidate indicators.yaml did not parse into a mapping with an `indicators` list")
    matches = [i for i in doc["indicators"] if isinstance(i, dict) and i.get("id") == spec["id"]]
    if len(matches) != 1:
        raise ValueError(f"candidate id {spec['id']!r} did not round-trip cleanly "
                         f"(found {len(matches)} — a duplicate id or a YAML escaping slip)")
    compile_detection._validate(doc, "indicators.schema.json",
                                "detection-data/indicators.yaml (candidate delta)")


def promote(spec: dict, *, eval_runner: Callable[[], int] | None = None) -> str:
    """Ship a corroborated/confirmed indicator as a versioned SSOT delta — LEARN-02, the
    eval-gated release (D-01). Ordered pipeline (07-RESEARCH Pattern 3; recompile is step 3,
    NEVER skipped — Pitfall 4):

      1. Validate the candidate `spec` (id / kind / weight / regex-xor-heuristic / REQUIRED
         bilingual evidence.en+he — a human authors the reason; nothing is fabricated).
      2. Snapshot indicators.yaml + both _generated trees, then append the schema-valid entry
         and bump the top-level `version:` integer.
      3. Recompile via tools/compile_detection so backend/frontend _generated/* + parity.json
         regenerate and RULESET_VERSION rolls (a stale artifact would redden the CI drift gate).
      4. Run the SACRED gate through an injectable-but-real seam. On rc != 0 (an FPR/recall
         regression) REVERT the snapshot and raise SystemExit — the SSOT is left byte-clean. On
         rc == 0 leave the delta + recompiled artifacts in place and return the new
         RULESET_VERSION for the operator to commit as ONE atomic, version-stamped change.

    Offline and privileged, exactly like export: NO FastAPI import, no HTTP surface (D-03).
    tests/eval_harness.py is INVOKED, never edited. `eval_runner` defaults to the real
    subprocess gate; tests inject a deterministic rc."""
    from tools import compile_detection
    runner = eval_runner or _run_eval_harness
    _prevalidate_spec(spec)

    snapshot = _snapshot_ssot()
    committed = False
    try:
        candidate_text = _build_indicators_with_delta(spec)
        _validate_candidate(candidate_text, spec)          # schema gate — before disk
        INDICATORS_YAML.write_bytes(candidate_text.encode("utf-8"))
        if compile_detection.main([]) != 0:                # recompile — step 3, not optional
            raise RuntimeError("recompile failed for the candidate delta — SSOT reverted")
        rc = runner()                                      # step 4 — the sacred FPR/recall gate
        if rc != 0:
            raise SystemExit(
                "promotion REFUSED: eval harness failed (rc=%d) — FPR/recall would regress. "
                "The SSOT has been reverted; nothing shipped." % rc)
        committed = True
        version = _read_ruleset_version()
        print("promotion PASSED the eval harness. New RULESET_VERSION=%s" % version)
        print("Commit ONE atomic change: detection-data/indicators.yaml + the recompiled "
              "backend/detection/_generated + frontend/detection/_generated.")
        return version
    finally:
        if not committed:
            _restore_ssot(snapshot)


def _tracked_detection_yaml() -> list[str]:
    """The tracked detection-data/*.yaml source files a rollback reverts (indicators.yaml
    plus any other promoted SSOT document), as repo-relative paths."""
    out = subprocess.run(["git", "ls-files", "detection-data/*.yaml"],
                         cwd=str(_ROOT), capture_output=True, text=True)
    return [ln for ln in out.stdout.splitlines() if ln.strip()]


def rollback(to: str = "HEAD") -> str:
    """Revert to the prior versioned detection release — LEARN-02 rollback (D-02).

    Because every promotion is ONE atomic, version-stamped commit (see promote), a
    rollback is a git-backed revert of the detection-data SOURCE to a prior committed
    state followed by a recompile — so _generated/* + RULESET_VERSION return to that
    prior stamp. `to` is the git ref to restore (default HEAD = the last committed
    version: discard an as-yet-uncommitted promotion; pass HEAD~1 to undo a promotion
    you already committed). Offline; no HTTP.

    Reuses the shared _snapshot_ssot/_restore_ssot guard so a failed `git checkout` or
    recompile cannot leave a half-reverted tree. Returns the restored RULESET_VERSION."""
    from tools import compile_detection
    yamls = _tracked_detection_yaml()
    if not yamls:
        raise RuntimeError("no tracked detection-data/*.yaml to roll back")

    # Snapshot EVERY yaml the checkout below reverts (not just indicators.yaml), so the
    # failure guard restores the FULL SSOT if the post-checkout recompile fails (H-01).
    snapshot = _snapshot_ssot(extra_paths=tuple(_ROOT / y for y in yamls))
    done = False
    try:
        checkout = subprocess.run(["git", "checkout", to, "--", *yamls],
                                  cwd=str(_ROOT), capture_output=True, text=True)
        if checkout.returncode != 0:
            raise RuntimeError("git checkout %s failed: %s" % (to, checkout.stderr.strip()))
        if compile_detection.main([]) != 0:                # recompile so _generated + stamp roll back
            raise RuntimeError("recompile failed after reverting detection-data")
        done = True
        version = _read_ruleset_version()
        print("rolled back detection-data to %s. RULESET_VERSION=%s" % (to, version))
        return version
    finally:
        if not done:
            _restore_ssot(snapshot)


# ---- CLI --------------------------------------------------------------------
def _print_export_audit() -> None:
    """The pre-export eyeball step for web-staged labels (ops dashboard §3.6.2).

    For every CONFIRMED row about to cross into the corpus, print its label_audit
    provenance — who staged it (token fingerprint), from where (ip), when, via which
    surface (web/cli). A row with NO audit trail was labeled by the pre-dashboard CLI
    path; that is stated rather than hidden. Purely informational: export's own rules
    are unchanged."""
    from backend import repository
    try:
        q = store._run(lambda: repository.read_review_queue_with_seq())
        confirmed = [r for r in q if r.get("review_status") == "confirmed"]
        audits = store._run(lambda: repository.list_label_audit_for(
            [r["seq"] for r in confirmed]))
    except Exception as exc:                                # pragma: no cover
        print("show-audit unavailable: %s" % exc, file=sys.stderr)
        return
    if not confirmed:
        print("show-audit: no confirmed rows pending export.")
        return
    print("Confirmed rows about to export, with their label provenance:")
    for r in confirmed:
        lab = r.get("label") or {}
        print("  seq=%s  %s/%s  family=%s" % (r["seq"], lab.get("verdict"),
                                              lab.get("lang"), lab.get("family")))
        trail = audits.get(r["seq"]) or []
        if not trail:
            print("       (no audit rows — labeled via the local CLI, not the dashboard)")
        for a in trail:
            print("       %s %s by token_fp=%s ip=%s [%s]"
                  % (_fmt_ts(a.get("ts")), a.get("action"), a.get("token_fp"),
                     a.get("ip"), a.get("source")))


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="review_queue",
        description="FraudSafe operator review + export — LOCAL and offline; no HTTP surface. "
                    "The engine suggests, a human confirms, export is a deliberate step.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="show pending captures with the engine's suggestion")

    c = sub.add_parser("confirm", help="record a HUMAN-confirmed label on one pending case")
    c.add_argument("index", type=int, help="the case index from `list`")
    c.add_argument("--family", default=None, help="the confirmed fraud family (required for a scam)")
    c.add_argument("--channel", required=True, help="text | call | email | social | url ...")
    c.add_argument("--lang", required=True, choices=["en", "he"])
    g = c.add_mutually_exclusive_group()
    g.add_argument("--scam", action="store_const", const="scam", dest="verdict",
                   help="confirm as a scam (default)")
    g.add_argument("--benign", action="store_const", const="benign", dest="verdict",
                   help="confirm as a benign hard-negative")
    c.set_defaults(verdict="scam")

    e = sub.add_parser("export", help="append CONFIRMED cases to the corpus (deliberate, separate)")
    e.add_argument("--target", default=str(CORPUS_PATH),
                   help="corpus file to append to (default: the real tests/corpus.py)")
    e.add_argument("--show-audit", action="store_true",
                   help="before exporting, print each confirmed row's label_audit provenance "
                        "(who staged it from the web dashboard, when, from where) so the local "
                        "human eyeballs what a web session labeled before any corpus byte moves")

    pr = sub.add_parser("promote",
                        help="eval-gated: ship a versioned indicator delta into the SSOT (offline, human-run)")
    pr.add_argument("--id", required=True, help="indicator id — ^[a-z0-9_]+$")
    pr.add_argument("--kind", required=True, choices=list(_INDICATOR_KINDS),
                    help="rail | url | linguistic | struct")
    pr.add_argument("--weight", required=True, type=float, help="detection weight in [0.0, 1.0]")
    pr.add_argument("--regex", default=None,
                    help="portable regex (mutually exclusive with --heuristic)")
    pr.add_argument("--flags", nargs="*", default=None, choices=["i", "m", "s", "x", "u"],
                    help="regex flags (e.g. --flags i)")
    pr.add_argument("--target", default=None, choices=["raw", "normalized"],
                    help="match against raw or normalized text (regex indicators)")
    pr.add_argument("--heuristic", default=None,
                    help="named heuristic (requires --params-json; mutually exclusive with --regex)")
    pr.add_argument("--params-json", default=None,
                    help="JSON object of heuristic params (for --heuristic)")
    pr.add_argument("--evidence-en", required=True,
                    help="plain-language reason shown to users (EN) — a human authors it")
    pr.add_argument("--evidence-he", required=True,
                    help="plain-language reason shown to users (HE)")

    rb = sub.add_parser("rollback",
                        help="revert detection-data to a prior committed RULESET_VERSION + recompile")
    rb.add_argument("--to", default="HEAD",
                    help="git ref to restore detection-data to (default HEAD; use HEAD~1 to undo a "
                         "committed promotion)")

    args = p.parse_args(argv)

    if args.cmd == "list":
        return _print_list()

    if args.cmd == "confirm":
        try:
            rec = confirm(args.index, args.family, args.channel, args.lang, args.verdict)
        except (IndexError, ValueError, RuntimeError) as exc:
            print("confirm failed: %s" % exc, file=sys.stderr)
            return 1
        lab = rec["label"]
        print("confirmed [%d] as %s (family=%s, critical=%s) — the engine suggestion was NOT used"
              % (args.index, lab["verdict"], lab["family"], lab["critical"]))
        return 0

    if args.cmd == "export":
        if args.show_audit:
            _print_export_audit()
        try:
            rows = export(target=args.target)
        except RuntimeError as exc:
            print("export failed: %s" % exc, file=sys.stderr)
            return 1
        print("exported %d confirmed case(s) to %s with provenance=%s"
              % (len(rows), args.target, PROVENANCE))
        return 0

    if args.cmd == "promote":
        spec: dict = {
            "id": args.id, "kind": args.kind, "weight": args.weight,
            "flags": args.flags, "target": args.target,
            "evidence": {"en": args.evidence_en, "he": args.evidence_he},
        }
        if args.regex is not None:
            spec["regex"] = args.regex
        if args.heuristic is not None:
            spec["heuristic"] = args.heuristic
            if args.params_json:
                import json
                try:
                    spec["params"] = json.loads(args.params_json)
                except json.JSONDecodeError as exc:
                    print("promote failed: --params-json is not valid JSON: %s" % exc, file=sys.stderr)
                    return 1
        try:
            promote(spec)
        except SystemExit as exc:                 # eval refusal — a clean non-zero, not a crash
            print(str(exc), file=sys.stderr)
            return 1
        except Exception as exc:                  # invalid spec / schema / recompile failure
            print("promote failed: %s" % exc, file=sys.stderr)
            return 1
        return 0

    if args.cmd == "rollback":
        try:
            rollback(to=args.to)
        except Exception as exc:
            print("rollback failed: %s" % exc, file=sys.stderr)
            return 1
        return 0

    return 2   # unreachable: subparser is required


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
