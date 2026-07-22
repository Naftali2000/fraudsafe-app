"""FraudSafe ML-training ingest CLI — licensed external text -> TRAINING-ONLY set.

This is the suggest->human-confirm->export sibling of `tools/ingest_dataset.py`,
re-skinned for one job: build the curated, attributed, TRAINING-ONLY external set
Plan 04-03's trainer augments the 560-case corpus with (D-02) — WITHOUT ever
leaking an eval/holdout case back in as training. It writes JSONL to
`detection-data/ml/training_external.jsonl`, NEVER to `tests/corpus.py`.

Why a SEPARATE tool from ingest_dataset.py, and why it cannot touch the corpus:

  • Different destination, different invariant. ingest_dataset.py grows the EVAL
    corpus; this tool grows the TRAINING set. The two must stay disjoint or the
    holdout "generalisation" is really memorisation (03-RESEARCH Pitfall 5 /
    AI-SPEC §5 holdout discipline). Every record is tagged `training_only: true`
    and carries NO campaign_id, so Plan 03 concatenates it to the FIT partition
    exclusively and the leakage-safe holdout stays sourced only from the corpus.
  • Leakage guard at the git boundary (T-04-04). `export` de-duplicates every
    candidate against `tests/corpus.py` (normalized text) and REFUSES to write a
    record whose text is already an eval case — EXACT match OR a >=40-char substring
    overlap (a truncated/extended capture of the same message, which exact-only
    de-dup misses and which would memorise a holdout case). It also de-dups against
    the target JSONL so a re-run never double-appends. The corpus is read, never written.

The three label/PII invariants, mirrored from ingest_dataset.py / review_queue.py:

  • The engine SUGGESTS, the label comes from published GROUND TRUTH (CALIB-05,
    never engine-derived). `ingest` runs each row in-process through
    `orchestrator.analyze()` to record the engine's SUGGESTION *for context only*
    (it is what proves the recall gap — the engine leaves these smishing SAFE).
    The exported `label` is derived from the dataset's own researcher-published
    LABEL (Smishing/spam/ham -> scam/benign), NEVER from the engine's guess.
  • Export is gated on an explicit `confirmed: true` flag (the corpus-poisoning
    defense, T-04-03). `ingest` emits `confirmed: false` records; a human either
    hand-edits the batch or runs `confirm --from-ground-truth` (which stamps the
    researcher label as the confirmed label — the sanctioned non-interactive
    human-confirm, validated by the blocking spot-check checkpoint, Plan 04-02
    Task 2). `export` skips any record whose `confirmed` is not true and never
    reads `engine_suggestion` for the label.
  • PII re-scrub at the export boundary (T-04-05, the 03-05 control). `export`
    re-runs the SAME `review_capture.scrub_recipient_pii` on each message before
    it is written: the recipient's greeting name / e-mail / long ID run is
    stripped, the scammer's URL / phone / wallet / handle (the detection signal)
    is kept.

Honest label mapping (FraudSafe is a FRAUD detector, not a spam filter — SKILL.md
"smishing != marketing spam"):
    Smishing / phishing / smish  -> "scam"    (real fraud — the recall lift)
    spam (marketing) / ham       -> "benign"  (unsolicited-but-not-fraud + legit)

Record shape (one JSON object per line):
    {text, label, lang, source, license, training_only: true,
     dataset_label, group, engine_suggestion}

Run it (the two curation groups D-02 calls for — both from the CC BY 4.0
Mendeley SMS Phishing Dataset, one licensed public corpus used two ways):

    # Group 1 — the 91 recall-gap smishing 03-07 deliberately held back:
    py tools/ingest_ml_training.py ingest --source mendeley_sms_phishing \
        --group recall_gap --from-batch data/datasets/review_mendeley.json \
        --held-back-only --out data/datasets/ml_batch_recall_gap.json
    py tools/ingest_ml_training.py confirm \
        --batch data/datasets/ml_batch_recall_gap.json --from-ground-truth
    py tools/ingest_ml_training.py export \
        --batch data/datasets/ml_batch_recall_gap.json

    # Group 2 — a fresh de-duplicated sample of the same public phishing corpus:
    py tools/ingest_ml_training.py ingest --source mendeley_sms_phishing \
        --group public_corpus --csv data/datasets/Dataset_5971.csv \
        --sample-scam 80 --sample-benign 140 --out data/datasets/ml_batch_public.json
    py tools/ingest_ml_training.py confirm \
        --batch data/datasets/ml_batch_public.json --from-ground-truth
    py tools/ingest_ml_training.py export \
        --batch data/datasets/ml_batch_public.json

Stdlib only (argparse, csv, json, random, re) plus the repo's own detection seams;
deliberately no numpy / pandas / sklearn. Runs OFFLINE — no network, no download.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

# Repo root on the path so `py tools/ingest_ml_training.py ...` runs as a script
# and `import tools.ingest_ml_training` works (tools/ is a PEP-420 namespace pkg).
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from backend.schema import AnalyzeRequest                             # noqa: E402
# In-process analyze() is the SUGGESTION source (never a per-row API call) — the
# same idiom ingest_dataset.py uses. v.fraud_family/v.risk_level are recorded for
# CONTEXT only (they prove the recall gap); they are NEVER the exported label.
from backend.detection.orchestrator import analyze                   # noqa: E402
# The ONE PII scrub, reused at the export boundary (defense-in-depth, T-04-05).
from backend.detection.review_capture import scrub_recipient_pii     # noqa: E402
# Re-skin, don't re-invent: reuse ingest_dataset's dataset reader, synthetic-row
# guard, and honest label map rather than duplicating them (plan directive).
from tools.ingest_dataset import read_dataset, is_synthetic, map_verdict  # noqa: E402


# ---- constants -------------------------------------------------------------
# The committed, TRAINING-ONLY output (NOT the eval corpus). Lives under the
# committed detection-data/ SSOT tree, beside calibration.yaml / LANDSCAPE.md.
TRAINING_PATH = _ROOT / "detection-data" / "ml" / "training_external.jsonl"
DATASETS_DIR = _ROOT / "data" / "datasets"       # gitignored raw + intermediate-batch drop
CORPUS_PATH = _ROOT / "tests" / "corpus.py"      # READ ONLY — the leakage de-dup source

DEFAULT_SEED = 20260722          # fixed so a balanced sample is deterministic/reproducible
DEFAULT_LICENSE = "CC BY 4.0"    # the Mendeley + UCI sources are both CC BY 4.0

# map_verdict returns "scam"/"benign"; the corpus `label` vocabulary is the same,
# so an external record concatenates onto a corpus case with no remapping.
_VALID_LABELS = ("scam", "benign")


# ---- leakage de-dup source: the eval corpus (read, never written) ----------
def _dedup_key(text: str) -> str:
    """A normalized text key for leakage de-dup: whitespace-collapsed, lowered.

    The corpus's `dataset:mendeley` cases were exported by ingest_dataset.py WITHOUT
    a PII scrub, and these candidates are still raw (the scrub happens later, at
    export), so a normalized RAW-vs-RAW comparison catches every reused eval case."""
    return " ".join((text or "").split()).strip().lower()


def corpus_keys() -> set[str]:
    """Every eval-corpus case text as a normalized de-dup key (the leakage guard).

    Imported lazily so the module has no import-time dependency on a built corpus
    (tests point CORPUS_PATH elsewhere). A candidate whose key is in this set is an
    eval/holdout case and MUST NOT be re-used as training (T-04-04 / AI-SPEC §5)."""
    from tests.corpus import all_cases
    return {_dedup_key(c["text"]) for c in all_cases() if c.get("text")}


def corpus_keys_list() -> list[str]:
    """The same corpus keys as an ordered list, for SUBSTRING near-dup detection.

    Exact-set membership catches an identical reuse; a truncated or extended CAPTURE
    of the same smishing template (the eval case with a trailing signature stripped,
    or vice-versa) is a different string but the SAME message — and letting it cross
    into training memorises a holdout case (AI-SPEC §5 / 03-RESEARCH Pitfall 5)."""
    from tests.corpus import all_cases
    return [_dedup_key(c["text"]) for c in all_cases() if c.get("text")]


# Minimum key length for substring near-dup matching. Short shared boilerplate
# ("call me back", "thank you") must NOT collapse two distinct messages; only a
# >=40-char contiguous overlap is a genuine reused capture rather than coincidence.
_NEAR_DUP_MIN = 40


def _is_corpus_leak(key: str, exact: set[str], corpus_list: list[str]) -> bool:
    """True if `key` reuses an eval-corpus case: EXACT match, OR a >=40-char
    bidirectional substring overlap (a truncated/extended capture of one message).

    Exact-only de-dup let near-duplicate templates leak into training and inflate the
    holdout (memorisation, not generalisation). This closes that gap at the git
    boundary (T-04-04) while the length floor keeps genuinely distinct short messages."""
    if key in exact:
        return True
    if len(key) < _NEAR_DUP_MIN:
        return False
    for ck in corpus_list:
        if len(ck) >= _NEAR_DUP_MIN and (key in ck or ck in key):
            return True
    return False


# ---- ingest: source rows -> engine-suggested, ground-truth-proposed batch ---
def _held_back_rows(batch_path: str | Path) -> list[dict]:
    """The recall-gap group: the cases a prior ingest batch left UNCONFIRMED.

    `data/datasets/review_mendeley.json` is the 03-07 review batch; its 91
    `confirmed != true` cases are the real smishing the engine misses that 03-07
    deliberately did NOT add to the corpus (adding undetected scams would breach the
    recall budget). They are exactly the recall gap the ML head must help close, and
    — being held back — are guaranteed absent from the corpus. Returns {label(raw),
    text} dicts shaped like read_dataset's output so one ingest path serves both."""
    data = json.loads(Path(batch_path).read_text(encoding="utf-8"))
    rows: list[dict] = []
    for c in data.get("cases", []):
        if c.get("confirmed") is True:
            continue                       # already in the eval corpus — never a training row
        text = (c.get("text") or "").strip()
        if not text:
            continue
        rows.append({"label": c.get("dataset_label") or "", "text": text, "_raw": {}})
    return rows


def _balanced_sample(cases: list[dict], per_label: dict[str, int | None],
                     seed: int) -> list[dict]:
    """Down-sample per training label with a fixed seed (deterministic).

    `per_label` maps "scam"/"benign" -> a cap (or None = take all). Within a label,
    selection is shuffled by `random.Random(seed)` over the dataset order and, for
    benign, spread across the raw sub-labels (marketing `spam` vs `ham`) round-robin
    so the fraud-vs-marketing-spam hard-negatives are represented, not just easy ham.

    Cases here are pre-confirm, so their class lives in `proposed_label` (`label`
    is still None until `confirm` promotes the ground-truth label)."""
    by_label: dict[str, list[dict]] = {"scam": [], "benign": []}
    for c in cases:
        by_label[c["proposed_label"]].append(c)
    picked: list[dict] = []
    rng = random.Random(seed)
    for label, bucket in by_label.items():
        cap = per_label.get(label)
        if cap is None or cap >= len(bucket):
            picked.extend(bucket)
            continue
        # Group by raw sub-label, shuffle each, then round-robin to `cap`.
        subs: dict[str, list[dict]] = {}
        for c in bucket:
            subs.setdefault((c.get("dataset_label") or "").lower(), []).append(c)
        for s in subs.values():
            rng.shuffle(s)
        order = sorted(subs.keys())
        chosen: list[dict] = []
        i = 0
        while len(chosen) < cap and any(subs[k] for k in order):
            k = order[i % len(order)]
            if subs[k]:
                chosen.append(subs[k].pop())
            i += 1
        picked.extend(chosen)
    return picked


def ingest(source: str, group: str, rows: list[dict], lang: str = "en",
           license_: str = DEFAULT_LICENSE, sample_scam: int | None = None,
           sample_benign: int | None = None, seed: int = DEFAULT_SEED,
           exclude_corpus: bool = True, exclude_jsonl: str | Path | None = TRAINING_PATH) -> dict:
    """Turn licensed (label, text) rows into a review batch of CONFIRMABLE cases.

    Pipeline: drop synthetic -> map the researcher label to scam/benign -> drop any
    row already in the eval corpus (leakage) or ALREADY WRITTEN to the training JSONL
    (cross-group de-dup) or duplicated within the batch -> run the engine SUGGESTION
    (context only) -> balance/sample -> emit `confirmed: false` records carrying a
    `proposed_label` a human (or `confirm --from-ground-truth`) promotes to the
    confirmed `label`. Excluding the JSONL here keeps the balanced sample accurate
    when a second group is ingested after the first is exported (export re-checks
    anyway, defense-in-depth). Nothing is written to the JSONL here."""
    seen = corpus_keys() if exclude_corpus else set()
    if exclude_jsonl is not None:
        seen |= _existing_keys(Path(exclude_jsonl))
    batch_seen: set[str] = set()
    cases: list[dict] = []
    dropped_synth = skipped_label = skipped_leak = skipped_dup = 0
    for r in rows:
        if is_synthetic(r):
            dropped_synth += 1
            continue
        label = map_verdict(r["label"])          # "scam" | "benign" | None
        if label is None:
            skipped_label += 1
            continue
        key = _dedup_key(r["text"])
        if key in seen:                          # already an eval/holdout case (T-04-04)
            skipped_leak += 1
            continue
        if key in batch_seen:                    # duplicate within this source
            skipped_dup += 1
            continue
        batch_seen.add(key)
        v = analyze(AnalyzeRequest(channel="text", content=r["text"]))
        cases.append({
            "text": r["text"],
            "lang": lang,
            "dataset_label": r["label"],         # the raw researcher label (audit trail)
            # engine SUGGESTION — CONTEXT ONLY (proves the recall gap); NEVER the label:
            "engine_suggestion": {"family": v.fraud_family, "risk": v.risk_level},
            # ground-truth-derived label proposal; `confirm` promotes it to `label`:
            "proposed_label": label,
            # HUMAN gate — export refuses a record whose `confirmed` is not true:
            "confirmed": False,
            "label": None,
        })
    cases = _balanced_sample(cases, {"scam": sample_scam, "benign": sample_benign}, seed)
    n_scam = sum(1 for c in cases if c["proposed_label"] == "scam")
    return {
        "source": source,
        "group": group,
        "license": license_,
        "lang": lang,
        "generated_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": ("engine_suggestion is CONTEXT ONLY (it proves the recall gap). The "
                 "exported label comes from the dataset's published researcher LABEL "
                 "(CALIB-05, never engine-derived); export refuses confirmed != true."),
        "counts": {"in_rows": len(rows), "dropped_synthetic": dropped_synth,
                   "skipped_unknown_label": skipped_label, "skipped_corpus_leak": skipped_leak,
                   "skipped_intra_dup": skipped_dup, "in_batch": len(cases),
                   "scam": n_scam, "benign": len(cases) - n_scam},
        "cases": cases,
    }


# ---- confirm: promote the GROUND-TRUTH label (never the engine suggestion) ---
def confirm_from_ground_truth(batch: dict) -> int:
    """Stamp each case's researcher-published label as the confirmed `label`.

    This is the sanctioned NON-INTERACTIVE human-confirm (the briefing): the Mendeley
    LABEL column is researcher-provided ground truth, so promoting it is a human
    label, NOT the engine's guess — and the blocking spot-check checkpoint (Task 2)
    is the gate that validates it. It reads ONLY `proposed_label` (derived from the
    dataset label); it NEVER reads `engine_suggestion` (CALIB-05). Returns the count
    confirmed. Idempotent: re-running re-stamps the same labels."""
    n = 0
    for c in batch.get("cases", []):
        proposed = c.get("proposed_label")
        if proposed not in _VALID_LABELS:
            continue
        c["label"] = proposed                    # from GROUND TRUTH, never engine_suggestion
        c["confirmed"] = True
        c["confirmation_source"] = "dataset_ground_truth"
        n += 1
    return n


# ---- export: append CONFIRMED, PII-scrubbed, de-duped JSONL (the git boundary) ---
def _existing_keys(target: Path) -> set[str]:
    """De-dup keys already in the target JSONL, so export is idempotent (a re-run
    never double-appends). Missing/empty file -> empty set."""
    if not target.exists():
        return set()
    keys: set[str] = set()
    for line in target.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            keys.add(_dedup_key(json.loads(line).get("text", "")))
        except json.JSONDecodeError:
            continue
    return keys


def export(batch: dict | str | Path, target: str | Path = TRAINING_PATH,
           check_leakage: bool = True) -> dict:
    """Append every CONFIRMED case to the JSONL as a training-only record.

    Refuses (skips) any case whose `confirmed` is not true or whose `label` is not a
    valid training label — the engine's suggestion never auto-exports (CALIB-05).
    Each surviving message is PII-RE-SCRUBBED at this git boundary (T-04-05), and
    RE-CHECKED against the eval corpus + the existing JSONL (T-04-04, idempotent).
    Every written record is tagged `training_only: true` and carries NO campaign_id,
    so it is structurally excluded from the leakage-safe holdout. Returns a counts
    dict; appends nothing when nothing is confirmed."""
    if isinstance(batch, (str, Path)):
        batch = json.loads(Path(batch).read_text(encoding="utf-8"))
    target = Path(target)
    source = batch.get("source") or "unknown"
    group = batch.get("group") or "unknown"
    license_ = batch.get("license") or DEFAULT_LICENSE

    leak = corpus_keys() if check_leakage else set()
    leak_list = corpus_keys_list() if check_leakage else []
    seen = _existing_keys(target)
    lines: list[str] = []
    written = skipped_unconfirmed = skipped_leak = skipped_dup = 0
    for c in batch.get("cases", []):
        if c.get("confirmed") is not True:
            skipped_unconfirmed += 1          # deliberate: only human-confirmed cases cross
            continue
        label = c.get("label")
        if label not in _VALID_LABELS:
            skipped_unconfirmed += 1          # confirmed but no valid ground-truth label
            continue
        scrubbed = scrub_recipient_pii(c.get("text", ""))   # recipient PII out; artifacts kept
        raw_key = _dedup_key(c.get("text", ""))  # corpus leak: RAW-vs-RAW (the corpus is unscrubbed)
        if _is_corpus_leak(raw_key, leak, leak_list):
            skipped_leak += 1                  # eval/holdout case OR near-dup capture — refuse it
            continue
        # Idempotency/intra-dup de-dup keys on the STORED (scrubbed) text, matching
        # `_existing_keys` — so two raw messages that differ only in a scrubbed recipient
        # name collapse to a single training record instead of a post-scrub duplicate.
        out_key = _dedup_key(scrubbed)
        if out_key in seen:
            skipped_dup += 1                   # already in the JSONL (or a post-scrub twin)
            continue
        seen.add(out_key)
        rec = {
            "text": scrubbed,
            "label": label,                    # GROUND TRUTH (scam|benign), never engine-derived
            "lang": c.get("lang") or batch.get("lang") or "en",
            "source": source,
            "license": license_,
            "training_only": True,             # excluded from the holdout by construction
            "dataset_label": c.get("dataset_label"),
            "group": group,
            "engine_suggestion": c.get("engine_suggestion"),   # context only
        }
        lines.append(json.dumps(rec, ensure_ascii=False))
        written += 1

    if lines:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
    return {"written": written, "skipped_unconfirmed": skipped_unconfirmed,
            "skipped_corpus_leak": skipped_leak, "skipped_existing_dup": skipped_dup,
            "target": str(target)}


# ---- CLI --------------------------------------------------------------------
def _default_batch_out(source: str, group: str) -> Path:
    return DATASETS_DIR / ("ml_batch_%s_%s.json" % (source, group))


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="ingest_ml_training",
        description="FraudSafe ML-training ingest — LOCAL and offline. The engine "
                    "SUGGESTS (context only), the dataset's researcher LABEL is the "
                    "ground truth, export is a deliberate confirmed-only step that "
                    "de-dups against the eval corpus. Writes JSONL, never the corpus.")
    sub = p.add_subparsers(dest="cmd", required=True)

    ing = sub.add_parser("ingest", help="licensed rows -> confirmable review batch (JSON)")
    ing.add_argument("--source", required=True, help="dataset tag, e.g. mendeley_sms_phishing")
    ing.add_argument("--group", required=True, choices=["recall_gap", "public_corpus"],
                     help="curation group (recall_gap = held-back misses; public_corpus = fresh sample)")
    src = ing.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="path to a (LABEL,TEXT) dataset CSV")
    src.add_argument("--from-batch", help="path to a prior ingest_dataset review batch JSON")
    ing.add_argument("--held-back-only", action="store_true",
                     help="with --from-batch: take only the confirmed!=true (held-back) cases")
    ing.add_argument("--license", default=DEFAULT_LICENSE, help="license of the source (attribution)")
    ing.add_argument("--lang", default="en", choices=["en", "he"])
    ing.add_argument("--label-col", default=None, help="override the CSV label column")
    ing.add_argument("--text-col", default=None, help="override the CSV text column")
    ing.add_argument("--sample-scam", type=int, default=None, help="cap the scam rows (balanced)")
    ing.add_argument("--sample-benign", type=int, default=None, help="cap the benign rows (balanced)")
    ing.add_argument("--seed", type=int, default=DEFAULT_SEED, help="sampling seed (deterministic)")
    ing.add_argument("--out", default=None, help="review-batch JSON path (default: gitignored data/datasets/)")

    cf = sub.add_parser("confirm", help="stamp the researcher ground-truth label as confirmed")
    cf.add_argument("--batch", required=True, help="path to the review-batch JSON")
    cf.add_argument("--from-ground-truth", action="store_true", required=True,
                    help="confirm using the dataset's published LABEL (never the engine suggestion)")

    exp = sub.add_parser("export", help="append CONFIRMED batch cases to the training JSONL")
    exp.add_argument("--batch", required=True, help="path to the confirmed review-batch JSON")
    exp.add_argument("--out", default=str(TRAINING_PATH),
                     help="training JSONL to append to (default: detection-data/ml/training_external.jsonl)")

    args = p.parse_args(argv)

    if args.cmd == "ingest":
        if args.from_batch:
            rows = _held_back_rows(args.from_batch) if args.held_back_only \
                else read_dataset(args.from_batch, label_col=args.label_col, text_col=args.text_col)
        else:
            rows = read_dataset(args.csv, label_col=args.label_col, text_col=args.text_col)
        batch = ingest(args.source, args.group, rows, lang=args.lang, license_=args.license,
                       sample_scam=args.sample_scam, sample_benign=args.sample_benign, seed=args.seed)
        out = Path(args.out) if args.out else _default_batch_out(args.source, args.group)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(batch, ensure_ascii=False, indent=2), encoding="utf-8")
        c = batch["counts"]
        print("ingested %s/%s: rows %d, -%d synth, -%d unknown-label, -%d corpus-leak, "
              "-%d intra-dup -> %d in batch (%d scam / %d benign)"
              % (args.source, args.group, c["in_rows"], c["dropped_synthetic"],
                 c["skipped_unknown_label"], c["skipped_corpus_leak"], c["skipped_intra_dup"],
                 c["in_batch"], c["scam"], c["benign"]))
        print("review batch -> %s  (confirm, then export)" % out)
        return 0

    if args.cmd == "confirm":
        path = Path(args.batch)
        batch = json.loads(path.read_text(encoding="utf-8"))
        n = confirm_from_ground_truth(batch)
        path.write_text(json.dumps(batch, ensure_ascii=False, indent=2), encoding="utf-8")
        print("confirmed %d case(s) from dataset ground truth (engine suggestion NOT used) in %s"
              % (n, path))
        return 0

    if args.cmd == "export":
        res = export(args.batch, target=args.out)
        print("exported %d record(s) to %s  (skipped %d unconfirmed, %d corpus-leak, %d existing-dup)"
              % (res["written"], res["target"], res["skipped_unconfirmed"],
                 res["skipped_corpus_leak"], res["skipped_existing_dup"]))
        return 0

    return 2   # unreachable: subparser is required


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
