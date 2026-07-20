"""FraudSafe dataset ingest CLI — real licensed scam text -> human-confirmed corpus.

This is the one-time, OFFLINE, human-in-the-loop tool that grows the English eval
corpus (CALIB-05 / D-01, D-02) from real, licensed, human-labeled scam datasets —
Mendeley "SMS Phishing Dataset" (CC BY 4.0, the anchor) and UCI "SMS Spam
Collection" (CC BY 4.0, supplemental). It is the SUGGEST->CONFIRM->EXPORT sibling
of tools/review_queue.py (which does the same for beta captures), and it obeys the
same hard rule: the engine only SUGGESTS a family to speed review; a human CONFIRMS
every label. The current engine NEVER assigns the ground-truth label (CALIB-05 /
D-04) — so no case here ever carries an "engine*" provenance.

Why this shape (the three security invariants, mirrored from review_queue.py):

  • The engine SUGGESTS, a human CONFIRMS. `ingest` runs each dataset row in-process
    through orchestrator.analyze() to pre-fill a SUGGESTED family and emits a review
    batch (JSON) of `confirmed: false` cases. Nothing reaches the corpus until a
    human sets `confirmed: true` and supplies the real family/channel/verdict. The
    engine's suggestion is a hint, never the label (T-03-07a).
  • SAMPLE, don't bulk-ingest (D-02). `ingest` caps the batch at `--sample N` and
    balances across (verdict, suggested-family) buckets so one dataset — or one
    loud family — cannot swamp the corpus or the EN:HE balance. The EN:HE imbalance
    is itself a deliberate, user-accepted deferral (HE grows via LEARN-01 capture);
    this tool grows EN only and never floods it.
  • No synthetic / model-derived rows become ground truth (defensive). `ingest`
    drops any row a dataset flags synthetic/generated/model-derived (a `synthetic`
    column, or a provenance/source column naming a generator). Mendeley + UCI are
    real-sourced, but the guard travels with the tool so a future dataset cannot
    quietly leak fabricated rows into the corpus.

Honest label mapping (FraudSafe is a FRAUD detector, not a spam filter — SKILL.md):
  smishing / phishing / scam  -> a SCAM case (engine suggests the family; human
                                 confirms the specific FraudSafe family + channel)
  ham / (marketing) spam      -> a BENIGN hard-negative (generic spam is not fraud)

Confirmed cases are appended to tests/corpus.py as the corpus 6-tuple
`(text, channel, sender, family_hint, lang, "dataset:<source>")`. The provenances
`dataset:mendeley` / `dataset:uci` are already in tests.corpus.ALLOWED_PROVENANCE.

Run it (Task 2 is the human download + confirm step):

    py tools/ingest_dataset.py fetch-uci                      # best-effort UCI auto-download
    py tools/ingest_dataset.py ingest --source mendeley \
        --csv data/datasets/mendeley_sms.csv --sample 200     # -> a review batch JSON
    #   ... a human edits the batch: confirmed=true + the real family/channel ...
    py tools/ingest_dataset.py export --batch review_mendeley.json   # -> tests/corpus.py

Stdlib only — csv, argparse, json, urllib, zipfile; deliberately no third-party
data-science libraries (no numpy / pandas / sklearn). Runs offline; the UCI fetch
is best-effort and skips gracefully when there is no network.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import time
import zipfile
from pathlib import Path

# Repo root on the path so `py tools/ingest_dataset.py ...` runs as a script and
# `import tools.ingest_dataset` works (tools/ is a PEP-420 namespace package).
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from backend.schema import AnalyzeRequest                    # noqa: E402
# In-process analyze() is the SUGGESTION source (eval_harness.py:87-92 idiom /
# SKILL.md external-dataset recipe): one analyze() per row, never a per-row API
# call. v.fraud_family is a HINT to speed human review — NOT the ground truth.
from backend.detection.orchestrator import analyze           # noqa: E402


# ---- constants -------------------------------------------------------------
CORPUS_PATH = _ROOT / "tests" / "corpus.py"       # default export target; tests override it
DATASETS_DIR = _ROOT / "data" / "datasets"        # gitignored raw-dataset drop (Task 2)

# UCI SMS Spam Collection (CC BY 4.0) — a direct-download zip the tool can fetch.
# Two URL forms are tried: the current dataset-portal static path and the classic
# ml-repository mirror. Both yield a zip containing a tab-separated LABEL<TAB>TEXT
# file ("SMSSpamCollection", no header).
UCI_URLS = (
    "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
    "https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip",
)

# Honest dataset-label -> corpus-verdict map (SKILL.md: fraud detector, not spam
# filter). Anything scam-shaped becomes a SCAM to be family-confirmed by a human;
# ham and marketing spam become BENIGN hard-negatives.
_SCAM_LABELS = {"smishing", "phishing", "scam", "fraud", "spam-phishing", "smish"}
_BENIGN_LABELS = {"ham", "spam", "legit", "legitimate", "normal", "marketing", "0"}

# Column-name aliases so a (label, text) CSV need not use exact headers. The
# operator can always override with --label-col / --text-col.
_LABEL_ALIASES = ("label", "class", "category", "v1", "type", "target")
_TEXT_ALIASES = ("text", "message", "body", "content", "sms", "v2", "maintext")
# Columns that, if present and truthy, mark a row synthetic/model-derived -> drop.
_SYNTH_COLS = ("synthetic", "generated", "is_synthetic", "ai_generated", "model_derived")
_SYNTH_VALUES = {"1", "true", "yes", "y", "synthetic", "generated", "gpt", "llm", "model"}


# ---- reading a (label, text) dataset CSV -----------------------------------
def _pick_column(fieldnames: list[str], aliases: tuple[str, ...],
                 override: str | None) -> str | None:
    """Resolve a column by explicit override, then by case-insensitive alias."""
    if override:
        for f in fieldnames:
            if f == override:
                return f
        raise ValueError("column %r not found (have: %s)" % (override, ", ".join(fieldnames)))
    lower = {f.lower().strip(): f for f in fieldnames}
    for a in aliases:
        if a in lower:
            return lower[a]
    return None


def read_dataset(path: str | Path, label_col: str | None = None,
                 text_col: str | None = None) -> list[dict]:
    """Read a (label, text) dataset into a list of {label, text, _raw} dicts.

    Flexible by design because the operator supplies the file (Task 2): the
    delimiter is sniffed (comma/tab/semicolon), a header is auto-detected, and the
    label/text columns are resolved by alias or explicit override. A tab-separated
    no-header file (UCI's SMSSpamCollection) is handled as label<TAB>text."""
    path = Path(path)
    raw = path.read_text(encoding="utf-8", errors="replace")
    sample = raw[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = "\t" if "\t" in sample else ","
    try:
        has_header = csv.Sniffer().has_header(sample)
    except csv.Error:
        has_header = False

    rows: list[dict] = []
    if has_header:
        reader = csv.DictReader(io.StringIO(raw), delimiter=delimiter)
        fields = reader.fieldnames or []
        lc = _pick_column(fields, _LABEL_ALIASES, label_col)
        tc = _pick_column(fields, _TEXT_ALIASES, text_col)
        if not lc or not tc:
            raise ValueError(
                "could not find label/text columns in header %s — pass --label-col/--text-col"
                % fields)
        for rec in reader:
            rows.append({"label": (rec.get(lc) or "").strip(),
                         "text": (rec.get(tc) or "").strip(),
                         "_raw": rec})
    else:
        # Positional: first field = label, remainder = text (commas inside the
        # message survive because we re-join everything after the first field).
        for parts in csv.reader(io.StringIO(raw), delimiter=delimiter):
            if not parts:
                continue
            label = parts[0].strip()
            text = delimiter.join(parts[1:]).strip() if len(parts) > 1 else ""
            rows.append({"label": label, "text": text, "_raw": {}})
    return [r for r in rows if r["text"]]


# ---- defensive: exclude synthetic / model-derived rows ---------------------
def is_synthetic(row: dict) -> bool:
    """True if the dataset marks this row synthetic/generated/model-derived.

    Defensive (T-03-07a): Mendeley + UCI are real-sourced, but if a future dataset
    carries a `synthetic`/`generated`/`source` column naming a generator, honor it
    and keep the fabricated row out of the ground truth. Ambiguous -> keep only
    real; a row is dropped when any synthetic marker is truthy."""
    raw = row.get("_raw") or {}
    for key, val in raw.items():
        k = str(key).lower().strip()
        v = str(val).lower().strip()
        if k in _SYNTH_COLS and v in _SYNTH_VALUES:
            return True
        if k in ("provenance", "source", "origin") and v in _SYNTH_VALUES:
            return True
    return False


# ---- honest label mapping + engine SUGGESTION ------------------------------
def map_verdict(dataset_label: str) -> str | None:
    """Map a coarse dataset label to a corpus verdict, honestly (SKILL.md).

    scam-shaped (smishing/phishing) -> "scam"; ham / marketing spam -> "benign".
    Returns None for a label we do not recognise, so the caller can skip it rather
    than guess (a wrong benign/scam split is a silent corpus poison)."""
    key = (dataset_label or "").strip().lower()
    if key in _SCAM_LABELS:
        return "scam"
    if key in _BENIGN_LABELS:
        return "benign"
    return None


def suggest_family(text: str, channel: str, sender: str | None = None) -> str | None:
    """Run one in-process analyze() and return the engine's SUGGESTED family.

    A hint to speed human review — NEVER the ground-truth label (CALIB-05). Returns
    None when the engine leaves the message safe (no family to suggest)."""
    v = analyze(AnalyzeRequest(channel=channel, content=text, sender=sender))
    return v.fraud_family


# ---- sample: cap + per-bucket balancing (D-02, never bulk-ingest) ----------
def sample(cases: list[dict], cap: int | None) -> list[dict]:
    """Down-sample to `cap` cases, balanced across (verdict, suggested_family)
    buckets by round-robin, so one dataset / one family cannot swamp the corpus
    (D-02). Deterministic: buckets and their members keep dataset order. `cap`
    None or >= len returns everything (still balanced order-preserving)."""
    if cap is None or cap >= len(cases):
        return cases
    buckets: dict[tuple, list[dict]] = {}
    for c in cases:
        key = (c["suggested_verdict"], c.get("suggested_family"))
        buckets.setdefault(key, []).append(c)
    order = sorted(buckets.keys(), key=lambda k: (str(k[0]), str(k[1])))
    picked: list[dict] = []
    idx = 0
    while len(picked) < cap and any(buckets[k] for k in order):
        k = order[idx % len(order)]
        if buckets[k]:
            picked.append(buckets[k].pop(0))
        idx += 1
    return picked


# ---- ingest: dataset CSV -> engine-suggested review batch (JSON) -----------
def ingest(source: str, csv_path: str | Path, sample_n: int | None = None,
           channel: str = "text", lang: str = "en",
           label_col: str | None = None, text_col: str | None = None) -> dict:
    """Turn a (label, text) dataset into a review batch of engine-SUGGESTED cases.

    Pipeline: read -> drop synthetic -> map verdict -> engine suggests a family ->
    sample/balance -> emit a batch dict. Every case is `confirmed: false` with a
    null `family`/`verdict` a HUMAN must fill (the engine's suggestion sits beside
    it as a hint). Nothing is written to the corpus here — `export` is the separate,
    deliberate step. Returns the batch dict (also what `main` writes to JSON)."""
    rows = read_dataset(csv_path, label_col=label_col, text_col=text_col)
    cases: list[dict] = []
    dropped_synth = skipped_label = 0
    for r in rows:
        if is_synthetic(r):
            dropped_synth += 1
            continue
        verdict = map_verdict(r["label"])
        if verdict is None:
            skipped_label += 1
            continue
        suggested = suggest_family(r["text"], channel) if verdict == "scam" else None
        cases.append({
            "text": r["text"],
            "channel": channel,
            "sender": None,
            "lang": lang,
            "dataset_label": r["label"],
            # engine SUGGESTIONS — hints only, a human overrides on confirm:
            "suggested_verdict": verdict,
            "suggested_family": suggested,
            # HUMAN fills these; export refuses a case with confirmed != true:
            "confirmed": False,
            "verdict": None,
            "family": None,
        })
    cases = sample(cases, sample_n)
    return {
        "source": source,
        "provenance": "dataset:%s" % source,
        "generated_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": ("engine SUGGESTED verdict/family are HINTS only. A human MUST set "
                 "confirmed=true and fill verdict+family before export (CALIB-05/D-04)."),
        "counts": {"read": len(rows), "dropped_synthetic": dropped_synth,
                   "skipped_unknown_label": skipped_label, "in_batch": len(cases)},
        "cases": cases,
    }


# ---- export: append CONFIRMED cases to the corpus 6-tuple (deliberate) ------
def _row_literal(row: tuple) -> str:
    """A corpus 6-tuple as a valid Python source line (the corpus's own literal
    style — `repr` escapes quotes and keeps Hebrew readable)."""
    text, channel, sender, family, lang, prov = row
    return "(%r, %r, %r, %r, %r, %r)" % (text, channel, sender, family, lang, prov)


def _append_corpus(target: Path, source: str,
                   rows_scam: list[tuple], rows_benign: list[tuple]) -> None:
    """Append-only: extend SCAMS/BENIGN via `+=` blocks at EOF. Never touches an
    existing case; all_cases() reads the lists at call time so appended rows are
    picked up. No per-row date is written — the corpus time holdout is derived from
    append ORDER (03-03), and the 6-tuple carries no date field."""
    parts = [
        "",
        "",
        "# ---- dataset:%s cases exported by tools/ingest_dataset.py ----" % source,
        "# Human-CONFIRMED rows from a licensed CC BY 4.0 dataset (see NOTICE).",
        "# Engine SUGGESTED the family; a human confirmed every label (CALIB-05).",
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


def export(confirmed_batch: dict | str | Path, target: str | Path = CORPUS_PATH) -> list[tuple]:
    """Append every CONFIRMED case in a batch to the corpus as a 6-tuple with
    provenance `dataset:<source>`. Refuses (skips) any case whose `confirmed` is not
    true — engine suggestions never auto-export (CALIB-05). Deliberate and
    append-only, mirroring tools/review_queue.export.

    `confirmed_batch` is a batch dict or a path to the batch JSON; `target` is
    parameterised so tests point at a temp file (default: the real corpus). Returns
    the exported rows (empty if nothing was confirmed)."""
    if isinstance(confirmed_batch, (str, Path)):
        confirmed_batch = json.loads(Path(confirmed_batch).read_text(encoding="utf-8"))
    source = confirmed_batch.get("source") or "unknown"
    provenance = confirmed_batch.get("provenance") or ("dataset:%s" % source)

    rows_scam: list[tuple] = []
    rows_benign: list[tuple] = []
    for c in confirmed_batch.get("cases", []):
        if c.get("confirmed") is not True:
            continue                       # deliberate: only human-confirmed cases cross
        verdict = c.get("verdict")
        if verdict not in ("scam", "benign"):
            continue                       # a confirmed case must carry a human verdict
        family = c.get("family") if verdict == "scam" else None
        row = (c.get("text"), c.get("channel") or "text", c.get("sender"),
               family, c.get("lang") or "en", provenance)
        (rows_scam if verdict == "scam" else rows_benign).append(row)

    rows = rows_scam + rows_benign
    if not rows:
        return []
    _append_corpus(Path(target), source, rows_scam, rows_benign)
    return rows


# ---- best-effort UCI auto-fetch (stdlib urllib; offline-tolerant) ----------
def fetch_uci(dest_dir: str | Path = DATASETS_DIR) -> Path | None:
    """Best-effort download of the UCI SMS Spam Collection (CC BY 4.0) into
    `dest_dir` as a normalized (label,text) CSV. Offline-tolerant: any network or
    parse error prints a skip note and returns None (the license-gated Mendeley set
    stays a human download, Task 2). Uses stdlib urllib + zipfile only."""
    import urllib.request  # local import: keeps the module import-time network-free
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = dest_dir / "uci_sms_spam.csv"
    if out.exists():
        print("UCI already present at %s — skipping fetch." % out)
        return out
    for url in UCI_URLS:
        try:
            with urllib.request.urlopen(url, timeout=20) as resp:  # noqa: S310 (trusted host)
                blob = resp.read()
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                name = next((n for n in zf.namelist()
                             if "smsspam" in n.lower() or n.lower().endswith(".txt")), None)
                if not name:
                    continue
                raw = zf.read(name).decode("utf-8", errors="replace")
            with out.open("w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["label", "text"])
                for line in raw.splitlines():
                    if not line.strip():
                        continue
                    label, _, text = line.partition("\t")
                    if text:
                        w.writerow([label.strip(), text.strip()])
            print("Fetched UCI SMS Spam -> %s" % out)
            return out
        except Exception as exc:  # offline-tolerant: skip gracefully
            print("UCI fetch from %s failed (%s) — skipping (offline is fine)." % (url, exc),
                  file=sys.stderr)
    return None


# ---- CLI --------------------------------------------------------------------
def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="ingest_dataset",
        description="FraudSafe dataset ingest — LOCAL and offline. The engine "
                    "SUGGESTS a family, a human CONFIRMS every label, export is a "
                    "deliberate step. Stdlib only; no data-science dependencies.")
    sub = p.add_subparsers(dest="cmd", required=True)

    ing = sub.add_parser("ingest", help="dataset CSV -> engine-suggested review batch (JSON)")
    ing.add_argument("--source", required=True, help="dataset tag, e.g. mendeley | uci")
    ing.add_argument("--csv", required=True, help="path to the (label,text) dataset CSV")
    ing.add_argument("--sample", type=int, default=None, help="cap the batch size (balanced)")
    ing.add_argument("--channel", default="text", help="channel for these rows (SMS -> text)")
    ing.add_argument("--lang", default="en", choices=["en", "he"])
    ing.add_argument("--label-col", default=None, help="override the label column name")
    ing.add_argument("--text-col", default=None, help="override the text column name")
    ing.add_argument("--out", default=None, help="review-batch JSON path (default: review_<source>.json)")

    exp = sub.add_parser("export", help="append CONFIRMED batch cases to the corpus (deliberate)")
    exp.add_argument("--batch", required=True, help="path to the confirmed review-batch JSON")
    exp.add_argument("--target", default=str(CORPUS_PATH),
                     help="corpus file to append to (default: the real tests/corpus.py)")

    fu = sub.add_parser("fetch-uci", help="best-effort download of UCI SMS Spam (CC BY 4.0)")
    fu.add_argument("--dest", default=str(DATASETS_DIR), help="download dir (gitignored)")

    args = p.parse_args(argv)

    if args.cmd == "ingest":
        batch = ingest(args.source, args.csv, sample_n=args.sample, channel=args.channel,
                       lang=args.lang, label_col=args.label_col, text_col=args.text_col)
        out = Path(args.out) if args.out else _ROOT / ("review_%s.json" % args.source)
        out.write_text(json.dumps(batch, ensure_ascii=False, indent=2), encoding="utf-8")
        c = batch["counts"]
        print("ingested %s: read %d, dropped %d synthetic, skipped %d unknown-label -> %d in batch"
              % (args.source, c["read"], c["dropped_synthetic"], c["skipped_unknown_label"],
                 c["in_batch"]))
        print("review batch written to %s — set confirmed=true + fill verdict/family, then export."
              % out)
        return 0

    if args.cmd == "export":
        rows = export(args.batch, target=args.target)
        print("exported %d confirmed case(s) to %s" % (len(rows), args.target))
        return 0

    if args.cmd == "fetch-uci":
        got = fetch_uci(args.dest)
        return 0 if got else 1

    return 2   # unreachable: subparser is required


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
