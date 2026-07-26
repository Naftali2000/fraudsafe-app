"""Hash-verify the bundled compact-ML model against its pinned provenance (CALIB-03 drift gate).

Guards the artifact that is ACTUALLY SERVED: `backend/detection/_models/ml_signal_tfidf.onnx`, the
word-TF-IDF + calibrated-logistic graph `backend/detection/ml_signal.py` loads on the live
/api/analyze path. If the committed binary ever stops matching
`detection-data/calibration.yaml -> provenance.model_sha256`, the fitted `ml_cap`/`ml_weight` in
calibration no longer describe the model in the box — so a swapped, truncated, or LFS-unresolved
file must be a red build rather than a silent behavior change.

WHY THIS SCRIPT EXISTS (the bug it replaces)
The drift job used to run `tools/train_ml_signal.py --check`. That script builds the **e5 embedder**
(`ml_signal.int8.onnx`), which Phase 4 SIDELINED in favor of the TF-IDF model — and it imports
`onnxruntime_extensions` at module scope, a package that moved to `requirements-train.txt` in the
same phase. CI installs only `requirements.txt`, so the step raised ModuleNotFoundError and the
drift gate failed on every run from Phase 4 onward. Because that job is not a REQUIRED check, the
board went red without blocking a single merge, and the SSOT-integrity gate quietly stopped
protecting anything.

Deliberately lean: stdlib + PyYAML only. No onnxruntime, no extensions, no training stack, no
git-LFS dependency — this must be the cheapest possible step that still proves the shipped model is
the fitted model.

    py tools/check_ml_model.py          # exit 0 = the bundled model matches its pin
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAL_YAML = ROOT / "detection-data" / "calibration.yaml"
MODEL = ROOT / "backend" / "detection" / "_models" / "ml_signal_tfidf.onnx"

# A git-LFS pointer is a small text file starting with this line. Checking for it turns the
# confusing "hash mismatch" you get from an unresolved pointer into an actionable message.
LFS_POINTER_PREFIX = b"version https://git-lfs.github.com/spec/"


def main() -> int:
    if not CAL_YAML.exists():
        print(f"ERROR: {CAL_YAML.relative_to(ROOT)} not found", file=sys.stderr)
        return 2
    try:
        import yaml
    except ImportError:
        print("ERROR: PyYAML is required (it is pinned in requirements.txt)", file=sys.stderr)
        return 2

    cal = yaml.safe_load(CAL_YAML.read_text(encoding="utf-8")) or {}
    expected = ((cal.get("provenance") or {}).get("model_sha256") or "").strip()
    if not expected:
        print("ERROR: provenance.model_sha256 is missing from calibration.yaml — refusing to pass "
              "a gate with nothing to compare against", file=sys.stderr)
        return 2

    if not MODEL.exists():
        print(f"ERROR: bundled model {MODEL.relative_to(ROOT)} is missing", file=sys.stderr)
        return 1

    blob = MODEL.read_bytes()
    if blob.startswith(LFS_POINTER_PREFIX):
        print(f"ERROR: {MODEL.relative_to(ROOT)} is an UNRESOLVED git-LFS pointer, not the model. "
              f"Run `git lfs pull` (or set lfs: true on the checkout step).", file=sys.stderr)
        return 1

    actual = hashlib.sha256(blob).hexdigest()
    if actual != expected:
        print("ERROR: bundled compact-ML model does NOT match its pinned provenance.",
              file=sys.stderr)
        print(f"  file     : {MODEL.relative_to(ROOT)} ({len(blob):,} bytes)", file=sys.stderr)
        print(f"  expected : {expected}", file=sys.stderr)
        print(f"  actual   : {actual}", file=sys.stderr)
        print("  The fitted ml_cap/ml_weight in calibration.yaml describe a DIFFERENT model than "
              "the one committed. Re-fit, or restore the correct binary.", file=sys.stderr)
        return 1

    print(f"compact-ML model OK — {MODEL.name} ({len(blob):,} bytes) matches "
          f"provenance.model_sha256 {expected[:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
