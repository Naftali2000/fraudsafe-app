"""Fail the build when a test suite exists that no CI job runs.

WHY THIS EXISTS (2026-07-26 audit). Sixteen of the thirty-five suites in `tests/` were
wired into no job at all. They looked like gates — they were named like gates, they were
committed alongside the features they covered — but nothing ever executed them, so they
quietly stopped being true. `tests/test_security_hardening.py` had already broken against
the Phase-8/9 Postgres move: its at-rest check read a JSON file the code no longer writes,
and it would have gone on "passing" indefinitely by never running at all.

A gate nobody runs is worse than no gate, because it reads as coverage. This script makes
the omission loud: add a suite to `tests/` and CI fails until a job names it.

Run locally exactly as CI does:

    py tools/check_ci_coverage.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
TESTS = ROOT / "tests"

# Helper modules, not suites: they carry no test of their own and are imported by the
# suites that do. Keep this list SHORT and justified — it is the one way to be exempt.
NOT_SUITES = {
    "corpus.py",         # shared corpus loader
    "dbtest.py",         # shared Postgres seam
    "red_team.py",       # adversarial case bank, driven by eval_harness
}


def main() -> int:
    if not WORKFLOWS.is_dir():
        print(f"FAIL - no workflow directory at {WORKFLOWS}")
        return 1

    ci_text = "\n".join(p.read_text(encoding="utf-8", errors="replace")
                        for p in sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml")))

    suites = sorted(p.name for p in TESTS.glob("test_*.py"))
    suites += [n for n in ("eval_harness.py", "audit_deps.py") if (TESTS / n).exists()]

    orphans = [n for n in suites if n not in NOT_SUITES and n not in ci_text]

    if orphans:
        print(f"FAIL - {len(orphans)} test suite(s) exist but no CI job runs them:")
        for n in orphans:
            print(f"  x tests/{n}")
        print("\nA suite nobody runs is not a gate. Add it to a job in .github/workflows/,")
        print("or — if it is a helper module rather than a suite — add it to NOT_SUITES here")
        print("with a one-line reason.")
        return 1

    print(f"CI coverage OK - all {len(suites)} test suites in tests/ are wired into a CI job.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
