"""FraudSafe feedback cron — the SECURE self-improvement runner.

Runs INSIDE Render, where the Fernet key (FRAUDSAFE_SECRET) and the internal
database already live, so decryption never happens anywhere new. The only thing
that leaves the box is a PII-scrubbed, corpus-ready PR — the master key never
reaches GitHub or a developer laptop.

Each run:
  1. prints the READ-ONLY harvest report (pending / false-positive / miss / drift)
     to stdout — it lands in the Render cron logs.
  2. runs the existing review_queue.export(): appends any HUMAN-CONFIRMED cases to
     tests/corpus.py (append-only, PII re-scrubbed). Unconfirmed captures are
     ignored — the human-confirmation gate is never bypassed.
  3. if tests/corpus.py changed, opens a GitHub PR with the delta using a
     repo-scoped PAT (env FEEDBACK_PR_TOKEN). The required CI re-validates the FP /
     recall budgets before anyone can merge. Without the PAT it prints the diff and
     stops — so a misconfigured cron degrades to a no-op, never a silent push.

This never crashes the cron: every outward step is wrapped so one failure logs and
exits non-zero rather than throwing. It writes NOTHING except (optionally) a PR
branch — never master.

Env:
  FRAUDSAFE_DATABASE_URL   internal Render URL (already set for the service)
  FRAUDSAFE_SECRET         the Fernet key (already set for the service)
  FEEDBACK_PR_TOKEN        repo-scoped PAT: contents:write + pull_requests:write
  FEEDBACK_REPO            owner/repo (default: Naftali2000/fraudsafe-app)
  FEEDBACK_BASE            base branch for the PR (default: master)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# harvest_feedback + review_queue are the already-tested building blocks.
from tools import harvest_feedback                              # noqa: E402
from tools import review_queue                                 # noqa: E402
from backend import store                                      # noqa: E402

REPO = os.environ.get("FEEDBACK_REPO", "Naftali2000/fraudsafe-app")
BASE = os.environ.get("FEEDBACK_BASE", "master")
CORPUS_REL = "tests/corpus.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(_ROOT), capture_output=True, text=True)


def _print_report() -> None:
    try:
        buckets = harvest_feedback.classify(store.read_review_queue())
        print(harvest_feedback._report(buckets), flush=True)
    except Exception as exc:  # a report failure must not stop the export attempt
        print("harvest report unavailable: %s" % exc, file=sys.stderr, flush=True)


def _corpus_changed() -> bool:
    return bool(_run(["git", "diff", "--quiet", "--", CORPUS_REL]).returncode)


def _timestamp() -> str:
    # Render injects the scheduled time; fall back to the git commit clock. We avoid
    # Date.now-style calls here only in workflow scripts — this is a normal process,
    # so a wall-clock stamp for the branch name is fine.
    import datetime
    return datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")


def _open_pr(branch: str) -> int:
    token = os.environ.get("FEEDBACK_PR_TOKEN")
    if not token:
        print("FEEDBACK_PR_TOKEN not set — corpus changed but not pushed. Diff:\n"
              + _run(["git", "--no-pager", "diff", "--", CORPUS_REL]).stdout,
              file=sys.stderr, flush=True)
        return 1

    push_url = "https://x-access-token:%s@github.com/%s.git" % (token, REPO)
    for name, email in (("fraudsafe-feedback-bot", "noreply@github.com"),):
        _run(["git", "config", "user.name", name])
        _run(["git", "config", "user.email", email])
    if _run(["git", "checkout", "-b", branch]).returncode:
        print("could not create branch %s" % branch, file=sys.stderr); return 1
    _run(["git", "add", CORPUS_REL])
    msg = ("Promote human-confirmed review-queue cases to the corpus "
           "(append-only, PII re-scrubbed; gated by required CI).")
    if _run(["git", "commit", "-m", msg]).returncode:
        print("nothing to commit", file=sys.stderr); return 1
    push = _run(["git", "push", push_url, "HEAD:refs/heads/" + branch])
    if push.returncode:
        print("push failed: %s" % push.stderr, file=sys.stderr); return 1

    body = {
        "title": "Feedback: promote confirmed review-queue cases to corpus",
        "head": branch, "base": BASE,
        "body": ("Automated corpus promotion of **human-confirmed** review-queue "
                 "cases (the review_queue.py confirmation gate was applied before "
                 "this ran). Append-only, PII re-scrubbed. Required CI must pass "
                 "the false-positive and per-family recall budgets before merge."),
    }
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/pulls" % REPO,
        data=json.dumps(body).encode(),
        headers={"Authorization": "Bearer %s" % token,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "fraudsafe-feedback-cron"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            url = json.loads(resp.read()).get("html_url", "(created)")
            print("opened PR: %s" % url, flush=True)
            return 0
    except urllib.error.HTTPError as exc:
        print("PR API error %s: %s" % (exc.code, exc.read().decode()[:300]),
              file=sys.stderr)
        return 1


def main() -> int:
    _print_report()

    try:
        rows = review_queue.export()
    except Exception as exc:
        print("export failed: %s" % exc, file=sys.stderr, flush=True)
        return 1

    if not rows or not _corpus_changed():
        print("no confirmed cases to promote — nothing to open.", flush=True)
        return 0

    print("exported %d confirmed case(s); opening a PR." % len(rows), flush=True)
    return _open_pr("feedback/corpus-%s" % _timestamp())


if __name__ == "__main__":
    raise SystemExit(main())
