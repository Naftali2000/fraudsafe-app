# Feedback loop — how FraudSafe self-improves (LEARN-01)

FraudSafe improves from real traffic **without ever letting the machine relabel
itself**. A human confirms every ground-truth label; automation handles the tedious
surfacing, exporting, and gating around that gate.

```
capture ──▶ review queue ──▶ [HUMAN confirms] ──▶ export ──▶ eval-gated PR ──▶ deploy
 (app)      (encrypted)        review_queue.py      corpus      CI budgets      Render
   ▲                                                                              │
   └──────────────── harvest report surfaces what to fix ◀────────────────────────┘
```

## The pieces

| Step | Command / trigger | Writes? |
|---|---|---|
| Surface what needs attention | `py tools/harvest_feedback.py` (also weekly via the **Feedback harvest** workflow) | no — read-only |
| See pending captures + engine suggestion | `py tools/review_queue.py list` | no |
| **Confirm a label (the human gate)** | `py tools/review_queue.py confirm <n> --channel text --lang en [--benign\|--family <f>]` | queue only |
| Export confirmed → corpus | `py tools/review_queue.py export` (or the workflow's `export_and_pr` dispatch) | `tests/corpus.py`, append-only, PII re-scrubbed |
| Ship a rule/threshold fix | `py tools/review_queue.py promote …` (eval-gated) or a normal PR | SSOT, gated |
| Roll back | `py tools/review_queue.py rollback --to HEAD~1` | detection-data |

`harvest_feedback.py` re-scores every queued message with the **current** engine and
buckets them: `pending` (needs review), `false_positive` (human=benign but engine
flags), `miss` (human=scam but engine safe), `drift` (engine moved since capture).
The `false_positive` / `miss` buckets are the actionable work list.

## Enabling it

Both the local tools and the workflow read the encrypted queue through the normal
store, so they need the database URL (and the Fernet secret to decrypt message text).

**Locally** (so a dev / Claude session can run the harvest and export against real
data), set these in the shell or in `fraudsafe-app/.env` (gitignored):

```
FRAUDSAFE_DATABASE_URL=<Render → fraudsafe-db → External Database URL>?sslmode=require
FRAUDSAFE_SECRET=<the prod secret>          # only needed to decrypt message TEXT
```

⚠️ `FRAUDSAFE_SECRET` is the master decryption key. Keep it out of any cloud-synced
folder (OneDrive, Dropbox). Prefer an env var over a synced `.env`, or run the
export where the key already lives.

**In CI** (for the weekly report and the dispatch export-PR), add repo **Secrets**
(Settings → Secrets and variables → Actions):

- `FRAUDSAFE_DATABASE_URL` — the external Postgres URL (with `?sslmode=require`)
- `FRAUDSAFE_SECRET` — the prod Fernet secret
- `FEEDBACK_PR_TOKEN` *(optional)* — a PAT so the auto-opened corpus PR triggers the
  required CI checks; without it the PR is still created but CI must be re-triggered.

## Secure production runner — keep the key in Render (recommended)

The Fernet key (`FRAUDSAFE_SECRET`) decrypts every stored message, so it should
live in as few places as possible. Instead of pulling encrypted data OUT to
decrypt it in CI or on a laptop, run the whole harvest+export **inside Render,
where the key already is**, and let only the PII-scrubbed corpus PR leave.

`tools/feedback_cron.py` is that runner: it prints the harvest report to the cron
logs, exports human-confirmed cases, and opens the corpus PR via a **repo-scoped
GitHub PAT** — the master key never reaches GitHub or a developer machine, and the
run uses Render's fast, reliable **internal** database URL.

Set it up as a **Render Cron Job** (dashboard → New → Cron Job), created in the
**same Render environment as the web service** so it shares `FRAUDSAFE_SECRET` and
the internal `FRAUDSAFE_DATABASE_URL`:

- **Repo / branch**: this repo, `master`
- **Schedule**: e.g. `0 7 * * 1` (weekly)
- **Command**: `python tools/feedback_cron.py`
- **Extra env var**: `FEEDBACK_PR_TOKEN` — a fine-grained PAT limited to THIS repo
  with `contents: write` + `pull requests: write`. It can open a PR; it cannot
  decrypt anything, and it is one-click revocable.

Do **not** put `FRAUDSAFE_SECRET` in GitHub Actions secrets — a workflow or a
compromised third-party action there could exfiltrate the master key. The cron
keeps it inside Render. (The GitHub `feedback-harvest.yml` workflow stays useful
for the *no-key* half: it gates the resulting PR against the budgets.)

## The trust guarantees (why this is safe to automate)

- **No auto-labeling.** `export` refuses any case whose `review_status` is not
  `confirmed`; a flood of malicious captures can never reach the corpus.
- **CI is the budget backstop.** Every corpus/rule change ships as a PR that must
  pass the false-positive and per-family recall budgets before merge.
- **The harvest writes nothing.** It only reports, so it is safe to schedule and to
  run against production on demand.
