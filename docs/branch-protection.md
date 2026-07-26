# Branch protection — make the CI gates merge-blocking

**This is a manual maintainer step. Claude cannot and will not change GitHub
repository settings from code (decision D-01).** The `.github/workflows/ci.yml`
jobs in this repo already *run* on every pull request, but running is not the
same as blocking: until you mark them as **required status checks** in GitHub's
branch-protection settings, a PR can be merged even while a gate is red. This
one-time configuration is what turns the FraudSafe safety net into an actual
merge blocker.

Every downstream phase depends on this. Until the gates block merges, any later
change can silently regress the false-positive budget or ship a known-vulnerable
dependency.

## Required status checks to enable

> **Status: DONE as of 2026-07-26 — all five are required.** GitHub reports
> "5 of 5 required status checks are expected" on a push to `master`. This section
> is kept as the record of *which* names to use if the rule is ever rebuilt.

Mark **all five** of these as required. The names below are the exact `name:`
values from `.github/workflows/ci.yml` — copy them verbatim (GitHub keys required
checks on the job name, so they must match character-for-character):

1. `Detection & security tests`
2. `Eval harness — FPR & per-language recall budgets`
3. `Verdict quality gate`
4. `Dependency audit (HIGH/CRITICAL CVEs)`
5. `Detection-data drift gate (SSOT ↔ generated)`

> Note: the em dash in "Eval harness — …", the `&`, and the `↔` arrow are part of
> the names. If a check does not appear in the picker, see the last section.

The fifth was added late (the drift gate arrived in Phase 2 and this file was not
updated until 2026-07-26). It is the one that enforces the whole single-source
premise — that the generated artifacts still match `detection-data/*.yaml` — and
since 2026-07-26 it also carries the **Python↔JS risk-tier parity gate**, which is
what keeps the on-device engine from silently over-alarming on every phone.

## Step-by-step

Do this for `master`, then repeat the same steps for `main`:

1. Open the repo on GitHub → **Settings** → **Branches**.
2. Under **Branch protection rules**, click **Add branch protection rule**
   (or edit the existing rule) and set **Branch name pattern** to `master`.
3. Enable **Require status checks to pass before merging**.
4. Enable **Require branches to be up to date before merging** (so a PR must be
   rebased on the latest target before it can merge — this prevents a green PR
   from merging on top of changes that would have failed the gates).
5. In the status-check search box, search for and select each of the five
   check names listed above.
6. Save the rule.
7. Repeat steps 2–6 with the branch name pattern `main`.

## Why five separate jobs (Pitfall 14)

Each gate is its own named job, not a step inside one job, on purpose. GitHub
keys required status checks on the **job name**. Because a *missing* required
check also blocks a merge, if someone later deletes a gate from `ci.yml`, the
required check simply stops reporting — and the branch rule blocks the merge
instead of silently dropping enforcement. That closes the exact failure mode
where an eval gate quietly stops running and nobody notices (Pitfall 14). A
single combined job could be gutted step-by-step without the required check ever
going missing; five jobs cannot.

**The limit of that protection, learned the hard way (2026-07-26).** Required checks
protect the *job*, never its contents. A job can keep reporting green while the thing
it is supposed to enforce runs nowhere — which is exactly what happened: sixteen test
suites and the Python↔JS parity gate existed and were executed by no job at all, with
every required check green. Branch protection cannot see that. Two in-repo guards
cover the gap: `tools/check_ci_coverage.py` (a step in `detection-tests`) fails the
build if any `tests/test_*.py` is named by no job, and the parity gate now runs inside
the drift job. **When you add a gate, add it to a job in the same commit.**

## If a check name is not in the picker yet

GitHub only lists a status-check name **after the workflow has run at least once**
on a PR or branch. If you do not see one of the five names:

1. Open (or push a commit to) a pull request so `ci.yml` runs.
2. Wait for all five jobs to appear under the PR's checks.
3. Return to **Settings → Branches** and the names will now be searchable.
