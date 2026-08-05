# Milestones

## v1.0 Hardened Production (Shipped: 2026-08-05)

**Phases completed:** 11 phases (1–10 plus inserted 3.1), 56 plans, 105 tasks
**Timeline:** 2026-07-07 → 2026-08-05 (30 days, ~406 commits)
**Requirements:** 47/47 closed, tracker machine-verified (`tools/check_requirements_coverage.py`)
**Known deferred items at close:** 11 (see STATE.md § Deferred Items — 3 completed-but-untracked quick tasks, 8 human-check partials from phases 3.1/5/6/7)

**Key accomplishments:**

1. **One knowledge source, two engines, zero drift.** All detection knowledge (50 fraud families EN+HE, rails, tactics, dampers, fitted thresholds) lives in schema-validated `detection-data/` YAML, compiled deterministically to Python AND JS with a merge-blocking drift gate — the device engine is a parity-gated faithful subset of the server (benign false-alarm budget: 0, measured every CI run).
2. **The false-positive budget became law.** Five required CI checks, 45 test suites all wired (enforced by `check_ci_coverage.py`), per-language FPR ≤ 4% gated independently for EN and HE — and, honestly measured late in the milestone: an independently-authored held-out corpus that ratchets (`test_holdout_eval.py`), recording real recall at 58.7% against the tuning harness's constructed ~100%.
3. **Production got real.** Postgres (Fernet-encrypted at rest) + Redis behind the byte-stable `store.py` interface, a stateless API tier, an `/api/health` that names its blockers in words, and a live URLhaus threat feed (14,767 entries) shipped to devices as Ed25519-signed, version-pinned bundles with downgrade refusal.
4. **The phone became a first-class offline citizen.** Full explainable verdicts with no network, signed bundle sync, CallScreeningService + notification-based message scanning, and a WCAG 2.2 AA audit — 14 mechanical CI checks in both themes plus a real on-device human pass (2026-08-05).
5. **A learning loop with humans in the gate.** Consent-gated, PII-scrubbed capture → encrypted review queue → human-confirmed promotion as versioned releases with rollback; corroborated suppression (no single device can erase fleet knowledge); a k≥5 anonymous community feed that replaced the deleted fabricated demo.
6. **Privacy promises enforced in code.** Data deletion + export routes, `/privacy` rendered from the deployed tree so docs cannot drift from behavior, server-side RDAP as the only message-derived outbound (domain only), cloud AI strictly opt-in.

**Archives:** `milestones/v1.0-ROADMAP.md` (full phase details) · `milestones/v1.0-REQUIREMENTS.md` (all 47 requirements with closure evidence)
**Deviation from standard close:** `.planning/REQUIREMENTS.md` was archived but NOT deleted — `tools/check_requirements_coverage.py` is a required CI gate that hard-fails when the file is missing; it stays until the next milestone writes its successor.
