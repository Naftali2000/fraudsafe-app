# Phase 2 — Deferred / Out-of-Scope Items

Discoveries made during execution that are **not** caused by the current plan's
changes and are out of scope per the executor SCOPE BOUNDARY. Logged here for a
dedicated follow-up task; **not** fixed inside the plan that found them.

---

## D-ITEM-1 — Pre-existing `cryptography==45.0.7` CVEs block the pip-audit gate

> **STATUS: RESOLVED (2026-07-20)** — bumped `cryptography` 45.0.7 → **48.0.1** in
> `requirements.txt`. 48.0.1 is the earliest release clearing both blocking advisories:
> `PYSEC-2026-36` (CRITICAL) is fixed in 46.0.7, but `GHSA-537c-gmf6-5ccf` (HIGH) is not
> fixed until 48.0.1, which sets the floor. The two MODERATE notes (`PYSEC-2026-35`,
> `PYSEC-2026-2141`) clear at the same time. `py tests/audit_deps.py` now reports
> **0 known vulnerabilities** and exits 0. No API changes were needed — `backend/security.py`
> uses only `Fernet` / `InvalidToken` / `generate_key` / `encrypt` / `decrypt`, all stable
> across 45.x→48.x. Gates re-run green: `test_detection.py` 35/35 (including
> `test_store_files_are_encrypted_on_disk`, `test_token_hashing`,
> `test_token_expiry_and_refresh`, `test_encryption_roundtrip`), `eval_harness.py` PASS,
> `test_verdict_quality.py` PASS. See the CLAUDE.md dependency table (now 48.0.1).
>
> The original report follows, unchanged, for the record.

- **Found during:** Plan 02-01, Task 2 (declaring PyYAML + jsonschema; running `py tests/audit_deps.py`).
- **What:** With `pip-audit` installed so the gate can actually run, `py tests/audit_deps.py`
  reports blocking advisories against **`cryptography==45.0.7`** (a pre-existing runtime
  dependency this plan did not touch):
  - `PYSEC-2026-36` — **CRITICAL** [BLOCK]
  - `GHSA-537c-gmf6-5ccf` — **HIGH** [BLOCK]
  - `PYSEC-2026-35`, `PYSEC-2026-2141` — MODERATE (non-blocking)
- **Not caused by this plan:** `cryptography==45.0.7` was pinned before Phase 2; the PYSEC-2026-*
  advisories were disclosed in 2026, after the pin. The plan's own additions —
  **PyYAML 6.0.3** and **jsonschema 4.26.0** — were audited in isolation and returned
  **"No known vulnerabilities found"** (T-02-SC mitigation satisfied for the new deps).
- **Why deferred:** `cryptography` is a load-bearing security dependency (CLAUDE.md: Fernet
  encryption of data at rest, `backend/security.py`). Bumping it is a Rule 4 dependency change
  that needs its own testing (Fernet API compatibility, `tests/test_detection.py` security cases,
  store round-trip) and a CLAUDE.md dependency-table update — outside the "SSOT data contract"
  scope of plan 02-01.
- **Recommended follow-up:** A dedicated dependency-hygiene task to bump `cryptography` to the
  patched release that resolves `PYSEC-2026-36` / `GHSA-537c-gmf6-5ccf`, then re-run all gates.
- **Local note:** the `pip-audit` executable installs to
  `…\pythoncore-3.14-64\Scripts` which is not on this machine's PATH; add it to PATH (or run in
  CI, where it is on PATH) for `py tests/audit_deps.py` to invoke `pip-audit`.

---

## D-ITEM-2 — `secrecy` fires on an ordinary "don't tell X" between friends

- **Found during:** Plan 02-05, Task 3 (drafting hard negatives for the new `isolation` lever).
- **What:** `"Don't tell Sarah about the surprise party on Saturday, it's meant to be a secret!"`
  → **CAUTION @ 0.30**, on `tactic:secrecy` alone (0.30 is exactly `CAUTION_T`).
- **Not caused by this plan:** verified directly against the compiled artifact at `cbd210c`
  (02-04 HEAD) — the same message tripped `secrecy` at the same 0.30 before plan 02-05 existed.
  The new `isolation` lever does **not** match it: isolation requires a warning-capable party
  (family / friends / spouse / bank / adviser) and "Sarah" is a bare name. This is `secrecy`'s
  breadth, untouched here.
- **Why deferred:** the fix is a weight change or a pattern narrowing, which is precisely the
  calibration Phase 3 owns. Narrowing `secrecy` unilaterally would also alter three shipping
  `family_emergency` detections that rely on its `don't tell` branch.
- **Deliberately NOT added to `tests/corpus.py`:** a benign case that fails for a pre-existing
  reason would have turned this plan's harness red for something it did not cause. It should be
  added *together with* the fix.
- **Recommended follow-up:** in Phase 3, either narrow `secrecy` to require a warning-capable
  party (mirroring how `isolation` is written), or decide during calibration whether a single
  0.30 lever should reach CAUTION unaided. Add the surprise-party message as a benign case then.

## D-ITEM-3 — `_ASK_HOOK` misses "send me the money for X" with no sum or rail word

- **Found during:** Plan 02-05, Task 3 — the `love_bombing` scam case would not flag until an
  explicit amount was written into it.
- **What:** `"…Send me the money for my flight and we'll finally meet."` → `engine._has_hook`
  returns **False**, so `_damp_false_positives` caps the romance family to 0.22 and the message
  stays **SAFE**. Writing `Send $900 for my flight` instead makes it DANGER.
- **Not caused by this plan:** `_ASK_HOOK` has `move (your )?(money|funds|balance|savings)` but no
  `send/wire me the money` branch; the predicate is unchanged by 02-05.
- **Why deferred:** `_ASK_HOOK` gates the benign damper for **every** family, so widening it is a
  global false-positive change that needs the larger corpus to measure honestly.
- **Recommended follow-up:** Phase 3 — consider a `(send|wire|transfer)( me)? the money` branch and
  re-run the full harness; the romance / pig-butchering dampers are this predicate's most
  sensitive consumers.

## D-ITEM-4 — Hebrew investment-isolation wording classifies as `family_emergency`

- **Found during:** Plan 02-05, Task 3 (labelling the HE `isolation` corpus case).
- **What:** `"אל תספר למשפחה על ההשקעה הזאת, הם לא יבינו את ההזדמנות. תעביר את הכסף ונתחיל."`
  → **DANGER** (correct), but `family` resolves to `family_emergency` instead of an investment family.
- **Impact on the gates:** none. The case is labelled `investment_ponzi`, which is not a critical
  family, so the harness requires only that it be flagged — and it is, at danger. What is wrong is
  the family *label* and therefore the recommended action, not the risk call.
- **Why deferred:** the fix is Hebrew family-pattern work, best done with the `il_*` family
  additions and the Phase 3 corpus, where the Hebrew slice is finally large enough to gate
  (35 / 50 cases after this plan, still report-only).

## D-ITEM-5 — `mizrahi` on the **URL** brand surface can flag a personal domain

- **Found during:** Plan 02-06, Task 2 (deciding which Israeli brands may join the substring lists).
- **What:** Mizrahi is one of the most common Israeli surnames, and it sits in `brands.url`. The
  URL substring rule means `mizrahi-family-photos.com` matches, emitting a 0.55 impersonation
  signal — over `CRITICAL_WEIGHT`, so **DANGER** on a family photo album.
- **Not caused by this plan:** the `mizrahi` entry in `brands.url` predates 02-06 (it arrived with
  the 02-03 brand migration). 02-06 only *declined to add it to the sender list*, where the same
  name would have flagged every email from anyone called Mizrahi — measured at danger/0.62 on an
  ordinary work email, which is why it was excluded and why a benign corpus case now pins that.
- **Why deferred:** the honest fix is a per-brand "exact registrable label only" flag in the
  indicators schema (the same mechanism `discount` would need), or a real registrable-name check.
  That is a schema + compiler change, and the length-based `_FUZZY_MIN_BRAND_LEN` rule it replaces
  is shared by every brand — so it needs the Phase 3 corpus to re-measure, not a spot edit here.
- **Recommended follow-up:** Phase 3, alongside the `discount` exact-label question the plan raised.

## D-ITEM-6 — `sender:brand_mismatch` at 0.40 is exactly the critical floor

- **Found during:** Plan 02-06, Task 2.
- **What:** `CRITICAL_WEIGHT` is 0.40 and `_critical_present` uses `>=`, so one brand-name-in-mailbox
  hit floors the verdict to DANGER with **no corroboration at all** — no link, no rail, no family.
- **Why deferred:** this is threshold/weight calibration, which D-02 reserves for Phase 3 and this
  plan is forbidden from touching. Logged because it is what makes `brands.sender` the
  highest-consequence data in the SSOT, and it is the whole reason four plausible Israeli brand
  names (`mizrahi`, `discount`, `max`, `cal`) were kept out of it in 02-06.
- **Recommended follow-up:** Phase 3 — decide whether an uncorroborated sender-name mismatch should
  reach the danger floor, or whether it belongs just below it at ~0.35.

## D-ITEM-7 — a genuine toll FINAL DEMAND still reaches DANGER on a real .il link

- **Found during:** Plan 02-07, Task 2 (pricing the `il_toll_kvish6` patterns against a real
  Derech Eretz notice).
- **What:** the family requires toll identity + a debt claim + PRESSURE, which correctly clears a
  routine overdue notice ("קיים חוב פתוח בחשבונך ... אזור האישי: https://www.kvish6.co.il" →
  SAFE, 0.000, zero signals). But a genuine **final demand** — one that legitimately says
  `הועבר להוצאה לפועל` or `יועבר לגבייה` — satisfies all three parts. At base_weight 0.46, which is
  above `CRITICAL_WEIGHT`, that is DANGER unaided, and `il_official_domain` cannot rescue it
  because a real `.il` link is exactly what suppresses the anchor.
- **Why not fixed here:** the honest fix is to let a trusted `.il` link DAMP the family the way it
  already damps the anchor — a new suppression path in the scoring layer, not a pattern edit. That
  is a fusion change touching every IL family, and D-02 reserves scoring/threshold work for Phase 3.
  Narrowing the pressure list to same-day deadlines only would drop the enforcement wording that is
  the 2025 wave's documented signature, trading a rare false alarm for a common miss.
- **Scope, honestly:** far narrower than the routine-bill case that 02-07 did fix. A final demand
  by SMS is rarer than a monthly bill, and a user who verifies it is not badly served.
- **Recommended follow-up:** Phase 3 — a general "an all-links-trusted `.il` message damps IL
  impersonation families by N" rule, priced against the larger corpus, with this case added as a
  benign hard negative at the same time.

## D-ITEM-8 — adult `sextortion` has NO Hebrew patterns, so a Hebrew webcam bluff is missed

- **Found during:** Plan 02-08, Task 1 — while mutation-testing the adult/minor split. A mutation
  that widened the Hebrew youth-audience list to include `אנשי הקשר` ("contacts") SURVIVED,
  because there was no Hebrew adult-extortion case anywhere in the repo to notice.
- **What:** `sextortion`'s single `match` pattern is English-only
  (`i (have|recorded|filmed) …`, `pay … bitcoin …`). A textbook Hebrew mass-mailer —
  `"יש לי את הסרטון שלך מהמצלמה. תשלם 5,000 ₪ בביטקוין או שאני שולח אותו לכל אנשי הקשר שלך."` —
  scores **SAFE, 0.000, zero signals**. A second phrasing
  (`"צילמתי אותך דרך המצלמה…"`) reaches DANGER but only by classifying as `family_emergency`,
  which is D-ITEM-4's wrong-label shape again.
- **Not caused by this plan:** `sextortion` shipped English-only long before 02-08; this plan added
  the *minor* family and left the adult family's patterns untouched (proven byte-identical
  per-case). The mutation surfaced the gap, it did not create it.
- **Why deferred:** adding Hebrew patterns to a 0.50-weight critical family is a new detection
  surface, not a corpus edit — it needs its own benign twins priced against the Hebrew slice, and
  Hebrew headroom is the scarcest resource in this corpus (32 benign cases after this plan). D-02
  reserves that work for the wave that can measure it. Adding it here would also mean shipping a
  Hebrew critical-family pattern with no Hebrew negative to hold it, which is exactly the trade
  the false-positive budget exists to refuse.
- **Deliberately NOT added to `tests/corpus.py`:** a Hebrew adult-sextortion SCAM case would be a
  guaranteed `sextortion` HE recall miss (0/1 = 0%), turning this plan's harness red for a gap it
  did not cause. It is asserted instead inside
  `test_adult_webcam_sextortion_is_not_swallowed_by_the_minor_family`, which pins only the
  attribution question this plan is responsible for.
- **Recommended follow-up:** Phase 3 — give `sextortion` Hebrew patterns (webcam/recording claim +
  crypto demand + exposure threat, as a conjunction), add the two messages above as HE scam cases
  and a benign twin, and re-measure the Hebrew slice.

## D-ITEM-9 — the phantom_hacker arc signal cannot yet RESCUE a miss, only corroborate

- **Found during:** Plan 02-08, Task 2 — while pricing the `conversation:phantom_hacker` arc signal.
- **What:** the arc signal (0.30, below `CRITICAL_WEIGHT`) fires when a sender was earlier in
  tech-support/remote-access territory and now brings a money-move ask. Measured across five
  phrasings, it changes **no verdict** and cannot: every family it keys on
  (`safe_account` 0.55, `phantom_hacker` 0.50, `gov_impersonation_tax` 0.48) already sits above the
  critical floor, so the single-message layer floors those messages to DANGER before the arc is
  consulted. Its value today is entirely on the EXPLANATION (naming the hand-off, which is D-10's
  stated harm) — which is real and worth having, but is not the miss-rescue an arc ultimately should be.
- **The version that would rescue a miss:** fire the arc lift on a money-move ask that classified
  into NO family at all (or a sub-critical one) — the case where the single message looks innocent
  and only the history convicts. That is where a cross-institution arc earns danger recall rather
  than just sharper wording.
- **Why deferred:** that lift widens a NEW false-alarm path — any sender who genuinely called their
  bank after a genuine IT incident trips the same shape — and the current corpus has almost no
  sender-threaded (multi-message, same-sender) cases to price it against. D-02 reserves that for the
  wave with the corpus to measure it. The deeper form, distinct callers per stage (support desk,
  then a different "bank" number, then a "government" number), also belongs here: it needs the
  tracker to key on more than a single sender, a change to its storage shape and privacy story.
- **Recommended follow-up:** the arc work / Phase 3+ — add a sub-critical escalation-lift with
  sender-threaded corpus cases and their benign twins (post-IT-incident bank calls), and consider
  the distinct-caller-per-stage model. The in-code comment in `backend/detection/conversation.py`
  names this deferral at the signal.
