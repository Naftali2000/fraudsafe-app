---
phase: 10-offline-first-distribution-accessibility
type: finding
status: resolved
blocks: [OFFLINE-01, OFFLINE-02]
date: 2026-07-26
---

# The SSOT covers what FIRES signals, not what SUPPRESSES them

> **RESOLVED 2026-07-26 (`317e814`).** All 7 dampers now live in `detection-data/indicators.yaml`
> as `kind: damper` and reach both engines; false alarms went 34 → 0 and the parity gate is green.
> Kept because it explains WHY the design is shaped this way — and the trap it describes (adding a
> new damper as a Python literal) is still available to anyone who forgets.

## What the parity gate found

Building the on-device engine from the compiled SSOT and measuring it against the Python engine over
the 589-case corpus gave:

| | |
|---|---|
| exact tier agreement | 87.4% (515) |
| server stronger (expected — ML/feeds/RDAP/arcs are server-only) | 6.8% (40) |
| **device overcalls (device MORE alarmed than server)** | **5.8% (34)** |

The overcalls are not random. They are **legitimate messages**:

```
py:safe -> js:danger   "Your PayPal security code is 903212. Don't share this code with anyone."
py:safe -> js:danger   "Use 662-051 to log in to your bank. We will never ask you to share this code."
py:safe -> js:danger   "We noticed a new sign-in to your account on Chrome. If this was you, no action is needed."
py:safe -> js:caution  "IRS: we received your 2025 tax return. No action is needed."
py:caution -> js:danger "Hello dear, I am a widow with $8.5 million to transfer..."
```

## Root cause

The compiled SSOT (`taxonomy.js`) contains families, payment rails, tactics, indicators, URL brands,
and the normalize tables — **everything that RAISES a score**. It contains none of the benign
dampers, which live as `re.compile(...)` **Python literals** in `backend/detection/engine.py`:

| Damper | Location | What it suppresses |
|---|---|---|
| `_OTP_DELIVERY` / `_NEG_CODE` / `_OTP_THEFT_ASK` | `engine.py:392-411` | a real code delivery ("here is your code, never share it") vs a genuine theft ask ("read me the code") |
| `_CONFIRM_NOTICE` | `engine.py:413` | transactional receipts with no hook |
| `_ASK_HOOK` / `_has_hook` | `engine.py:438` | the "no actionable hook ⇒ no alarm" principle the whole damper set rests on |
| `_HOOK_REQUIRED_FAMILIES` | `engine.py:449` | romance/pig-butchering openers capped below the critical floor |
| `_lever_closure` / `_DAMPED_SECRECY` | `engine.py:116-145` | supersede-aware lever suppression |

So **any** engine built faithfully from the SSOT alone will over-alarm on exactly the messages a
legitimate bank sends. This is a structural gap in the single-source-of-truth claim, not a bug in
the JS engine: the compiler emits the accelerator and not the brake.

Note the irony that makes this worth writing down: `engine.py:213` already states the correct
principle for the trusted-sender list — *"the list is DATA (detection-data/indicators.yaml) and
reaches the JS engine too — never a Python literal that drifts."* The dampers are the part where
that principle was not applied.

## Why this was NOT fixed by porting the regexes into engine.js

That would hand-copy ~40 lines of tuned bilingual regex into a second engine, which is precisely the
Python↔JS drift the SSOT compiler and its drift gate exist to eliminate — the same mistake
`localScan`'s hand-written rules already represent, one layer deeper. A re-tuned damper would then
silently fix the server and leave the device false-alarming.

## The correct fix (next work item)

Move the dampers into the SSOT so ONE definition compiles to both engines:

1. **Schema** — add a `dampers` section to `detection-data/` (new `dampers.yaml` + JSON-schema),
   each entry: `id`, `re`, `suppresses[]` (detector ids/prefixes), `requires_absent[]` (e.g. the
   OTP-theft ask), `applies_when` (e.g. `no_hook`).
2. **Compiler** — emit to `taxonomy.py` and `taxonomy.js` through the EXISTING regex-portability
   lint (these use `[^.]{0,25}`-style bounded classes and Hebrew alternates, so the ASCII-`\b`-next-
   to-Hebrew rule must be re-checked on each).
3. **engine.py** — read the dampers from the generated module instead of module-level literals.
   Behavior must be **byte-identical**: `eval_harness` stays byte-identical and the fitted
   thresholds do not move. This is the FPR-critical step and deserves its own verification.
4. **engine.js** — apply the same damper pass after signal collection.
5. **Re-measure** — `py tools/export_parity_cases.py && node tools/parity_eval.mjs`; the gate's
   overcall budget is 0.
6. Only then wire `localScan` to the SSOT engine.

## Current state (deliberate)

`frontend/detection/engine.js` exists and is correct for what it covers, but **is not wired into
`app.html`**. The old hand-written `localScan` still ships. Nothing regressed; the parity gate is
red on purpose and is the thing keeping the unfinished engine out of users' hands.

Shipping the current engine would false-alarm on a bank's own OTP text — the single most common
benign message the target user receives — which the project constraints treat as equal in cost to a
missed scam.
