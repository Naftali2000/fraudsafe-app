---
quick_id: 260729-t4u
slug: ui-legibility-icons
date: 2026-07-29
status: in-progress
autonomous: true
---

# Quick Task — UI legibility + icon pass (`frontend/app.html`)

## Why

The Phase-10 UI work fixed the app *shell* — the tab bar can no longer cover content, touch
targets are 48dp, safe-area insets are honoured, `prefers-contrast` and `prefers-reduced-motion`
are wired. That work holds up. What it did not touch is the **visual language**, which is still
pitched at a tech enthusiast rather than at the person this app exists for.

Audited with the `ui-ux-pro-max` skill (its priority table + `pro-rules.md`), then every finding
verified against the file rather than taken on the tool's word:

1. **109 emoji glyphs, 40 distinct, `0` `<svg>` elements.** Every icon in the app is an emoji.
   Emoji are font-dependent, render differently per Android OEM and version, and cannot inherit
   a design token. Two things make this sharper here than in the general rule:
   - The nav and verdict use *symbol* codepoints, not emoji — `⌖` (U+2316), `◈`, `⬡`, `✦`.
     These are not in the emoji font and are very likely **absent from the system font on
     Android 7–9**, which is exactly the handset class this app targets (the `CallScreener`
     `NoSuchMethodError` crash was the same audience). The primary nav icon may already be
     rendering as a tofu box on those phones.
   - TalkBack reads emoji verbatim ("shield emoji", "speech balloon"). The pending OFFLINE-05
     human pass is a TalkBack pass; fixing this first means it gets tested once, not twice.

2. **Sub-12px type throughout, in an app whose stated audience is seniors.** At the 16px root:
   `.chan .cl` **9.6px** (the channel labels), `.gauge span` 9.9px, `.tab` **10.2px** (bottom
   nav), `.stat span`/`.chch`/`.rolechip` 10.9px, `.card h2`/`.orb`/`.locus`/`.logtime` 11.5px.
   The guideline is a 16px body minimum and logs `<12px` at High severity.

3. **14 × `text-transform:uppercase` + 17 letter-spacing declarations.** Uppercase removes
   word-shape (bouma) recognition, which is the main compensation strategy for degraded near
   vision. Stacked on 9.6–11.5px it compounds rather than adds.

**The gate gap that made this survivable:** `tests/test_accessibility.py` parses this exact file
and checks contrast, accessible names, focus, scaling and direction — but **no font size at all**.
The type scale was defended by nothing. Per the standing invariant, the fix ships with its gate
in the same commit; the file is already CI-wired at `.github/workflows/ci.yml:211`, so the check
is added there rather than as a new job.

## Scope (agreed with the user)

Legibility + icons. **No palette change, no webfont.** The cyan/violet gradient is flagged by the
skill as an anti-pattern for this product type and Lexend was recommended as the typeface — both
were offered and both were declined for this pass. The dark identity stays exactly as it is.

## Tasks

1. **Type floor + casing.** Every `font-size` ≥ `.8rem`. Drop `text-transform:uppercase` and heavy
   `letter-spacing` from `.card h2`, `.stat span`, `.gauge span`, `.orb`, `.locus`, `.tab`,
   `.scanning p`, `.rolechip`, `.chch`, `.scanbtn`. **Keep uppercase on `.badge`** — one short
   risk word (SAFE / CAUTION / DANGER) is the one place emphasis is correct.
2. **SVG sprite.** Inline `<symbol>` defs, 24×24, `stroke-width:2`, `currentColor` so icons theme
   themselves and follow `prefers-contrast`. Replace the ~30 **structural** sites only.
   **Leave emoji that live inside `T.en` / `T.he` copy strings alone** — those are sentences, a
   different problem, and touching both dicts is separate risk.
3. **Copy.** `initScan` and `sysTitle` in **both** language dicts.
4. **Gate.** Minimum-font-size check in `tests/test_accessibility.py`.
5. **Cache + verify.** `sw.js` `CACHE` v23 → v24 (`/` is in `SHELL`, so an installed PWA holds a
   copy of the old document).

## How to verify

- `py tests/test_accessibility.py` — green, including the new check
- `py tests/test_verdict_quality.py` — green
- `py tests/eval_harness.py` — PASS **and byte-identical**; this task touches no detection code,
  so any movement here means something went wrong
- **Browser re-measurement of visible geometry** (rects clipped by scroll ancestors) across
  375×812, 360×640, 412×915 and landscape, × EN/HE, × all four screens:
  **0 overlaps, 0 sub-48dp targets, 0 horizontal overflow.** Raising the type scale is precisely
  the change that can undo the Phase-10 shell fix — the six-across channel grid and the four-tab
  bar are the two places to watch.

## Invariants respected

- No detection knowledge in `app.html` — this task adds no regex and no threshold.
- Explicit file paths on `git add`; never `-A` (`.planning/phases/03.1-*/03.1-SECURITY.md` is
  intentionally untracked).
- Match `app.html`'s existing dense, `const`-heavy, semicolon-terminated idiom. It is not
  prettier-formatted and should not become so.
