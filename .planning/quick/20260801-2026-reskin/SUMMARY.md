---
quick_id: 260801-u71
slug: 2026-reskin
date: 2026-08-01
status: complete
---

# Summary — 2026 re-skin (dark default + real light theme)

User brief: "a UI fit for 2026, not 2017." Direction chosen: **dark stays the default**,
modernised, with a real light theme added and the OS deciding which loads.

A framing correction drove this. Earlier passes justified a conservative look with "it has to
run on a 2017 phone" — but that is a *hardware* constraint, and it was being used to defend an
*aesthetic*. They are not the same thing, and here they pointed the same way: what reads as
2026 is restraint, type, space and semantic colour, all of which are **cheaper** to render than
what was there. Modernising it and speeding it up were the same edit.

## Gone

The cyan→violet gradient, every chromatic glow halo, the three-radial purple/teal background
wash, the `<canvas>` starfield, and the two counter-rotating rings that orbited the hero shield
forever. The last two were also the largest ongoing main-thread cost in the file — a rAF loop
and two infinite transform animations keeping a compositor layer alive on an idle screen.
Running animations on the scan screen went 4 → 2.

## Now

| | Dark (default) | Light |
|---|---|---|
| page / card | `#0B0F1A` / `#151B29` | `#FFFFFF` / `#F6F8FC` |
| text / muted | `#F2F5FA` / `#9AA6BF` | `#0F1729` / `#4A5568` |
| accent | `#5B8DEF` | `#1E40AF` |
| safe / caution / danger | `#34D399` / `#FBBF24` / `#FB7185` | `#067647` / `#B45309` / `#B42318` |

Plus: 24px card radii, hero heading 18.6px → 24px, neutral elevation shadows via `--elev`,
`theme-color` split per scheme, `color-scheme:dark light`.

`--cyan`, `--violet`, `--grad` and `--glow-cyan` survive as **aliases** rather than colours —
~29 call sites referenced them, and repointing one value each is far smaller and safer than
renaming every use in a 1500-line file.

## Two compatibility calls, both the same reasoning

1. **No `color-mix()`.** Pass 1 used it for the tint surfaces; pass 2 replaced it with explicit
   per-theme `rgba` tokens (`--tint-1/2/3`, `--safe-a` …). `color-mix` is Chrome 111+, and on an
   Android 7–9 WebView an unsupported value invalidates the whole declaration — the active tab
   would simply lose its fill, on exactly the phones least able to afford a weaker affordance.
2. Same reason the earlier pass skipped the View Transitions API.

## The gate that was missing

`_palette()` reads the **first** `:root` only, so every contrast check measured dark and
silently ignored light. Adding a light theme without closing that would have been the repo's
signature failure mode — a gate that exists but does not cover the thing it appears to.

Added `test_light_theme_contrast_meets_aa`, which resolves the light palette the way a browser
does (light overrides layered on dark, so a token the light block *forgets* to override is
caught rather than inherited silently). **Negative-tested** by reusing the dark risk colours in
light: `--safe` 1.92:1, `--caution` 1.67:1, `--danger` 2.69:1, all failing the 3:1 floor. That
is not hypothetical — it is precisely what a naive light theme would have shipped, and the risk
colour is how someone who cannot comfortably read the body text reads the verdict.

a11y gate is now **11 checks**.

## Verification

| Check | Result |
|---|---|
| `test_accessibility.py` | 11/11 ok — both themes |
| `test_verdict_quality.py` | ok, 66 strings |
| `eval_harness.py` | PASS |
| Painted contrast, light, measured on the card surface | h1 16.81:1 · muted 7.08:1 · button ink 8.72:1 |
| Geometry, 4 screens @ 375×812 | 0 nav overlap, 0 horizontal overflow, 0 tab-bar overflow, 0 sub-48dp |

`sw.js` `CACHE` v25 → v26.

## Still open

- **The APK is stale** — it predates all four UI commits. `cd android-app && npm run apk` and push
  `frontend/FraudSafe.apk` to ship any of this to installed phones.
- `.toggle` remains 52×30, below the 48dp floor (pre-existing explicit exemption).
- The large-text control still tops out at ~119%, and at a true 200% the Hebrew tab bar overflows
  by 58px. Unchanged by this pass.
