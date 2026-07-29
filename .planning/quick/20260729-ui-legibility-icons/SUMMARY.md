---
quick_id: 260729-t4u
slug: ui-legibility-icons
date: 2026-07-29
status: complete
---

# Summary — UI legibility + icon pass

Audited `frontend/app.html` with the `ui-ux-pro-max` skill, verified every finding against the
file, then fixed the two that mattered. Scope was set by the user: **legibility + icons, no
palette change, no webfont.** The skill's other two recommendations — retune off the cyan/violet
gradient (it flags "AI purple/pink gradients" as an anti-pattern for this product type) and adopt
Lexend — were offered and declined. The dark identity is untouched.

## What changed

**1. Type scale.** Every literal `font-size` now clears a `0.8rem` (12.8px) floor. The worst
offenders were the six channel-picker labels at **9.6px** and the bottom-nav labels at **10.2px**,
in an app whose stated audience is seniors reading a phone at arm's length.

**2. Casing.** `text-transform:uppercase` and heavy tracking removed from `.card h2`, `.stat span`,
`.gauge span`, `.orb`, `.locus`, `.tab`, `.scanning p`, `.rolechip`, `.chch`, `.scanbtn`. Uppercase
survives in exactly one place — `.badge`, the single risk word, where emphasis *is* the message —
with tracking cut `.14em → .06em` so it still reads as a word.

**3. Channel picker is now 3×2 at every width, not 6×1.** Forced by the type raise: at `.8rem`,
"Message" does not fit a 53px cell. The 3-column grid gives ~110px cells and roughly doubles every
touch target. The old `max-width:374px` rule already dropped to exactly this grid on narrow phones,
reasoning that bigger targets beat a tidy row "for the shaky hands this app is built for" — that
reasoning was right, it just stopped one breakpoint short.

**4. Icons: 109 emoji → an inline SVG `<symbol>` sprite (36 symbols, 24×24, stroke-2,
`currentColor`).** All ~30 structural sites: nav, channel picker, header/hero, scan/paste/clear/mic
buttons, verdict controls, family rows, system rows. Emoji *inside* `T.en`/`T.he` copy strings were
deliberately left alone — those are sentences, a different problem, and editing both dicts is
separate risk.

The load-bearing reason this was worth doing, and it is not the general "emoji aren't icons" rule:
the nav and verdict used **symbol codepoints** — `⌖` U+2316, `◈`, `⬡`, `✦` — which are not in the
emoji font and are commonly missing from the system font on **Android 7–9**, the exact handset
class this app targets. The primary nav icon plausibly rendered as a tofu box on those phones, and
no desktop preview would ever show it. `currentColor` also means every icon now follows the
`prefers-contrast` palette for free, which emoji never could.

Two traps found while wiring it: `renderTabs` destructured `([k,ic])`, shadowing the new global
`ic()` helper (renamed to `icn`); and `dz.textContent` had to become `innerHTML` for markup.

**5. Copy.** `initScan` "Initiate scan" → **"Check for scams"** / **"בדוק אם זו הונאה"**;
`sysTitle` "System core" → **"Settings"** / **"הגדרות"**. Both dicts.

**6. New gate — `test_minimum_font_size`** in `tests/test_accessibility.py`. The gate parses this
file for contrast, names, focus, scaling and direction and **checked no font size at all** — the
type scale was defended by nothing, which is how it drifted to `.6rem`. The file is already CI-wired
at `.github/workflows/ci.yml:211`, so no new job was needed. **Negative-tested**: with a planted
`.65rem` the gate fails with `['.65rem = 10.4px']` and exits 1; restored, it exits 0.

**7. `sw.js` `CACHE` v23 → v24** — `/` is in `SHELL`, so an installed PWA holds a copy of the old
document.

## Verification

| Check | Result |
|---|---|
| `py tests/test_accessibility.py` | **9/9 ok** (was 8) |
| `py tests/test_verdict_quality.py` | ok — 66 strings |
| `py tests/eval_harness.py` | **PASS**; no detection file touched, harness file unmodified |
| Geometry: 4 viewports × EN/HE × 4 screens, + 200% text, + simulated 34px gesture inset | **36 measurements: 0 horizontal overflow, 0 nav/content overlap, 0 sub-48dp** |

At 200% text plus a 34px inset on a 360×640 phone the nav grows to 143px and `main` shrinks to
423px to match — the Phase-10 flex shell holds.

**A measurement correction worth recording.** The first sweep reported an overlap on the scan
screen. It was wrong twice over: `render()` is **async**, so measuring straight after `go(k)` read
the *previous* tab; and the overlap test used the unclipped rect, which flags content merely
scrolled below the fold. `main.bottom == nav.top` exactly and `main` is `overflow-y:auto`, so
container overlap is structurally impossible — the corrected harness tests that invariant directly.
Also: `await requestAnimationFrame` hangs when the preview pane is hidden, because a hidden pane
produces no animation frames — the same hazard `revealInPane()` was written to dodge.

## Review pass — one regression found and fixed, twice

Reviewing the above turned up a real regression **introduced by this task**, plus a second one in
the first attempt to fix it. Both are now mechanically gated.

**The regression.** The emoji that were replaced were sized by `font-size` in `rem`, so they
scaled with the in-app large-text control for free. The SVG replacements were sized in **px**, so
at 200% text the labels doubled (12.8px → 25.6px) while every icon stayed put (23px, 22px, 26px).
It is invisible at the default size and only appears for the low-vision user who turns text up —
the one person it must not fail for — and on the channel picker the icon *is* the affordance.

**The fix that also failed.** Switching to `em` looked right and was not: `em` resolves against
the element's own `font-size`, and **`<button>` does not inherit `font-size`** — it keeps the UA
default (13.333px in Chrome). The stylesheet's `button{font-family:inherit}` sets the family but
not the size. Every other button in the file declares its own `font-size` and so would have been
fine; `.chan button` does not, so the channel icons froze at **18.33px at every text setting**
while the newly-added gate stayed green.

**Settled on `rem`**, whose reference is the `--fs`-driven root. Verified: 22 → 26.1 → 44px across
16/19/32px root. `.halo .i` stays px on purpose and is listed in `ICON_PX_EXEMPT`, because the
66px circle around it does not scale either.

**New gate: `test_icon_sizes_scale_with_text`** rejects both `px` and `em` for icon dimensions.
Negative-tested against both failure modes. Also removed `i-search`, a symbol left unused after
the 🔍 was stripped from the history search placeholder.

The general lesson, worth carrying: **swapping a font-driven glyph for a fixed-size element
silently drops text scaling.** No existing gate could see it — `test_text_scaling_supported` only
checks that the *mechanism* exists.

## Found, NOT fixed — out of the agreed scope

**1. The `.toggle` switches are 52×30, below the 48dp floor.** They are `<div role="switch">`, and
`.toggle{min-height:30px}` sits *inside* the accessibility block that deliberately raised every
other control to 48dp — so this is an explicit prior exemption, not an oversight, and it predates
this task. For an audience defined by shaky hands it is still worth revisiting. Two on the Settings
screen. Not touched here because the user scoped this pass to legibility + icons.

**2. The large-text control tops out at 19px — about 119%, not 200%.** `toggleBig()` sets `--fs`
to `19px`; WCAG 1.4.4 asks for 200% without loss of content or function. Note also that
`html{font-size:var(--fs)}` pins the root, which overrides the reader's own browser default-font
setting in the PWA (browser *zoom* still works, and Android WebView text-zoom still applies).
`test_text_scaling_supported` gates that the mechanism exists, never how far it goes.

Measured what raising it would cost: at the app's real maximum (19px) everything fits — 0
horizontal overflow, 0 tab-bar overflow, both languages. At a true 200% (32px) the **Hebrew tab
bar overflows its container by 58px** and is clipped, because four labels like "היסטוריה" at
25.6px cannot share 314px. So raising the control is not a one-line change; the tab bar would need
to drop labels, wrap, or scroll at large sizes. Recorded rather than attempted — it is a bigger
piece of work than this pass, and today the app cannot reach the size that breaks it.
