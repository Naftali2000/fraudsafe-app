---
quick_id: 260801-u71
slug: ui-smoothness
date: 2026-08-01
status: complete
---

# Summary — smooth-UI pass

Goal: make the app feel state-of-the-art smooth. The important framing, which drove every
decision here: **the target device is a 2017 Android handset, not a desktop.** On that hardware
"smooth" is mostly about removing continuous cost, not adding effects. Measured first, then cut
the two things that were costing frames, then added motion that is free.

## Removed (the actual smoothness win)

**1. `backdrop-filter:blur(10px)` on every `.card`.** A blur behind a card forces a backdrop
snapshot plus a blur **every frame of every scroll** — the classic Android-WebView scroll-jank
source, paid on the oldest phone rather than the newest. Dropped from `.card`; `--panel` and
`--panel2` went to `.82`/`.86` alpha so the layering still reads. Two fixed elements still blur
(header, tab bar) — two nodes that never scroll, versus N cards that do.

**2. The starfield's perpetual animation loop.** It was a full canvas clear plus up to 180 arc
fills at 60fps, for as long as the app is open. Now: star budget 180 → 140, and → **70 painted
once, no loop at all** on a device reporting ≤4 GB RAM or ≤4 cores. The look survives; the
permanent main-thread competition with scrolling does not. Both `navigator` signals are advisory
and can be undefined, so unknown is treated as capable.

## Added (motion that costs nothing)

Pure CSS, keyed off elements being inserted by `innerHTML` — no JS, no rAF, no new state.
**Only `opacity` and `transform`**, both GPU-composited, neither triggering layout.

- `#screen>*` rise-and-fade on every screen change, 260ms, staggered 45ms and capped at the 4th child
- `.verdict>*` staged reveal — risk, then reason, then action. That ordering is attention
  direction for someone frightened, not decoration.
- `.row` stagger on history, **capped at 8 rows** so a long list does not take seconds to settle
- `.gauge` ring sweeps to the score via `@property --gp`

Deliberately **not** the View Transitions API. It does not exist on the Android 7–9 WebView this
app targets, so it would animate only for the users who least need help following a change.

## The one thing that had to fail safe

The gauge sweep animates `--gp` from `0%`. Where `@property` is unsupported the keyframe cannot
interpolate — so the **inline `--gp` is the truth** and the animation is only an enhancement layered
on it. Verified: with a 91% danger verdict the ring's static computed background is already
`conic-gradient(rgb(251,113,133) 91%, …)`. A ring that could rest at 0% on a DANGER verdict would
be lying to the person reading it, so the fallback direction is the whole design.

Every animation is erased by the existing `@media (prefers-reduced-motion:reduce){*{animation:none
!important}}`, and in all cases the final state is the natural state.

## Verification

| Check | Result |
|---|---|
| `py tests/test_accessibility.py` | 10/10 ok |
| `py tests/test_verdict_quality.py` | ok — 66 strings |
| `py tests/eval_harness.py` | PASS |
| Geometry, 4 screens @ 360×640, read after animations settle | 0 nav overlap, 0 horizontal overflow, 0 tab-bar overflow, 0 sub-48dp; all transforms settle to `none` |

Layout could not change by construction — nothing here animates a layout property — and the
measurement confirms it.

`sw.js` `CACHE` v24 → v25, since `/` is in `SHELL` and installed PWAs hold a copy of the document.

## Still open after this pass

The APK at `frontend/FraudSafe.apk` is **stale** — it predates both this pass and the legibility
one. The PWA and the served page are current; a phone that installed the APK is not. Rebuild with
`cd android-app && npm run apk` and push that path to ship the UI work to installed devices.
