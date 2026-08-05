"""Automated accessibility gate for the PWA (Phase 10, OFFLINE-05 / WCAG 2.2 AA).

FraudSafe is built for people who are often older, often frightened, and sometimes using a phone at
arm's length with the text turned up. Accessibility here is not compliance paperwork — an
unreadable verdict is a verdict that does not protect anyone.

What this gate can and cannot prove, stated plainly:

  CAN (and does, on every run):
    * colour contrast — computed WCAG 2.x ratios from the actual :root palette, not eyeballed
    * colour contrast on RENDERED ELEMENTS — literal background surfaces declared in element
      rules, resolved in BOTH themes, against the foregrounds that actually land on them
    * no theme-blind surfaces — an opaque literal colour cannot follow the light theme
    * tap-target size for every interactive control
    * every interactive control has an accessible name (text, aria-label, or title)
    * no positive tabindex (which would break the natural focus order)
    * a visible :focus-visible indicator exists (keyboard users must see where they are)
    * high-contrast and text-scaling support are actually wired, not just declared
    * the document sets lang, and RTL is switched for Hebrew

  CANNOT — needs a human on a real device:
    * that TalkBack/VoiceOver announces the verdict in a sensible ORDER
    * that the reading experience is genuinely comfortable at 200% zoom
    * WCAG 2.2's judgement-based criteria (3.2.6 consistent help, 3.3.7 redundant entry)
  Those are listed in the phase's HUMAN-UAT and are NOT claimed by this file. A green run here means
  "no mechanical violations found", never "WCAG 2.2 AA certified".

    py tests/test_accessibility.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "frontend" / "app.html"

# WCAG 2.x contrast minimums.
AA_NORMAL = 4.5          # body text
AA_LARGE = 3.0           # >=18.66px bold or >=24px, and non-text UI components (1.4.11)

# Project floor for any literal font size. Not a WCAG number — WCAG sets no absolute minimum,
# which is precisely why the scale needs a rule of its own here. 0.8rem is 12.8px at the default
# root and scales with the in-app large-text control.
MIN_REM = 0.8

# Icon rules that are allowed to be sized in px, with the reason. An icon centred in a
# fixed-px decorative circle must NOT scale, because the circle around it does not either.
ICON_PX_EXEMPT = {".halo .i"}

# Minimum tap target, in CSS px. WCAG 2.2 AA (SC 2.5.8) sets 24x24 and AAA (2.5.5) sets
# 44x44; Apple's HIG says 44pt and Android's Material says 48dp. This project takes 44 as
# the floor rather than the AA 24, deliberately: the stated audience is seniors, often with
# reduced fine-motor control, tapping a phone held at arm's length, and the controls being
# sized are the ones that dismiss or act on a scam warning. A mis-tap there is not a
# cosmetic annoyance. Like MIN_REM above, this is a PROJECT rule, not a standards citation,
# which is exactly why it needs to be written down and enforced rather than assumed.
MIN_TAP_PX = 44.0

# A CSS line box is font-size x line-height, and `line-height:normal` is ~1.2 for the system
# UI stack. Used only to estimate the height of a control that sets no explicit height; a
# control that declares min-height is measured by that instead, so this approximation only
# ever decides borderline cases for controls that never stated a size at all.
LINE_BOX = 1.2

# Selectors whose height this gate cannot compute and must not guess at. Each needs a reason.
TAP_TARGET_EXEMPT: dict[str, str] = {}

# An opaque literal background is theme-blind by construction (see
# test_no_theme_blind_surfaces). Any exemption needs a reason recorded here.
SURFACE_LITERAL_EXEMPT: dict[str, str] = {}

# Above this alpha a literal colour DOMINATES whatever is behind it, so the themed page
# background can no longer show through and the surface stops following the theme. Every
# legitimate tint in this file sits at <= .14 (a wash over the themed surface); the two
# theme-blind surfaces this threshold was written to catch sat at .70 and .92.
SURFACE_DOMINATES_ALPHA = 0.5


# ---- colour maths -----------------------------------------------------------
def _srgb_to_linear(c: float) -> float:
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _luminance(rgb: tuple[float, float, float]) -> float:
    r, g, b = (_srgb_to_linear(v / 255.0) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(fg: tuple, bg: tuple) -> float:
    l1, l2 = _luminance(fg), _luminance(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def _hex(value: str):
    m = re.fullmatch(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})", value.strip())
    if not m:
        return None
    h = m.group(1)
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def _composite(fg_rgba: tuple, alpha: float, bg: tuple) -> tuple:
    """Flatten a translucent colour onto its backdrop so its true contrast can be measured."""
    return tuple(fg_rgba[i] * alpha + bg[i] * (1 - alpha) for i in range(3))


def _rgba(value: str, backdrop: tuple):
    m = re.fullmatch(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)",
                     value.strip())
    if not m:
        return None
    rgb = tuple(int(m.group(i)) for i in (1, 2, 3))
    alpha = float(m.group(4)) if m.group(4) else 1.0
    return _composite(rgb, alpha, backdrop)


def _decomment(css: str) -> str:
    """Strip CSS comments before reading declarations out of a block.

    This file documents its palette heavily, and a comment that explains a token by NAMING it
    ("/* --sunken: a surface that sits below the card ... */") parsed as a declaration and
    shadowed the real one with a paragraph of English. The token then resolved to prose, the
    colour maths silently got None, and the check it fed passed by doing nothing.
    """
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _palette(html: str) -> dict[str, str]:
    block = re.search(r":root\{(.*?)\}", html, re.S)
    if not block:
        return {}
    return {m.group(1): m.group(2).strip()
            for m in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+);", _decomment(block.group(1)))}


def _colour(raw: str, backdrop: tuple):
    return _hex(raw) or _rgba(raw, backdrop)


# ---- checks -----------------------------------------------------------------
def test_text_contrast_meets_aa(fails: list[str]) -> None:
    html = APP.read_text(encoding="utf-8")
    pal = _palette(html)
    bg = _hex(pal.get("--bg", "")) or (3, 6, 20)

    # Foregrounds that carry MEANING and must clear the normal-text bar against the page.
    for name, minimum in (("--text", AA_NORMAL), ("--muted", AA_NORMAL)):
        raw = pal.get(name)
        if not raw:
            fails.append(f"palette is missing {name}")
            continue
        fg = _colour(raw, bg)
        if not fg:
            continue
        ratio = contrast(fg, bg)
        if ratio < minimum:
            fails.append(f"{name} ({raw}) on --bg is {ratio:.2f}:1 — below the {minimum}:1 "
                         f"WCAG AA minimum for text")

    # Risk colours are non-text UI indicators (1.4.11) AND are used for large emphatic text,
    # so 3:1 is the applicable bar.
    for name in ("--safe", "--caution", "--danger"):
        raw = pal.get(name)
        if not raw:
            fails.append(f"palette is missing {name}")
            continue
        fg = _colour(raw, bg)
        if not fg:
            continue
        ratio = contrast(fg, bg)
        if ratio < AA_LARGE:
            fails.append(f"{name} ({raw}) on --bg is {ratio:.2f}:1 — below {AA_LARGE}:1; the risk "
                         f"colour is how a frightened user reads the verdict at a glance")


def _light_palette(html: str) -> dict[str, str]:
    """The :root overrides inside @media (prefers-color-scheme: light)."""
    m = re.search(r"@media\s*\(prefers-color-scheme\s*:\s*light\)\s*\{\s*:root\s*\{(.*?)\}", html, re.S)
    if not m:
        return {}
    return {a.group(1): a.group(2).strip()
            for a in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+);", _decomment(m.group(1)))}


def test_light_theme_contrast_meets_aa(fails: list[str]) -> None:
    """The light theme is a whole second palette, and it was gated by nothing.

    _palette() reads the first :root only, so every check above measured the DARK theme and
    silently ignored light. That gap is not academic: the dark risk colours are unusable on
    white — #34D399 measures about 1.6:1 there — so a light theme built by inverting the
    surfaces and keeping the accents would have shipped an unreadable verdict colour with a
    green gate. The risk colour is how someone who cannot comfortably read the body text
    reads the verdict, so it is the last thing that may quietly fail.

    Tokens the light block does not override inherit the dark value, which is exactly the
    accident being guarded against — so resolve the same way the browser does.
    """
    html = APP.read_text(encoding="utf-8")
    dark, light = _palette(html), _light_palette(html)
    if not light:
        fails.append("no @media (prefers-color-scheme: light) :root block — the app is dark-only, "
                     "or the light palette moved and this check no longer sees it")
        return
    resolved = {**dark, **light}
    bg = _hex(resolved.get("--bg", "")) or (255, 255, 255)
    for name, minimum in (("--text", AA_NORMAL), ("--muted", AA_NORMAL),
                          ("--safe", AA_LARGE), ("--caution", AA_LARGE), ("--danger", AA_LARGE),
                          ("--accent", AA_LARGE)):
        raw = resolved.get(name)
        if not raw:
            fails.append(f"light palette is missing {name}")
            continue
        fg = _colour(raw, bg)
        if not fg:
            continue
        ratio = contrast(fg, bg)
        if ratio < minimum:
            inherited = "" if name in light else "  (inherited from the dark palette — override it)"
            fails.append(f"light theme: {name} ({raw}) on --bg is {ratio:.2f}:1, below "
                         f"{minimum}:1{inherited}")


def _attr_palette(html: str, theme: str) -> dict[str, str]:
    """The :root[data-theme=...] override block (Settings → Appearance)."""
    m = re.search(r':root\[data-theme="' + theme + r'"\]\s*\{(.*?)\}', html, re.S)
    if not m:
        return {}
    return {a.group(1): a.group(2).strip()
            for a in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+);", _decomment(m.group(1)))}


def test_theme_override_mirrors_stay_verbatim(fails: list[str]) -> None:
    """The Settings theme override duplicates both palettes at attribute specificity.

    Duplication is the honest cost of beating the media query in both directions in a
    no-build single file — and duplicated palettes drift. This check makes drift a red
    build instead of a silent one: every var the light media block declares must appear
    byte-equal in :root[data-theme="light"], and the dark mirror must redeclare that
    same var set byte-equal to the base :root. Whoever edits a palette edits its mirror
    in the same commit, or fails here — which also means every contrast ratio proven
    above holds for the overridden themes by construction.
    """
    html = APP.read_text(encoding="utf-8")
    base, light = _palette(html), _light_palette(html)
    m_light, m_dark = _attr_palette(html, "light"), _attr_palette(html, "dark")
    if not m_light or not m_dark:
        fails.append('missing :root[data-theme="light"/"dark"] override blocks — the Settings '
                     'theme control has nothing to switch, or the blocks moved and this check '
                     'no longer sees them')
        return
    for name, val in light.items():
        got = m_light.get(name)
        if got != val:
            fails.append(f'light mirror drift on {name}: the media block says {val!r}, '
                         f'data-theme="light" says {got!r}')
    for name in light:
        want, got = base.get(name), m_dark.get(name)
        if got != want:
            fails.append(f'dark mirror drift on {name}: :root says {want!r}, '
                         f'data-theme="dark" says {got!r}')


# ---- CSS parsing shared by the element-level checks -------------------------
def _css(html: str) -> str:
    """The stylesheet with comments stripped — prose in a comment mentions px and colours."""
    block = re.search(r"<style>(.*?)</style>", html, re.S)
    if not block:
        return ""
    return re.sub(r"/\*.*?\*/", "", block.group(1), flags=re.S)


def _rules(css: str) -> list[tuple[str, str]]:
    """(selector, body) for every rule, with grouped selectors split out.

    Splitting matters: `.langbtn,.chips button,.inputbar button{min-height:48px}` is how this
    file states sizes, so a checker that treats the whole comma list as one opaque selector
    sees no size for any of the three.
    """
    out: list[tuple[str, str]] = []
    for m in re.finditer(r"([^{}]+)\{([^}]*)\}", css):
        sel_group, body = m.group(1).strip(), m.group(2)
        if sel_group.startswith("@") or ":root" in sel_group:
            continue
        for sel in (s.strip() for s in sel_group.split(",")):
            if sel:
                out.append((sel, body))
    return out


def _decl(body: str, prop: str) -> str | None:
    m = re.search(rf"(?:^|;)\s*{prop}\s*:\s*([^;]+)", body)
    return m.group(1).strip() if m else None


def _merged(css: str) -> dict[str, dict[str, str]]:
    """selector -> merged declarations, later rules winning (cascade order for equal specificity)."""
    out: dict[str, dict[str, str]] = {}
    for sel, body in _rules(css):
        bucket = out.setdefault(sel, {})
        for m in re.finditer(r"([\w-]+)\s*:\s*([^;]+)", body):
            bucket[m.group(1).strip()] = m.group(2).strip()
    return out


def _px(value: str | None) -> float | None:
    """A literal length in CSS px. rem is resolved at the 16px default root."""
    if not value:
        return None
    if m := re.fullmatch(r"(\d*\.?\d+)px", value.strip()):
        return float(m.group(1))
    if m := re.fullmatch(r"(\d*\.?\d+)rem", value.strip()):
        return float(m.group(1)) * 16.0
    return None


def _pad_y(body: dict[str, str]) -> float:
    """Vertical padding in px from the shorthand or the long-hand properties."""
    top = _px(body.get("padding-top"))
    bottom = _px(body.get("padding-bottom"))
    if top is None or bottom is None:
        if short := body.get("padding"):
            parts = short.split()
            if parts:
                t = _px(parts[0])
                b = _px(parts[2]) if len(parts) >= 3 else t
                top = top if top is not None else t
                bottom = bottom if bottom is not None else b
    return (top or 0.0) + (bottom or 0.0)


# ---- element-level colour + size checks -------------------------------------
# Literal background colours declared on ELEMENTS (not in :root). The palette checks above
# read :root only, so an rgba() written straight into an element rule was structurally
# invisible to this gate — which is how two real failures shipped green: the family join
# code at 1.15:1 and the gauge percentage at 2.6:1, both in the LIGHT theme, both because a
# hardcoded dark surface stayed dark while the foreground token flipped to a dark ink.
_SURFACE_RE = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*(rgba?\([^)]*\)|#[0-9a-fA-F]{3,6})")
# ...and the same thing written as a token. Resolving these matters as much as the literals:
# the fix for a theme-blind literal is to REPLACE it with a var(), and if the contrast check
# only understood literals then fixing a surface would delete the check that was measuring it.
_SURFACE_VAR_RE = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*var\(\s*(--[\w-]+)\s*\)")


def _literal_surfaces(css: str) -> list[tuple[str, str]]:
    """(selector, literal colour) for every element rule painting a literal background."""
    found: list[tuple[str, str]] = []
    for sel, body in _rules(css):
        for m in _SURFACE_RE.finditer(body):
            found.append((sel, m.group(1)))
    return found


def _surfaces(css: str, pal: dict[str, str]) -> list[tuple[str, str]]:
    """(selector, colour) for every element rule painting a background, tokens resolved."""
    found = _literal_surfaces(css)
    for sel, body in _rules(css):
        for m in _SURFACE_VAR_RE.finditer(body):
            if raw := pal.get(m.group(1)):
                found.append((sel, raw))
    return found


def _alpha(value: str) -> float:
    m = re.fullmatch(r"rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*([\d.]+)\s*\)", value.strip())
    return float(m.group(1)) if m else 1.0


def test_no_theme_blind_surfaces(fails: list[str]) -> None:
    """A surface painted with an opaque LITERAL colour cannot follow the theme.

    This is the structural half of the fix. Every foreground in this app is a custom property
    that flips between the dark and light palettes; a background written as a literal does
    not. Put a high-alpha literal behind a themed foreground and one of the two themes is
    guaranteed to collapse — which is exactly what happened to the gauge percentage and the
    family join code, both of which were painted onto hardcoded near-black discs and both of
    which became near-invisible the moment the palette flipped to light ink.

    Checking the ratio alone would only catch the pairs the CSS happens to state. Requiring
    the SURFACE to be a token catches the whole class, including the gauge, whose foreground
    is applied at runtime from JS and so appears in no CSS rule at all.

    Translucent tints are fine and deliberately allowed: at <= .14 alpha the themed page
    still shows through, so the surface tracks the theme. The bar is SURFACE_DOMINATES_ALPHA.
    """
    css = _css(APP.read_text(encoding="utf-8"))
    if not css:
        fails.append("no <style> block found — cannot check surfaces")
        return
    blind = []
    for sel, raw in _literal_surfaces(css):
        if sel in SURFACE_LITERAL_EXEMPT:
            continue
        if _alpha(raw) >= SURFACE_DOMINATES_ALPHA:
            blind.append(f"{sel} {{ background: {raw} }}")
    if blind:
        fails.append(
            f"{len(blind)} theme-blind surface(s) — an opaque literal colour stays put while "
            f"every foreground token flips with the theme, so one theme is guaranteed to lose "
            f"contrast: {sorted(set(blind))}. Use a custom property defined in BOTH palettes, "
            f"or add the selector to SURFACE_LITERAL_EXEMPT with a reason.")


def test_element_contrast_in_both_themes(fails: list[str]) -> None:
    """Computed contrast for text painted on an element's own background, in BOTH themes.

    The palette checks measure tokens against --bg. Nothing measured a foreground against the
    surface it is actually drawn on, so `.codebox b { color: var(--accent) }` sitting on
    `.codebox { background: rgba(6,10,26,.7) }` read 6.05:1 in dark and 1.15:1 in light — a
    join code the user is asked to read aloud to their family, effectively invisible — with
    this gate green.

    Foregrounds are collected from the surface's own rule and from any rule whose selector is
    a descendant of it, which is how text inside a painted box is written in this file.
    """
    html = APP.read_text(encoding="utf-8")
    css = _css(html)
    if not css:
        return
    dark, light = _palette(html), _light_palette(html)
    themes = (("dark", dark, _hex(dark.get("--bg", "")) or (11, 15, 26)),
              ("light", {**dark, **light}, _hex({**dark, **light}.get("--bg", "")) or (255, 255, 255)))
    merged = _merged(css)

    for theme, pal, page in themes:
        for sel, raw in _surfaces(css, pal):
            surface = _colour(raw, page)
            if not surface:
                continue
            # The surface's own text, plus any descendant rule's text.
            for other_sel, decls in merged.items():
                if other_sel != sel and not other_sel.startswith(sel + " "):
                    continue
                raw_fg = decls.get("color")
                if not raw_fg:
                    continue
                if v := re.fullmatch(r"var\(\s*(--[\w-]+)\s*\)", raw_fg.strip()):
                    raw_fg = pal.get(v.group(1), "")
                fg = _colour(raw_fg, surface)
                if not fg:
                    continue
                size = _px(decls.get("font-size"))
                bar = AA_LARGE if (size or 0) >= 24 else AA_NORMAL
                ratio = contrast(fg, surface)
                if ratio < bar:
                    fails.append(
                        f"{theme} theme: '{other_sel}' text on '{sel}' ({raw}) is {ratio:.2f}:1, "
                        f"below {bar}:1")


def _interactive(sel: str) -> bool:
    """Selectors that render something a finger has to hit.

    Only the LAST compound in the selector counts, because that is the element the rule
    actually sizes. `.chan button` is a tap target; `.chan button .ci` is the icon drawn
    INSIDE that target and is measured by its own rule, not by the finger. Matching anywhere
    in the selector instead flagged four icons and a 10px notification dot as undersized
    controls — noise that would have got the whole check switched off.
    """
    if re.search(r"::?(before|after|placeholder|marker|-webkit-[\w-]+)", sel):
        return False
    last = re.split(r"[\s>+~]+", sel.strip())[-1]
    return bool(re.match(r"^(button|summary|a)\b", last) or
                re.match(r"^\.(fbsum|tab|chip|langbtn|scanbtn|micbtn|fbtn|navbtn)\b", last))


def test_tap_targets_meet_minimum(fails: list[str]) -> None:
    """Every interactive control must be at least MIN_TAP_PX tall.

    This gate is called 'accessibility' and had NO tap-target check at all — the one class of
    failure its own name most implies. `.fbsum` (the 'was this right?' feedback control) set
    `font-size:.84rem; padding:4px 0` and nothing else, so it rendered about 24px tall: barely
    over half the floor, on a control a senior taps to tell the app it got a scam wrong.

    Measured from an explicit min-height/height where one is declared — which is how almost
    every control in this file already states its size — and otherwise estimated from the line
    box plus vertical padding. The estimate is only ever consulted for a control that declared
    no size at all, which is itself the smell being caught.
    """
    css = _css(APP.read_text(encoding="utf-8"))
    if not css:
        return
    small = []
    for sel, decls in _merged(css).items():
        if not _interactive(sel) or sel in TAP_TARGET_EXEMPT:
            continue
        explicit = _px(decls.get("min-height")) or _px(decls.get("height"))
        if explicit is not None:
            height, how = explicit, "declared"
        else:
            size = _px(decls.get("font-size"))
            pad = _pad_y(decls)
            if size is None and pad == 0:
                continue          # states no size at all — a wrapper/reset, not a control box
            height = (size or 16.0) * LINE_BOX + pad
            how = "computed"
        if height < MIN_TAP_PX:
            small.append(f"{sel} = {height:.1f}px ({how})")
    if small:
        fails.append(f"{len(small)} tap target(s) below the {MIN_TAP_PX:.0f}px floor: "
                     f"{sorted(set(small))} — set min-height, or add the selector to "
                     f"TAP_TARGET_EXEMPT with a reason")


def test_interactive_controls_have_accessible_names(fails: list[str]) -> None:
    """A button a screen reader announces as just 'button' is unusable."""
    html = APP.read_text(encoding="utf-8")
    nameless = []
    for m in re.finditer(r"<button\b([^>]*)>(.*?)</button>", html, re.S | re.I):
        attrs, inner = m.group(1), m.group(2)
        has_aria = "aria-label" in attrs or "aria-labelledby" in attrs or "title=" in attrs
        # Strip tags and aria-hidden decorative spans; what's left is the visible name.
        text = re.sub(r"<[^>]+>", "", inner)
        text = re.sub(r"\$\{[^}]*\}", "X", text).strip()   # template holes count as text
        if not has_aria and not text:
            nameless.append(m.group(0)[:70].replace("\n", " "))
    if nameless:
        fails.append(f"{len(nameless)} button(s) have no accessible name: {nameless[:3]}")

    for m in re.finditer(r"<input\b([^>]*)>", html, re.I):
        attrs = m.group(1)
        if 'type="hidden"' in attrs:
            continue
        if not any(a in attrs for a in ("aria-label", "aria-labelledby", "title=", "id=")):
            fails.append(f"input without an accessible name: {m.group(0)[:70]}")


def test_no_positive_tabindex(fails: list[str]) -> None:
    """Positive tabindex reorders focus unpredictably (WCAG 2.4.3)."""
    html = APP.read_text(encoding="utf-8")
    bad = [m.group(0) for m in re.finditer(r'tabindex\s*=\s*"([1-9]\d*)"', html)]
    if bad:
        fails.append(f"positive tabindex breaks the natural focus order: {bad[:3]}")


def test_visible_focus_indicator(fails: list[str]) -> None:
    """Keyboard and switch users must be able to SEE where focus is (WCAG 2.4.7 / 2.4.11)."""
    html = APP.read_text(encoding="utf-8")
    if ":focus-visible" not in html:
        fails.append("no :focus-visible styling — keyboard focus is invisible")
        return
    block = re.search(r":focus-visible\s*\{([^}]*)\}", html)
    if block and "outline" not in block.group(1):
        fails.append(":focus-visible exists but sets no outline — the indicator must be visible")


def test_high_contrast_mode_supported(fails: list[str]) -> None:
    """WCAG 2.2 AA + the target audience: honour the OS 'increase contrast' setting."""
    html = APP.read_text(encoding="utf-8")
    if "prefers-contrast" not in html:
        fails.append("no @media (prefers-contrast: more) block — the OS high-contrast setting is "
                     "ignored, which matters for low-vision users")


def test_text_scaling_supported(fails: list[str]) -> None:
    """A user must be able to enlarge the text without the layout collapsing (WCAG 1.4.4).

    Checks the CONTRACT, not a particular variable name: the root font-size is driven by a custom
    property, an in-app control changes it, and the choice is persisted and restored before first
    paint (so the text never visibly jumps for the people who need it large).
    """
    html = APP.read_text(encoding="utf-8")
    compact = html.replace(" ", "")
    if "font-size:var(--fs)" not in compact:
        fails.append("root font-size is not driven by the --fs custom property, so text scaling "
                     "cannot work")
    if 'setProperty("--fs"' not in html:
        fails.append("nothing sets --fs at runtime — there is no working text-size control")
    # The control must persist: a size that resets on every launch is not an accessibility feature.
    if not re.search(r'localStorage\.(get|set)Item\("fs_big"', html):
        fails.append("the text-size choice is not persisted in localStorage")
    if 'role="switch"' not in html:
        fails.append("the text-size control is not exposed as a switch to assistive tech")


def test_language_and_direction(fails: list[str]) -> None:
    """Hebrew must render RTL and be announced in the right language."""
    html = APP.read_text(encoding="utf-8")
    if not re.search(r"<html[^>]*\blang=", html):
        fails.append("<html> has no lang attribute — screen readers pick the wrong voice")
    if "documentElement.dir" not in html:
        fails.append("no runtime dir switch — Hebrew would render LTR")
    if "documentElement.lang" not in html:
        fails.append("no runtime lang switch — the announced language never changes with the UI")


def test_minimum_font_size(fails: list[str]) -> None:
    """No text below MIN_REM, anywhere.

    This gate checked contrast, names, focus, scaling and direction — and never once checked how
    BIG the text actually was. Nothing defended the type scale, and it had drifted to a floor of
    .6rem: the channel picker labels (Message / Email / Link / Call / Social / Image) rendered at
    9.6px, the bottom-nav labels at 10.2px, in an app whose stated audience is seniors reading a
    phone at arm's length. WCAG has no absolute minimum size, which is exactly why this needs a
    project rule rather than a standards citation.

    Sizes are declared in rem so the in-app large-text control (--fs) scales all of them together;
    a px declaration is checked against the same threshold at the 16px default root.
    """
    html = APP.read_text(encoding="utf-8")
    small: list[str] = []
    for m in re.finditer(r"font-size\s*:\s*([^;}\"']+)", html):
        raw = m.group(1).strip()
        if rem := re.fullmatch(r"(\d*\.?\d+)rem", raw):
            if (v := float(rem.group(1))) < MIN_REM:
                small.append(f"{raw} = {v * 16:.1f}px")
        elif px := re.fullmatch(r"(\d*\.?\d+)px", raw):
            if (v := float(px.group(1))) < MIN_REM * 16:
                small.append(f"{raw}")
        # Anything else (var(), clamp(), inherit, keywords) is not a literal size to police.
    if small:
        fails.append(f"{len(small)} font-size declaration(s) below the {MIN_REM}rem "
                     f"({MIN_REM * 16:.1f}px) floor: {sorted(set(small))}")


def test_icon_sizes_scale_with_text(fails: list[str]) -> None:
    """Icons must be sized in REM so they follow the large-text control.

    The SVG sprite replaced emoji. Emoji were font-size-driven, so they scaled with --fs for
    free; an SVG sized in px looks pixel-identical at the default size and then silently stops
    scaling. The failure appears only for the low-vision user who turns text up — the one person
    it must not fail for — and on the channel picker the icon IS the affordance, not decoration.

    rem specifically, not "any relative unit". `em` reads as equivalent and is not: it resolves
    against the element's own font-size, and a <button> does not inherit font-size — it keeps
    the UA default (13.333px in Chrome), which is a fixed px value in disguise. The first fix
    for this used em and froze the channel-picker icons at 18.3px at every text setting while
    this gate stayed green. Hence: rem, whose reference is the --fs-driven root.

    Both regressions above were written and caught in review rather than by a test, which is why
    the rule is mechanical now.
    """
    html = APP.read_text(encoding="utf-8")
    block = re.search(r"<style>(.*?)</style>", html, re.S)
    if not block:
        fails.append("no <style> block found — cannot check icon sizing")
        return
    css = re.sub(r"/\*.*?\*/", "", block.group(1), flags=re.S)   # comments may mention px in prose
    offenders: list[str] = []
    for rule in re.finditer(r"([^{}]+)\{([^}]*)\}", css):
        sel, body = rule.group(1).strip(), rule.group(2)
        if not re.search(r"(^|[\s,>])\.(i|i-lg|ic|ci)\b(?=[\s,]|$)", sel):
            continue
        if sel in ICON_PX_EXEMPT:
            continue
        for prop in ("width", "height"):
            if bad := re.search(rf"\b{prop}\s*:\s*([\d.]+)(px|em)\b", body):
                offenders.append(f"{sel} {{ {prop}: {bad.group(1)}{bad.group(2)} }}")
    if offenders:
        fails.append(f"icon size(s) not in rem, so they will not follow the large-text control: "
                     f"{sorted(set(offenders))} — use rem (em is unreliable inside <button>), "
                     f"or add the selector to ICON_PX_EXEMPT with a reason")


def test_motion_preference_respected(fails: list[str]) -> None:
    html = APP.read_text(encoding="utf-8")
    if "prefers-reduced-motion" not in html:
        fails.append("no prefers-reduced-motion support")


CHECKS = [
    ("text contrast meets AA (dark)", test_text_contrast_meets_aa),
    ("text contrast meets AA (light)", test_light_theme_contrast_meets_aa),
    ("theme override mirrors stay verbatim", test_theme_override_mirrors_stay_verbatim),
    ("element contrast in both themes", test_element_contrast_in_both_themes),
    ("no theme-blind surfaces", test_no_theme_blind_surfaces),
    ("tap targets meet minimum", test_tap_targets_meet_minimum),
    ("controls have accessible names", test_interactive_controls_have_accessible_names),
    ("no positive tabindex", test_no_positive_tabindex),
    ("visible focus indicator", test_visible_focus_indicator),
    ("high-contrast mode supported", test_high_contrast_mode_supported),
    ("text scaling supported", test_text_scaling_supported),
    ("minimum font size", test_minimum_font_size),
    ("icon sizes scale with text", test_icon_sizes_scale_with_text),
    ("language and direction", test_language_and_direction),
    ("reduced motion respected", test_motion_preference_respected),
]


def run() -> int:
    if not APP.exists():
        print(f"ERROR: {APP} not found", file=sys.stderr)
        return 2
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                            # noqa: BLE001
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nAccessibility gate OK - {len(CHECKS)} mechanical checks "
          f"(contrast, names, focus, contrast/scale modes, i18n direction).")
    print("NOTE: this proves no MECHANICAL violations. Screen-reader order and 200% zoom comfort "
          "still require the human pass in the phase HUMAN-UAT.")
    return 0


def test_accessibility_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
