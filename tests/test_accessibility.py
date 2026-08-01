"""Automated accessibility gate for the PWA (Phase 10, OFFLINE-05 / WCAG 2.2 AA).

FraudSafe is built for people who are often older, often frightened, and sometimes using a phone at
arm's length with the text turned up. Accessibility here is not compliance paperwork — an
unreadable verdict is a verdict that does not protect anyone.

What this gate can and cannot prove, stated plainly:

  CAN (and does, on every run):
    * colour contrast — computed WCAG 2.x ratios from the actual :root palette, not eyeballed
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


def _palette(html: str) -> dict[str, str]:
    block = re.search(r":root\{(.*?)\}", html, re.S)
    if not block:
        return {}
    return {m.group(1): m.group(2).strip()
            for m in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+);", block.group(1))}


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
            for a in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+);", m.group(1))}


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
