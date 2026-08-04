"""Guardian blocking must protect a member, never isolate them (FIX-2).

The family model gives a guardian real power over what reaches a vulnerable person. An audit
found that power had no counterweight: a guardian who blocked the six-character string
`police` caused EVERY message their relative received mentioning the police to be returned as
`danger 0.95` with an alert — permanently, invisibly (the member's own view of the family
blocklist was hard-coded empty), unbounded in size, and with no unblock route anywhere in the
product. Via CallScreener a blocked number is silently rejected as well.

That is a safeguarding failure rather than a tuning problem. This product is built for elderly
users, and the abuser of an elderly person is most often a family member — so "the guardian
decides what you may receive, forever, and you cannot see it" cannot be the default.

The three invariants below are what replace it:

  1. A bare WORD never matches a message body. Only structured artifacts — links, emails,
     @handles, phone numbers, wallet addresses — are tested against content. A guardian may
     still block a SENDER called "police"; that only affects messages actually from it.
  2. What restricts you is VISIBLE to you. Members see the family blocklist.
  3. There is a way back, and it is not silent. Any member can unblock, and doing so raises a
     notice the guardian sees — a coerced unblock must not happen in the dark either.

Needs a database; skips loudly without FRAUDSAFE_DATABASE_URL (CI always provides one).

    py tests/test_guardian_safeguards.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-guardian-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402


def _family_of_two():
    """A guardian (head) and one member — the shape the abuse case needs."""
    from backend import store
    dbtest.reset_schema()
    head = store.register_device("Guardian")
    member = store.register_device("Mum's phone")
    fam = store.create_family(head["device_id"], "Test family")
    store.join_family(member["device_id"], fam["code"])
    return head, member


# ---- 1. a bare word must not match a message body ----------------------------
def test_blocking_a_word_does_not_flag_every_message(fails: list[str]) -> None:
    """THE PoC, proven closed. 'police' is exactly 6 chars, which used to clear the old
    `len(t) >= 6 and t in content` bar and match any body mentioning it."""
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "police")

    benign = [
        "The police said they would call you back tomorrow about the car.",
        "I spoke to the police station and everything is fine.",
        "Police non-emergency line is 101 if you need it.",
    ]
    for msg in benign:
        hit = store.blocked_match(member["device_id"], "Sarah", msg)
        if hit is not None:
            fails.append(f"a blocked WORD must not match a message body: {msg!r} -> {hit!r}")


def test_blocking_a_word_still_blocks_that_sender(fails: list[str]) -> None:
    """Non-vacuity: the guardian's block is not simply ignored — it still works on senders."""
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "police")
    if store.blocked_match(member["device_id"], "police", "anything at all") is None:
        fails.append("a blocked target must still match an exactly-matching SENDER")


def test_sender_match_respects_word_boundaries(fails: list[str]) -> None:
    """A naked substring made the block 'bit' fire on a sender called 'Bituach Leumi'."""
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "bit")
    if store.blocked_match(member["device_id"], "Bituach Leumi", "your payment is due") is not None:
        fails.append("'bit' must NOT match the sender 'Bituach Leumi' (word boundaries)")
    if store.blocked_match(member["device_id"], "BIT transfer", "hello") is None:
        fails.append("'bit' SHOULD match the sender 'BIT transfer' (non-vacuity)")


# ---- artifacts must still work, or the fix has broken protection -------------
def test_artifacts_still_match_in_body(fails: list[str]) -> None:
    """The legitimate case the body test exists for: real scam links and numbers."""
    from backend import store
    head, member = _family_of_two()
    for target, body in (
        ("evil-scam.top", "claim now at http://evil-scam.top/win before it expires"),
        ("scammer@fraud.example", "reply to scammer@fraud.example with your details"),
        ("@scamsupport", "message @scamsupport on telegram for your refund"),
        ("+972-50-123-4567", "call me back on 0501234567 urgently"),
    ):
        store.family_block(head["device_id"], target)
        if store.blocked_match(member["device_id"], "Unknown", body) is None:
            fails.append(f"blocked artifact {target!r} must still match in a body: {body!r}")


def test_url_block_matches_the_host(fails: list[str]) -> None:
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "https://evil-scam.top/claim?id=9")
    if store.blocked_match(member["device_id"], "Unknown", "go to evil-scam.top now") is None:
        fails.append("blocking a full URL must also block its host")


# ---- 2. what restricts you is visible to you ---------------------------------
def test_member_can_see_the_family_blocklist(fails: list[str]) -> None:
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "evil-scam.top")

    view = store.family_view(member["device_id"])
    targets = [b["target"] for b in (view or {}).get("blocklist", [])]
    if "evil-scam.top" not in targets:
        fails.append(f"a member must see the family blocklist that restricts them, got {targets}")
    if not any(b.get("by") for b in (view or {}).get("blocklist", [])):
        fails.append("a member must be able to see WHO applied a block")


# ---- 3. there is a way back, and it is not silent ----------------------------
def test_member_can_unblock(fails: list[str]) -> None:
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "police")
    store.family_unblock(member["device_id"], "police")

    view = store.family_view(member["device_id"])
    if any(b["target"].lower() == "police" for b in (view or {}).get("blocklist", [])):
        fails.append("a member must be able to remove a block applied to them")
    if store.blocked_match(member["device_id"], "police", "hello") is not None:
        fails.append("an unblocked target must stop matching")


def test_unblocking_is_not_silent(fails: list[str]) -> None:
    """A coerced unblock must not happen in the dark either — the guardian sees it."""
    from backend import store
    head, member = _family_of_two()
    store.family_block(head["device_id"], "evil-scam.top")
    store.family_unblock(member["device_id"], "evil-scam.top")

    view = store.family_view(head["device_id"])
    notices = (view or {}).get("notices", [])
    if not any(n.get("action") == "unblocked" and n.get("target") == "evil-scam.top"
               for n in notices):
        fails.append(f"unblocking must raise a notice the guardian can see, got {notices}")


# ---- bounds ------------------------------------------------------------------
def test_blocklist_is_bounded(fails: list[str]) -> None:
    from backend import store
    head, _ = _family_of_two()
    for i in range(store.FAMILY_BLOCK_MAX):
        store.family_block(head["device_id"], f"evil-{i}.example")
    try:
        store.family_block(head["device_id"], "one-too-many.example")
    except ValueError:
        return
    fails.append(f"the family blocklist must be capped at {store.FAMILY_BLOCK_MAX}")


def test_trivially_short_blocks_refused(fails: list[str]) -> None:
    from backend import store
    head, _ = _family_of_two()
    for bad in ("", "  ", "a", "ab"):
        try:
            store.family_block(head["device_id"], bad)
        except ValueError:
            continue
        fails.append(f"a block of {bad!r} must be refused")


def test_only_head_can_block(fails: list[str]) -> None:
    """Regression: unblocking opened up, blocking must NOT have."""
    from backend import store
    _, member = _family_of_two()
    try:
        store.family_block(member["device_id"], "evil-scam.top")
    except PermissionError:
        return
    fails.append("a non-head member must not be able to block for the whole family")


CHECKS = [
    ("a blocked word does not flag every message", test_blocking_a_word_does_not_flag_every_message),
    ("a blocked word still blocks that sender", test_blocking_a_word_still_blocks_that_sender),
    ("sender match respects word boundaries", test_sender_match_respects_word_boundaries),
    ("artifacts still match in a body", test_artifacts_still_match_in_body),
    ("a URL block matches its host", test_url_block_matches_the_host),
    ("member can see the family blocklist", test_member_can_see_the_family_blocklist),
    ("member can unblock", test_member_can_unblock),
    ("unblocking is not silent", test_unblocking_is_not_silent),
    ("blocklist is bounded", test_blocklist_is_bounded),
    ("trivially short blocks refused", test_trivially_short_blocks_refused),
    ("only the head can block", test_only_head_can_block),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_guardian_safeguards")
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                          # noqa: BLE001
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nGuardian safeguards OK - {len(CHECKS)} checks "
          f"(words don't match bodies, blocks are visible, removable, bounded, head-only)")
    return 0


def test_guardian_safeguards_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
