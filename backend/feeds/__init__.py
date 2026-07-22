"""FraudSafe feed intelligence — the FEEDS in-memory read model (Phase 5, URL-02).

This package owns the signed threat-feed bundle: the on-disk format + Ed25519 verify-before-swap
lives in `bundle.py`; THIS module holds `FEEDS`, the single in-memory singleton the verdict path
reads. The design invariant (RESEARCH Pattern 3, D-04) is that the live detection path NEVER fetches
a feed, reads a file, or verifies a signature per request — it only ever reads `FEEDS.cache` /
`FEEDS.webrisk_prefixes`, which a refresh job (05-05) swaps in wholesale AFTER `bundle.load_and_swap`
has verified the signature and checked the version. So a slow, absent, tampered, or rolled-back feed
can never slow or corrupt a verdict — the worst case is an empty/stale last-good cache (no signal).

Concurrency model: `swap()` builds the new cache/prefixes as locals first, then reassigns each field
in a single reference assignment. In CPython each such assignment is atomic (bytecode STORE_ATTR),
so a concurrent reader on the verdict path sees either the whole old field or the whole new field —
never a half-built dict. No lock is needed on the read path, which is what keeps it never-block.

FEEDS.cache: dict[str, float]          # URLhaus sha256-hex hash -> dateadded unix ts (D-06 decay age source)
FEEDS.webrisk_prefixes: frozenset[bytes]  # Web Risk 4-byte hash prefixes (empty until 05-05)
FEEDS.version: int                     # monotonic bundle version (the downgrade-refusal watermark)
FEEDS.built_at: float                  # unix ts of the bundle build (staleness surfaced in /api/health)
"""
from __future__ import annotations

import base64


# ---- FEEDS singleton --------------------------------------------------------
class _Feeds:
    """The verdict-path read model: URLhaus hash cache + Web Risk prefixes + bundle metadata.

    Instantiated once as the module singleton `FEEDS`. Starts EMPTY (version 0) so that before any
    bundle is loaded the feed layer contributes no signal — never a crash, never a stale guess.
    """

    def __init__(self) -> None:
        self.cache: dict[str, float] = {}            # sha256-hex -> dateadded unix ts
        self.webrisk_prefixes: frozenset[bytes] = frozenset()  # Web Risk 4-byte hash prefixes
        self.version: int = 0                        # monotonic bundle version
        self.built_at: float = 0.0                   # unix ts of the bundle build

    def swap(self, bundle: dict) -> None:
        """Replace the read model in one shot — called ONLY by bundle.load_and_swap AFTER the
        signature verifies and the version is strictly greater than the loaded one.

        Each field is reassigned by reference (atomic in CPython). The new cache/prefixes are built as
        locals FIRST so a malformed field raises before any state is mutated — the swap is all-or-nothing.
        """
        cache = dict(bundle["url_hashes"])
        prefixes = frozenset(base64.b64decode(p) for p in bundle.get("webrisk_prefixes", []))
        version = int(bundle["version"])
        built_at = float(bundle["built_at"])
        # single reference assign per field — atomic; a concurrent reader never sees a partial swap
        self.cache = cache
        self.webrisk_prefixes = prefixes
        self.version = version
        self.built_at = built_at


FEEDS = _Feeds()
