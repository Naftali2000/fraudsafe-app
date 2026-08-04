"""Marks tools/ as a real package.

Without this file `tools` is only a namespace-package PORTION, and a regular package or module
named `tools` anywhere else on sys.path silently takes precedence over it — at which point
`from tools.campaign_split import ...` fails with "No module named 'tools.campaign_split'"
(note: not "no module named 'tools'"; the package resolved, just to the wrong thing).

That is exactly how CI broke: identical code passed on master and failed minutes later on a
branch, because the shadowing depends on what is installed in the environment rather than on
anything in this repo. An explicit __init__.py wins over any namespace portion and makes the
import deterministic.
"""
