"""Dependency-audit severity gate (Phase 1 GATE-04 / decision D-06).

FraudSafe's supply chain is part of its promise: a scam guardian that ships a
known-vulnerable dependency is a guardian with an open back door. This script is
the CI gate that turns `pip-audit` from a report nobody reads into a build
blocker with teeth — it fails the build on HIGH/CRITICAL CVEs and prints (but
does not block on) LOW/MODERATE advisories so a minor transitive note never
holds up a merge.

**Fail closed is the load-bearing property.** The three *detection* gates run
offline and deterministic; this is the one job that legitimately touches the
network, because a CVE audit inherently must query a vulnerability service
(`pip-audit` + OSV). Network flakiness must never let a real HIGH/CRITICAL CVE
slip through as "unknown, non-blocking" — that is exactly Pitfall 14
(reports-but-doesn't-block) wearing a different hat. So any advisory whose
severity cannot be determined (lookup error, timeout, 404, unparseable payload)
is classified UNKNOWN and treated as **blocking**, forcing human triage.

Only the Python standard library is used for HTTP (`urllib`) so this gate adds
no entry to `requirements.txt` and stays auditable itself.

Run:
  py tests/audit_deps.py                                  # live (CI): pip-audit + OSV
  py tests/audit_deps.py --from-json tests/fixtures/...   # offline, deterministic

Live mode runs `pip-audit` over BOTH dependency tiers — `requirements.txt` (the
runtime tier, audited with full dependency resolution) and `requirements-train.txt`
(the Phase-4 build/train tier, audited with `--no-deps`: the exact `==`-pinned heavy
ML stack, covered against OSV WITHOUT installing torch or dragging its transitive
tree into this gate). It resolves each advisory's severity (via OSV.dev when needed)
and exits non-zero iff any vulnerability is CRITICAL, HIGH, or UNKNOWN. Offline mode
loads a JSON list of `{package, id, severity}` objects and runs only the pure
classify+exit logic — this is the path the fixtures and acceptance tests exercise.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover - non-reconfigurable stream
    pass

# ---- severity model ---------------------------------------------------------

# Only these two tiers are safe to let through. Everything else — CRITICAL,
# HIGH, and the fail-closed UNKNOWN (plus any string we do not recognize) —
# blocks the build. Defining the *allow* set (not the block set) is what makes
# the gate fail closed: an unexpected severity label is treated as dangerous.
NON_BLOCKING: set[str] = {"LOW", "MODERATE"}

# OSV / GitHub advisory tier strings, normalized to our vocabulary.
_TIER_ALIASES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MODERATE",
    "MEDIUM": "MODERATE",
    "LOW": "LOW",
}

OSV_API = "https://api.osv.dev/v1/vulns/{id}"
OSV_TIMEOUT = 5  # seconds; a slow lookup fails closed rather than hanging CI


def normalize_severity(value: object) -> str:
    """Map any severity label to our vocabulary; unknowns collapse to UNKNOWN."""
    if value is None:
        return "UNKNOWN"
    return _TIER_ALIASES.get(str(value).strip().upper(), "UNKNOWN")


def severity_from_cvss(score: float) -> str:
    """CVSS v3 base score → severity tier, per D-06 thresholds."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MODERATE"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def gate_exit_code(vulns: list[dict]) -> int:
    """Pure decision function: 1 if any vuln blocks, else 0.

    Blocking = CRITICAL, HIGH, or UNKNOWN (and, fail-closed, anything not in the
    explicit non-blocking allow set). Kept pure and side-effect-free so it is
    unit-testable offline without touching pip-audit or the network.
    """
    for v in vulns:
        if normalize_severity(v.get("severity")) not in NON_BLOCKING:
            return 1
    return 0


# ---- CVSS v3.x base-score calculator (stdlib only) --------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}


def _roundup(x: float) -> float:
    # CVSS 3.1 rounds up to one decimal place.
    return math.ceil(x * 10) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.x base score from its vector string, or None on parse fail."""
    try:
        parts = dict(
            p.split(":", 1) for p in vector.strip().split("/") if ":" in p
        )
        av = _AV[parts["AV"]]
        ac = _AC[parts["AC"]]
        ui = _UI[parts["UI"]]
        scope_changed = parts["S"].upper() == "C"
        pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
        iss = 1 - (
            (1 - _CIA[parts["C"]]) * (1 - _CIA[parts["I"]]) * (1 - _CIA[parts["A"]])
        )
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        exploitability = 8.22 * av * ac * pr * ui
        raw = (1.08 if scope_changed else 1.0) * (impact + exploitability)
        return _roundup(min(raw, 10.0))
    except (KeyError, ValueError, ZeroDivisionError):
        return None


# ---- OSV severity resolution (network; live mode only) ----------------------


def _osv_lookup(vuln_id: str) -> dict | None:
    """GET the OSV record for an advisory id; None on any error (→ fail closed)."""
    url = OSV_API.format(id=urllib.parse.quote(vuln_id, safe=""))
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=OSV_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, ValueError, OSError):
        return None


def severity_from_osv_record(rec: dict) -> str | None:
    """Extract a severity tier from an OSV vuln record, or None if undeterminable."""
    # 1) Explicit tier string, when OSV/GitHub provides one.
    tier = rec.get("database_specific", {}).get("severity")
    if tier is not None:
        norm = normalize_severity(tier)
        if norm != "UNKNOWN":
            return norm
    # 2) Derive from the CVSS vector(s) in the severity array.
    best: float | None = None
    for entry in rec.get("severity", []) or []:
        raw = entry.get("score")
        if raw is None:
            continue
        try:
            score = float(raw)
        except (TypeError, ValueError):
            score = cvss3_base_score(str(raw))
        if score is not None:
            best = score if best is None else max(best, score)
    if best is not None:
        return severity_from_cvss(best)
    return None


def _severity_for_ids(ids: list[str]) -> str:
    """Resolve severity across an advisory's ids/aliases; UNKNOWN if none resolve."""
    for vuln_id in ids:
        if not vuln_id:
            continue
        rec = _osv_lookup(vuln_id)
        if rec is None:
            continue
        sev = severity_from_osv_record(rec)
        if sev is not None:
            return sev
    return "UNKNOWN"  # fail closed: a real vuln with no determinable severity blocks


def _resolve_pip_audit_cmd() -> list[str] | None:
    """Return an argv prefix that invokes pip-audit, or None if unavailable.

    Prefers the `pip-audit` executable on PATH (how CI runs it — the workflow
    `pip install pip-audit`s it, so this is the path taken there). Falls back to
    `<python> -m pip_audit` when the executable is absent but the module is
    importable — the common local-dev case where the package is installed into
    site-packages but its Scripts/bin dir is not on PATH. Both forms run the
    identical audit; the fallback only removes a PATH-shaped false alarm.

    Returns None only when NEITHER form exists. The caller treats None as
    fail-closed (an UNKNOWN blocking advisory), so this addition never weakens
    the gate — it can only turn a spurious "missing" block into a real audit.
    """
    if shutil.which("pip-audit"):
        return ["pip-audit"]
    if importlib.util.find_spec("pip_audit") is not None:
        return [sys.executable, "-m", "pip_audit"]
    return None


def _audit_file(cmd: list[str], req_file: str, resolve_deps: bool) -> list[dict]:
    """Run pip-audit against ONE requirements file; flatten to {package, id, severity}.

    `resolve_deps=True` audits the file AND its full transitive dependency tree (the
    strong default, used for the runtime tier — no coverage regression from before the
    Phase-4 split). `resolve_deps=False` passes `--no-deps`, auditing ONLY the exact
    `==`-pinned packages the file lists — used for the build/train tier so the gate
    covers those pins against OSV WITHOUT resolving/installing torch's enormous
    transitive (CUDA) tree, and so a transitive UNKNOWN in a build-only dep can never
    block every merge.

    pip-audit exits non-zero when it *finds* a vulnerability, which is expected here —
    we capture stdout regardless and let severity, not pip-audit's exit code, decide
    the gate. Any launch / no-output / parse failure is a fail-closed UNKNOWN row.
    """
    argv = [*cmd, "-r", req_file]
    if not resolve_deps:
        argv.append("--no-deps")
    argv += ["--format", "json"]

    def _explain(p: "subprocess.CompletedProcess[str]") -> None:
        """Print WHY pip-audit gave us nothing usable.

        The gate stays fail-closed either way — this only makes the failure legible.
        Without it the operator sees a bare "no JSON output" and has to re-derive the
        cause by hand every time, which is how a security gate learns to be ignored.
        The common one is environmental rather than a vulnerability: a requirement with
        no wheel for the running interpreter (e.g. the train tier's onnxruntime on a
        newer Python than CI's 3.12) makes resolution fail before any audit happens.
        """
        print(f"       exit={p.returncode}  cmd={' '.join(argv)}")
        detail = ((p.stderr or "").strip() or (p.stdout or "").strip())
        if not detail:
            print("       (pip-audit wrote nothing to stderr either)")
            return
        lines = detail.splitlines()
        for line in lines[-12:]:
            print(f"       | {line}")
        if len(lines) > 12:
            print(f"       | ... {len(lines) - 12} earlier line(s) suppressed")
        print("       If this is a resolver failure on THIS interpreter and not a CVE, verify the")
        print("       runtime tier directly:  py -m pip_audit -r requirements.txt")
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        # Resolver said one form existed but launch still failed (race, or a
        # shim that lies). Stay fail-closed rather than guess.
        print(f"ERROR: pip-audit could not be launched for {req_file} — failing closed.")
        return [{"package": "-", "id": "pip-audit-missing", "severity": "UNKNOWN"}]

    payload = (proc.stdout or "").strip()
    if not payload:
        # No JSON at all is itself undetermined — fail closed.
        print(f"ERROR: pip-audit produced no JSON output for {req_file} — failing closed.")
        _explain(proc)
        return [{"package": "-", "id": "pip-audit-no-output", "severity": "UNKNOWN"}]
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        print(f"ERROR: could not parse pip-audit JSON for {req_file} — failing closed.")
        _explain(proc)
        return [{"package": "-", "id": "pip-audit-parse-error", "severity": "UNKNOWN"}]

    vulns: list[dict] = []
    for dep in data.get("dependencies", []):
        pkg = dep.get("name", "?")
        for v in dep.get("vulns", []) or []:
            vuln_id = v.get("id", "?")
            ids = [vuln_id, *(v.get("aliases", []) or [])]
            vulns.append(
                {"package": pkg, "id": vuln_id, "severity": _severity_for_ids(ids)}
            )
    return vulns


def _run_pip_audit() -> list[dict]:
    """Audit BOTH dependency tiers and return the merged {package, id, severity} rows.

    Runtime tier (`requirements.txt`) is audited WITH full dependency resolution — the
    live /api/analyze path and its transitive deps, exactly as before Phase 4 (no
    coverage regression). Build/train tier (`requirements-train.txt`, Phase 4) is
    audited with `--no-deps`: the exact `==`-pinned heavy ML stack is CVE-covered
    against OSV without installing torch and without dragging its transitive tree into
    this fail-closed merge gate. That stack is installed ONLY by the Plan-03 trainer —
    never by a CI job (every CI job runs `pip install -r requirements.txt`, which does
    NOT pull the train tier), so no gate pays the torch install.
    """
    cmd = _resolve_pip_audit_cmd()
    if cmd is None:
        print(
            "ERROR: pip-audit is not installed (neither the `pip-audit` "
            "executable nor the `pip_audit` module) — cannot audit dependencies."
        )
        print("severity could not be determined — failing closed for triage")
        return [{"package": "-", "id": "pip-audit-missing", "severity": "UNKNOWN"}]
    vulns = _audit_file(cmd, "requirements.txt", resolve_deps=True)
    vulns += _audit_file(cmd, "requirements-train.txt", resolve_deps=False)
    return vulns


# ---- reporting + entry point ------------------------------------------------


def _print_report(vulns: list[dict]) -> None:
    if not vulns:
        print("Dependency audit OK — 0 known vulnerabilities in pinned requirements.")
        return

    print(f"Dependency audit — {len(vulns)} vulnerability record(s):")
    print(f"  {'PACKAGE':<20} {'ADVISORY':<24} SEVERITY")
    print(f"  {'-' * 20} {'-' * 24} {'-' * 8}")
    counts: dict[str, int] = {}
    for v in vulns:
        sev = normalize_severity(v.get("severity"))
        counts[sev] = counts.get(sev, 0) + 1
        pkg = str(v.get("package", "?"))
        vid = str(v.get("id", "?"))
        mark = "BLOCK" if sev not in NON_BLOCKING else "info"
        print(f"  {pkg:<20} {vid:<24} {sev:<8} [{mark}]")
        if sev == "UNKNOWN":
            print(
                f"    ! severity could not be determined for {vid} — "
                "failing closed for triage"
            )

    summary = ", ".join(f"{k}={counts[k]}" for k in sorted(counts))
    print(f"\nSummary by severity: {summary}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail the build on HIGH/CRITICAL CVEs (fail closed on unknowns)."
    )
    parser.add_argument(
        "--from-json",
        metavar="PATH",
        help="Offline mode: classify a JSON list of {package, id, severity} objects "
        "(no network). Used by fixtures and acceptance tests.",
    )
    args = parser.parse_args(argv)

    if args.from_json:
        vulns = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
    else:
        vulns = _run_pip_audit()

    _print_report(vulns)
    code = gate_exit_code(vulns)
    if code == 0:
        print("PASS — no blocking (HIGH/CRITICAL/UNKNOWN) advisories.")
    else:
        print("FAIL — blocking advisory present; build must not merge.")
    return code


if __name__ == "__main__":
    sys.exit(main())
