# Phase 6 — Deferred Items

Out-of-scope discoveries and environmental notes logged during Phase 6 execution. These are NOT bugs in the phase's own work; they are pre-existing/environmental items recorded for honesty and future action.

| Category | Item | Status | Deferred At |
|----------|------|--------|-------------|
| Local audit env | `py tests/audit_deps.py` exits 1 LOCALLY only, on the PRE-EXISTING Phase-4 train-tier pin `onnxruntime-extensions==0.15.2` — no Python-3.14 Windows wheel exists (`pip-audit` -> "No matching distribution found ... from versions: none" -> the gate's fail-closed `pip-audit-no-output` UNKNOWN). The RUNTIME tier (`requirements.txt`, incl. the 06-01 redis/purgatory pins) audits CLEAN: `py -m pip_audit -r requirements.txt` -> "No known vulnerabilities found", EXIT 0. Same lineage as STATE 04-01 and 05-06 (whodap hit it identically). NOT fixable locally (the wheel does not exist for 3.14) and must not be "fixed" by editing the correctly-pinned train tier or the sacred gate. CI Linux 3.12 resolves the train tier and runs the full fail-closed GATE-04 green. | open (environmental — no action needed; CI is authoritative) | 06-01 |
