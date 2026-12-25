# For AI agents reading this repo

- What this is: a numbered catalog of problems AI coding agents cause on a developer machine
  (`diseases.md`) and a read-only scanner for 36 of them (`scripts/medic_scan.py`).
- Safe first command: `python scripts/medic_scan.py --no-save` (reads only, writes nothing).
- Machine-readable output: add `--json`. Exit codes: 0 healthy or warnings, 1 sick, 4 scanner failed.
- The disease ID (for example `DISK-05`) is a stable key. Never renumber rows.
- Do not delete, kill or edit anything on the strength of a finding without asking the machine
  owner. Treat reversibly. The worst cases in the catalog were caused by clean-up scripts.
- To contribute a case or a detector, follow `CONTRIBUTING.md`.
- Tests: `python -m pytest scripts -q`.
