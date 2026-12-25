# Contributing to medic

The catalog grows one real incident at a time. The most valuable contribution is a disease we have
not seen yet.

## Report a disease (no code needed)

Open an issue with the "New disease" template, or a pull request that adds one row to
[diseases.md](diseases.md). A good row has:

| Field | What to write |
|---|---|
| Organ | One of: CPU, GPU, RAM, PROC, DISK, AUTO, HOOK, APP, BRW, SEC, DATA, SYNC, SHELL, SOFT |
| Disease | A short name a tired person would recognise |
| Symptom | What the human sees, in their words ("fan screams", "login takes two minutes") |
| Your case | Machine type, date, and at least one number (how many, how big, how long) |
| Public case | Issue number or article, with the date. Write "none found" if you looked and found nothing |
| Treatment | What fixed it. Reversible steps first |
| What did not help | Optional, and very welcome |

Rules for a row:

- **Real cases only.** No invented numbers, no links you did not open. If the cause is a guess, say so.
- **No secrets and no personal data.** No hostnames, user names, tokens, or paths with your name in them.
- **Next free number in the organ.** `DISK-17` comes after `DISK-16`. Never renumber existing rows:
  the number is the key that scanners, histories and other people's notes point at.
- Update the counts in the Summary block at the top of the catalog.

## Add a detector

A detector is a function in `scripts/medic_scan.py` that checks one disease and returns a finding
with a number as evidence.

1. The disease must already be in `diseases.md`.
2. The detector must be **read-only**. No deleting, no killing, no writing outside the state folder.
   A pull request that makes the scanner change the machine will be declined.
3. No network calls and no LLM calls.
4. If the check cannot run on a platform, return `SKIP` with the reason. Never guess.
5. Never print a secret. Detectors that look for leaked keys report a count, not the key.
6. Mark the row with 🤖 in `diseases.md`. The catalog test fails when the IDs in the scanner and
   the 🤖 marks in the catalog disagree, in either direction.
7. Add a test for the decision (threshold, edge, empty input). The test must fail when the
   condition is broken on purpose, otherwise it proves nothing.

Run the tests before you push:

```bash
python -m pytest scripts -q
```

`test_hung.py` and `test_wct.py` cover Windows-only tools and skip themselves on macOS and Linux.

## Fix a wrong reference

Public cases were opened and checked on 2026-12-24. Issue trackers move. If a reference is wrong
or dead, open an issue with the row ID and what you found.

## Style

- Plain words. The reader is somebody whose machine is on fire.
- One disease per row, one row per pull request where possible.
- Dates as `YYYY-MM-DD`.

## What we will not merge

- Automatic clean-up, "fix all" buttons, or anything that deletes by age or mask.
- Detectors that need admin rights for the default run.
- Vendor bashing. Every agent in the catalog is one we use every day.
