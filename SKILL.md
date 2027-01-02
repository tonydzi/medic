---
name: medic
description: "Machine medic: checks this computer against a catalog of 109 diseases that AI coding agents cause (CPU/GPU, RAM, orphan processes, hooks, autostart, disk, browser, skill malware, sync) plus repair cases for ordinary software, keeps a medical history and names the treatment. Triggers: /medic, check my machine, what did the AI do to my computer, clean up after agents, a program will not start."
---

# /medic: machine medic

## What it is made of
1. `diseases.md`: the catalog. 109 diseases in 14 organs. The number (`DISK-05`) is the key. Each row
   has a symptom, our own case with a date and a number, a public case, and a treatment.
   🤖 = the scanner detects it, 👁 = manual check.
2. `scripts/medic_scan.py`: checks this machine. Zero LLM calls, read-only. Writes the medical history.
3. `scripts/test_medic_scan.py`: tests for the decisions (thresholds, orphans, relapses, catalog IDs).

The medic diagnoses and names the medicine. It does not apply it.

## How to run
```
python scripts/medic_scan.py              # full check-up, writes history
python scripts/medic_scan.py --only DISK  # one organ, fast
python scripts/medic_scan.py --history    # how often it was sick, relapses
python scripts/medic_scan.py --fleet      # last check-up of every machine (needs MEDIC_FLEET_DIR)
```
Exit code: 0 healthy or WARN, 1 at least one SICK, 4 the medic itself failed.

## Treatment ladder (for every SICK line)
1. Open the disease card in `diseases.md` by its number and read the "Seen on our machines" cell.
2. A relapse in `--history` means the last treatment was incomplete: fix the root cause, not the symptom.
3. Treat reversibly: stop, archive, rename, export the registry key before editing.
4. STOP and ask the machine owner before: irreversible deletion, mass clean-up by mask or age
   (temp folders, old `.bak` files), or any sign of malware (`SEC-02`: disconnect the network, touch nothing).
5. After treatment run `--only <organ>` again and report "was N, now M".
6. A disease that is not in the catalog gets a new row in `diseases.md` (next number in its organ)
   and a detector if code can catch it.

## Fixed a program? Write it down here
Every time you repair any software on the machine:
1. Before the repair: search `diseases.md` for the program name or the symptom. It may be known.
2. After a live check that the fix works: add the case in the same session. Known disease = extend
   its "Seen on our machines" cell; new disease = new number (ordinary software goes to `SOFT`).
3. The row says: machine type and date, the symptom in human words, the cause with evidence,
   what did NOT help, what helped. Unproven cause = say it is a hypothesis.
4. Update the counts in the Summary block. A 🤖 mark is allowed only together with a detector.

For hung windows (Windows, read-only): `python scripts/hung.py` and `python scripts/wct.py <hwnd>`.

## What the medic never does
It does not delete, kill processes or edit configs. It does not call an LLM. It does not print
secrets (`SEC-04` reports a count only).
