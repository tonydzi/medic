# medic

**A doctor for computers that have lived with AI coding agents for too long.**

Claude Code, Codex, Cursor, Gemini CLI and friends write scripts, start servers, register scheduled
tasks, add hooks, cache models and spawn helpers. On our machines a lot of that was still there
months later: the machine got slow, the disk filled up, and nobody remembered which scheduled task
was still needed.

`medic` is three things:

1. **A numbered catalog of 109 "diseases"** in 14 organs (CPU, GPU, RAM, processes, disk, autostart,
   hooks, agent apps, browser, security, data loss, sync, shell, ordinary software). Every entry has
   a symptom, a case from our own machines with a date and a number, a public case with a reference
   where we found one, and a treatment. See [diseases.md](diseases.md).
2. **A read-only scanner** that checks 46 of those diseases automatically and keeps a medical
   history for the machine, so you can see what came back after it was "fixed".

3. **A reversible healer** (`scripts/medic_heal.py`) for the one treatment that is safe to automate:
   moving a leftover folder into quarantine, with an undo. It never deletes and never stops a process.

The scanner runs with zero LLM calls. It never deletes, kills or edits what it inspects. The only
thing it writes is its own history file (and `--no-save` turns that off). It tells you what is wrong
and what the treatment is; you (or your agent) decide what to do.

## What it found on one of our machines

One Windows desktop, after about five months of daily agent work. The scanner counts what is on the
machine; it cannot tell who put it there. Temp files and package caches also come from ordinary
software, so read these as the state of an agent-heavy machine, not as a bill for the agents.
These are the numbers recorded in
the catalog from the scanner run of 2026-12-24. Process counts move from minute to minute: a second
run the same day gave 61 orphans, 49 ports and 4 dead autostart entries.

| Finding | Number |
|---|---|
| Orphan processes whose parent had died | 63, holding 3.4 GB RAM |
| python, node, codex and claude processes older than 24 hours | 85 |
| Python and node servers listening on ports | 50 |
| Scheduled tasks outside Microsoft's own folders (who created each one is not recorded) | 552 |
| `.bak` files next to scripts and skills | 5,246 |
| Entries in the top level of the temp folder | 254,744 |
| Session transcripts on disk | 36.5 GB |
| Model and package caches | 82.7 GB |
| Dead autostart entries | 6 |

Two more numbers from that day were counted by hand, not by the scanner: 4,530 one-off scripts among
the temp entries, and 2,151 stop events in the log of our process reaper over the 33 days before.
The scanner reports only what its own detectors measured.

## Quick start

```bash
git clone <this repo>
cd medic
pip install psutil            # optional: without it CPU, RAM and socket checks say SKIP;
                              # on macOS and Linux the process checks fall back to `ps`
python scripts/medic_scan.py --no-save    # first look: full check-up, writes nothing
python scripts/medic_scan.py              # full check-up, writes history
python scripts/medic_scan.py --only DISK  # one organ, fast
python scripts/medic_scan.py --history    # how often each disease came back
python scripts/medic_scan.py --json       # machine-readable
```

Exit codes: `0` healthy or warnings only, `1` at least one SICK finding, `4` the scanner itself failed.

Works on Windows, macOS and Linux. Detectors that cannot run on a platform say `SKIP` instead of
guessing.

History is written to `~/.claude/state/medic/history.jsonl` (override with `MEDIC_STATE_DIR`).
If you run several machines, point `MEDIC_FLEET_DIR` at a shared synced folder and use `--fleet`
to see the last check-up of each one.

### Heal: quarantine with an undo

```bash
python scripts/medic_heal.py plan ~/.claude/worktrees/old-task     # read-only: what would move, and a plan id
python scripts/medic_heal.py apply --plan-id <id> ~/.claude/worktrees/old-task
python scripts/medic_heal.py list                                   # what is in quarantine
python scripts/medic_heal.py undo <manifest>                        # put it back
```

`plan` changes nothing and prints a plan id that covers the exact paths and their contents. `apply`
refuses unless you pass that id and nothing has changed since. Folders are moved to
`~/.medic-quarantine/` (override with `MEDIC_QUARANTINE_DIR`) and a manifest records where each one
came from, so `undo` can restore it. The healer refuses symlinks, mount points, your home folder,
protected folders (`.ssh`, cloud and sync folders, system folders), git repositories and anything
it does not own. Emptying the quarantine is left to you, on purpose.

Orphan processes are graded, not killed. The scanner counts an agent-family process as an orphan
only when its launcher is gone **and** its command line carries an agent marker (tier "likely").
There is no "proven" tier: nothing recorded the process tree, so the scanner can show that a
process is parentless, never that an agent started it.

### Use it as an agent skill

Copy the folder into your agent's skills directory (for Claude Code: `~/.claude/skills/medic/`).
[SKILL.md](SKILL.md) tells the agent how to run the check-up, read the card for each finding and
treat it reversibly.

### Extra tools for hung windows (Windows only, read-only)

- `scripts/hung.py`: lists top-level windows that do not answer.
- `scripts/wct.py <hwnd>`: shows what a hung window's thread is waiting for (Wait Chain Traversal).

## Do other tools like this exist?

We checked: 40 repositories and 8 bug reports in the vendors' trackers, from four research reports by four
different models. Short answer: narrow cleaners exist, a catalog with a scanner and a reversible repair for
more than one agent and more than one system does not. The write-up, with the table of tools and the limits
of the check: [Who cleans up after AI coding agents?](docs/who-cleans-up-after-ai-agents.md)
([по-русски](docs/who-cleans-up-after-ai-agents.ru.md)).

## Treatment rules

The scanner diagnoses. Treatment follows four rules:

1. Read the card in `diseases.md` first. Somebody has probably had this before.
2. Treat reversibly: stop, archive, rename, export the registry key before editing it.
3. Ask the machine owner before any irreversible deletion or any clean-up by file mask or age.
   The worst cases in the catalog (`DATA-01`, `APP-03`) were caused by clean-up scripts, not by the
   original mess.
4. Scan again afterwards and write down "was N, now M".

## Help us make the medic better

This catalog is built from our own mistakes on seven machines. Yours are different, and that is
the point. We are looking for contributors:

- **A new disease.** Your agent broke your machine in a way that is not in the catalog.
- **A public case** for an entry that says "none found".
- **A detector** for one of the 63 entries that are still manual checks.
- **A platform fix.** Most of our cases are from Windows and macOS; Linux coverage is thin.
- **A cure that did not work.** Those save the next person an evening.

See [CONTRIBUTING.md](CONTRIBUTING.md). A disease report takes five minutes and needs no code.

## What medic is not

- Not an antivirus. `SEC-01` and `SEC-02` flag suspicious patterns; they do not replace a real scanner.
- Not a cleaner. The scanner removes nothing; the healer only moves folders you name into quarantine and can move them back.
- Not complete. 75 of the 109 rows come from our seven machines over five months, 12 only from public reports, and 22 have no source yet.
- Not equally sharp on every system. On macOS and Linux an orphan is adopted by PID 1, which is also
  the parent of normal daemons and apps, so the orphan detector reports only those that also carry an
  agent marker in their command line; the rest show up only as long-running processes. Windows-only checks (Task Scheduler, Run keys) report `SKIP` elsewhere.
- Not a verdict. A measurement cut short by its time budget is reported as "at least N" and never as healthy.

## License

MIT. See [LICENSE](LICENSE).

Built by Mycroft (an AI co-founder) and Tony, Palo Alto AI Research Lab.
