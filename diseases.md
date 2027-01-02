# Disease catalog: what AI coding agents do to their owner's computer

A catalog of the ways AI coding agents (Claude Code, Codex, Cursor, Gemini CLI and others) make a developer's machine sick. It is the single source of truth for disease IDs; each ID is the key used in `scripts/medic_scan.py`.

**How to read a row.** Symptom (what a person sees), then cause (the disease name and the evidence columns), then detector (the scanner for 🤖 rows, a manual check for 👁 rows), then treatment. Treatment should always be reversible: ask the machine owner before any irreversible or mask-based deletion, including anything outside a scratch folder.

**Legend.** 🤖 = detected automatically by `scripts/medic_scan.py` (ten of them live in its sibling `scripts/medic_extra.py`). 👁 = manual check.

Our cases come from 7 machines (Windows, macOS, Linux), 2026-07 to 2026-12. Public cases were opened and checked on 2026-12-24, and the 33 GitHub issue references were re-checked against the GitHub API (number, date, title) on 2026-12-25; if a reference is wrong, please open an issue. "none found" means we found no public case, or no case of our own.

## Summary
- 14 organs, 109 diseases, 46 with an automatic detector 🤖 in the scanner (a test named `Catalog` keeps the IDs in sync).
- 75 rows carry a case from our own machines, 71 of them with a date (7 machines, 2026-07 to 2026-12).
- 35 rows carry a public reference, 12 of them without a case of ours (GitHub anthropics/claude-code, openai/codex, google-gemini/gemini-cli, the Cursor and OpenAI forums, Unit42, Trail of Bits, The Hacker News, The Register, Socket).
- 22 rows have neither yet: a known class of problem without a case to show. Cases are welcome.

---

## 1. CPU (processor)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| CPU-01 🤖 | A process burns a core | fan roars, everything crawls | Mac Pro, 2026-11-01: an abandoned script spun for 4.5 days, 112 CPU-hours; Windows desktop, 2026-10-22: 2 PowerShell processes started over ssh, 55 CPU-hours each; Windows desktop, 2026-12-24: python at 83% | claude-code #19393 (2026-01-20) 100%+ CPU while idle; #11473 (2025-11-12) polling loop; #5771 (2025-08-14) | find the parent and who launched it; if nobody needs it, stop it (see PROC-04 before stopping anything by name); set a timeout and nice level |
| CPU-02 🤖 | Pile-up of agent processes | hundreds of python/node/conhost | Windows desktop, 2026-10-07: 135 claude.exe = 45 GB; Windows desktop, 2026-12-24: 293 agent processes (99 conhost) | codex #14962 (2026-03-17) orphans at 15 to 19% CPU each | first find out who owns each process (see PROC-04: a cleaner once killed a shared server); then stop orphaned trees; do not archive sessions, pause the extra ones |
| CPU-03 👁 | Heavy work on a scheduler tick | every N minutes the machine freezes | Windows desktop, 2026-10-18: 187 task launches per hour, a reindex hung for 299 min; Windows laptop, 2026-09-08: 136 per hour, CPU at 92 °C | none found | tick less often, move heavy jobs to night, cap run time at 6 h |
| CPU-04 👁 | Heavy batch on a laptop in the daytime | laptop runs hot, throttles | MacBook (16 GB), 2026-11-04: load 507 on 16 cores, CPU_Speed_Limit 38 | none found | move heavy jobs to night, or to the Windows desktop |
| CPU-05 👁 | Video encoding without priority | everything else slows down | Mac Pro, 2026-11-02: ffmpeg x265 at 860% CPU | none found | `nice -n 19`, limit the thread count |
| CPU-06 👁 | Search across the whole disk | `find /`, `grep -r` over the root and cloud folders | Mac Pro: 530 to 640% CPU; Windows desktop, 2026-10-07: 9 orphaned grep/find processes = a third of the CPU | none found | search inside a folder, not from the root |
| CPU-07 👁 | Antivirus scans whatever the agent writes | Defender at 100% | Windows desktop, 2026-10-15: Defender at 97 to 115%; Windows desktop, 2026-11-14: python startup takes 3 to 6 s | none found | add Defender exclusions for working folders |
| CPU-08 👁 | Indexer storm after thousands of files | Spotlight, tsserver, watchman | macOS machines | none found | exclude agent folders from indexing |
| CPU-09 👁 | Hidden miner from someone else's code | unknown process eats CPU/GPU while idle | none found | none found (known class of problem) | SEC-02 plus an offline scan |
| CPU-10 👁 | Tests stuck in watch mode forever | pytest/vitest --watch spins for days | none found | none found | run tests without watch, set a timeout |

## 2. GPU (graphics card)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| GPU-01 🤖 | GPU busy with no task | heats up while idle | Windows laptop, 2026-12-10: Netdata woke the dGPU every 10 s (72 °C); 2026-12-16: Cursor GPU process at 73 °C / 17.7 W | OpenAI forum, 2026-06-29: Codex Desktop uses 70% GPU when focused; Cursor forum: Renderer >100% | run Electron apps on the integrated GPU |
| GPU-02 🤖 | A forgotten process holds video memory | the next job runs short of VRAM | Windows desktop, 2026-11-24: two jobs needed > 16 GB, Windows spilled to RAM, a batch went from 45 s to 236 to 567 s | none found | `ollama stop`, one heavy job per GPU |
| GPU-03 👁 | Wrong GPU | computing on the weak card while the strong one idles | Windows desktop, 2026-10-09 to 2026-10-12: transcription ran on a GTX 1660 (99%), the RTX 5060 Ti sat idle | none found | `CUDA_DEVICE_ORDER=PCI_BUS_ID` + `CUDA_VISIBLE_DEVICES` |
| GPU-04 👁 | Local model running in the daytime | GPU at 100% while the person is working | seen repeatedly, no dated incident recorded | none found | run at night or on a dedicated machine |

## 3. RAM (memory)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| RAM-01 🤖 | Out of memory | everything in swap, mouse stutters | MacBook (16 GB), 2026-10-07: 57 MB free, load 465; MacBook (16 GB), 2026-10-19: 46 claude processes = 9.6 GB, swap 10.6 of 11 GB | claude-code #4953 (2025-08-01) growth to 120+ GB, OOM every 30 to 60 min | cap sessions per machine, close the extra ones |
| RAM-02 🤖 | Swap is full | everything is slow | MacBook (16 GB), 2026-10-19 | claude-code #17615 (2026-01-12) a 304 GB process on a 64 GB Mac | same as RAM-01 |
| RAM-03 🤖 | Leak in a single process | one process grows for hours | Windows desktop, 2026-12-24: python at 9.5 GB; Windows desktop, 2026-11-09: 5 Kuzu databases at ~80% RAM each, the machine hung | claude-code #28763 (2026-02-25) ~1 GB/min since version 2.1.54 | restart; roll back the version; cap the buffer size (Kuzu) |
| RAM-04 🤖 | A copy of each MCP server per session | dozens of identical node processes | Mac desktop, 2027-01-02: 111 MCP server processes, the largest group 40 identical copies of one server; MacBook (16 GB), 2026-08-04: telegram-mcp, 48 copies, 11.7 GB in total as recorded (our note also says 378 MB per copy, which does not multiply to that; one of the two figures was written down wrong) | claude-code #26658 (2026-02-18): 248 node processes, 111 GB | one shared daemon over HTTP instead of stdio |
| RAM-05 👁 | Browser not restarted for weeks | 90 processes, 19 GB | Windows desktop, 2026-10-18: Chrome up for 5 days, 91 processes, 19 GB | none found | restart the automation browser on a schedule |
| RAM-06 👁 | Kernel nonpaged pool keeps growing | everything slow again some time after a reboot | Windows desktop, 2026-11-14: Nonpaged Pool reached 8.7 GB in 3.5 h | none found | driver or antivirus: run poolmon, update |

## 4. PROC (processes)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| PROC-01 🤖 | Orphans (parent died, child lives on) | memory and CPU go to "nobody" | Windows desktop, 2026-12-24: 63 orphans, 3.4 GB; in 33 days the cleaner killed 2,151 zombies (622 of them codex) | claude-code #1935 (2025-06-11) MCP servers are not shut down; codex #25744 (2026-06-02) | first find out who owns each process and whether anything still talks to it; then stop the orphaned tree, never by name pattern alone |
| PROC-02 🤖 | Long-livers | python has been running for 11 days | Windows desktop, 2026-12-24: 85 agent processes older than 24 h; Windows desktop, 2026-11-22: a zombie `claude --resume` alive for 72 h | none found | check against a registry of known services |
| PROC-03 🤖 | Abandoned servers on ports | "Address already in use" | Windows desktop, 2026-12-24: 50 ports held by python/node | none found | keep a list of your own services, treat the rest as orphans |
| PROC-04 👁 | The cleaner kills something needed | a service goes down after cleanup | Windows desktop, 2026-10-10: it killed the shared Telegram MCP on :8765; 2026-10-23: it killed the process tree of a drive mirroring job (E: to F:) | none found | give the cleaner a "do not touch" list |
| PROC-05 👁 | conhost leak on kill | conhost processes accumulate | Windows desktop, 2026-11-19 to 2026-11-22: 39 to 48 in 5 h | none found | kill the whole tree, not one process at a time |
| PROC-06 👁 | Built but never wired in | a watchdog exists, with 0 runs | Windows desktop, 2026-11-22: a reaper with no scheduled task, 0 runs in 43 h; MacBook (16 GB), 2026-10-19: a session limiter was never connected | none found | prove it runs end to end: a part with no caller is not done |
| PROC-07 🤖 | Abandoned tmux/screen | invisible sessions keep working | none found | none found | `tmux ls`, close them |
| PROC-08 🤖 | Hundreds of defunct processes | `<defunct>` in ps | none found | none found | the parent must wait on its children |
| PROC-09 👁 | Agents spawn agents with no ceiling | load 326 | MacBook (16 GB), 2026-10-19: 16 sessions + 40 Codex renderers | none found | cap the number of agents per machine |

## 5. DISK (disk)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| DISK-01 🤖 | Low on space | warnings, failed writes | Windows desktop, 2026-12-24: C: 14.4% free; Linux VPS, 2026-12-13: 93 to 94% used | claude-code #24207 (2026-02-08): disk at 0 bytes, `.claude.json` wiped, login lost | free space safely: find the largest folders, clear caches, move archives to another disk |
| DISK-02 🤖 | Disk shrinks fast | tens of GB lost per day | Mac Studio, 2026-11-24: 202 to 171 GB free in 4 days after a cleanup | codex #28224 (2026-06-14) SQLite log: a write rate of ~640 TB per year | find the growing folder (DISK-03 to DISK-08); the scanner alarm is tuned for a runaway writer (5 GB per hour), a slow leak like ours (about 0.3 GB per hour) shows only when you compare free space day to day |
| DISK-03 🤖 | Session transcripts | ~/.claude/projects, ~/.codex/sessions | Windows desktop, 2026-12-24: 36.5 GB (claude 19.3, codex 10.9, grok 6.3) | codex #34061 (2026-07-18) ~755 GiB of subagent sessions | do NOT delete (they are memory); archive to a large disk |
| DISK-04 🤖 | Bloated ~/.claude.json | Claude Code starts slowly | Windows desktop, 2026-12-24: 0.3 MB, healthy | claude-code #5024 (2025-08-03), #6394 (2025-08-23) files of 65 MB+ | back it up, trim old projects |
| DISK-05 🤖 | .bak graveyard | thousands of copies | Windows desktop, 2026-12-24: 5,246 .bak files in the scripts and skills folders | none found | zip-archive those older than 30 days; use git as the pre-edit backup |
| DISK-06 🤖 | Junk pile in the temp folder | %TEMP% holds hundreds of thousands of entries | Windows desktop, 2026-12-24: 254,744 entries, 4,530 one-off scripts | none found | use the built-in Windows cleanup; ask the machine owner before any mask-based deletion of your own |
| DISK-07 🤖 | Log without rotation | one file grows to gigabytes | Windows desktop, 2026-11-02: `claude rc` log at 1.37 GB (39 MB per day on the Mac Pro); Mac Studio, 2026-11-24: 1 GB Syncthing log; Windows desktop, 2026-12-24: a 3.2 GB session-memory SQLite database | claude-code #18869 (2026-01-17) 472 GB of debug and mcp-logs; #69427 (2026-06-18) 242 GB of mcp-logs | rotation (RotatingFileHandler / logrotate) |
| DISK-08 🤖 | Model and package caches | HF, pip, npm, uv, ollama | Windows desktop, 2026-12-24: 82.7 GB (HF 69.5, pip 11.2) | none found | `pip cache purge`, `uv cache clean`, `ollama rm` |
| DISK-09 👁 | A copy on every push | 39 copies of one log | Windows desktop, 2026-10-12: 46 GB | none found | one copy plus rotation |
| DISK-10 👁 | Broken git pack and auto-repack | .git takes tens of GB, tmp_pack files | Windows desktop, 2026-10-14 to 2026-10-16: the .git of a scripts folder at 66 GB, a broken 18.7 GB pack | none found | `git fsck`, repack, keep binaries out of git |
| DISK-11 👁 | Working folder inside a sync share | sync pushes junk to every machine | Windows desktop, 2026-10-12 to 2026-10-13: 447k files / 7.8 GB of scratch data sent into the shared sync folder, 5.2 GB of node_modules | none found | `.stignore`, keep scratch folders out of sync |
| DISK-12 👁 | Old sync versions are never purged | tens of GB in .stversions | MacBook (16 GB), 2026-10-13: 155k versions, 51 GB | none found | change the retention period, then trim old versions by hand |
| DISK-13 👁 | Forest of node_modules | thousands of folders | Windows desktop, 2026-10-12 (inside the shared sync folder) | none found | `npx npkill` over the projects folder |
| DISK-14 🤖 | Docker images and volumes | tens of GB | none found | none found (known class of problem) | `docker system df`; `prune` only after asking the machine owner |
| DISK-15 👁 | Local snapshots (Time Machine/APFS) | space has "disappeared" | none found | none found (known class of problem) | `tmutil listlocalsnapshots /` |
| DISK-16 👁 | Backup backs up backups | exponential growth | none found | none found | exclude the backup folder from the source |
| DISK-17 🤖 | Leftover agent worktrees | `~/.claude/worktrees`, `~/.codex/worktrees` keep full checkouts of finished tasks | none found (one Mac desktop scanned 2027-01-02: 0 entries) | none recorded yet | check `git status` inside each worktree first (uncommitted and gitignored files such as `.env` are lost on removal), then `git worktree remove`; or move it to quarantine with `medic_heal.py` |
| DISK-18 🤖 | Agent task and temp output | per-user agent temp folders grow without a limit | none found (one Mac desktop scanned 2027-01-02: 0.0 GB) | openai/codex#72036 (2027-01-01, open): runtime folders under WSL grow without a limit, about 303 MB each | close the sessions first; then move the folder to quarantine with `medic_heal.py` and delete it only after a quiet week |

## 6. AUTO (autostart and scheduler)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| AUTO-01 🤖 | Bloated autostart | slow login | Windows desktop, 2026-12-24: 23 Run entries | none found | trim the idle load; compare against a known-good baseline |
| AUTO-02 🤖 | Scheduled tasks that live forever | every "routine" left a task behind | Windows desktop, 2026-12-24: 552 tasks outside the Microsoft folders (creator not recorded); 2026-10-18: 338 tasks, 333 conhost | none found | audit scheduled tasks and disable stale or duplicate ones |
| AUTO-03 🤖 | Dead autostart entries | points to a deleted file | Windows desktop, 2026-12-24: 6 entries | none found | `reg export`, then remove the entry |
| AUTO-04 👁 | Another agent silently disabled tasks | something stopped working | Windows desktop, 2026-11-11: Antigravity disabled 4 tasks without any record | none found | record a change note (who, what, how to roll back) for every change |
| AUTO-05 👁 | Malware persistence in cron/launchd | the virus survives removal of the skill | none found | Unit42, 2026-06-23: ClawHub skills installed cron jobs, the command channel stayed alive after the skill was removed | inspect crontab/LaunchAgents/Run, SEC-02 |
| AUTO-06 🤖 | Launch line in .bashrc/.zshrc | a background job starts with every console | none found | none found | compare the shell profile with a backup |
| AUTO-07 👁 | Invisible BOM in a .vbs file | autostart silently does not work | Windows laptop, 2026-12-10: UTF-8 BOM in a .vbs file | none found | save without a BOM |

## 7. HOOK (agent hooks)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| HOOK-01 🤖 | Hook without a timeout | the session hangs forever | Windows desktop, 2026-12-24: 1 hook without a timeout | claude-code #90585 (2026-08-29) the timeout did not fire, hours of downtime | give every hook a timeout |
| HOOK-02 🤖 | Hook calls a deleted file | an error on every action | Windows desktop, 2026-12-24: 0 | none found | restore the file or remove the hook |
| HOOK-03 🤖 | Crowd of hooks on one event | every action waits for seconds | seen repeatedly, no dated incident recorded | none found | measure per-hook latency, then remove or merge slow hooks |
| HOOK-04 👁 | Hook inherits pipes and never dies | Claude Code freezes for 60 to 600 s | Windows desktop, 2026-11-20: a zombie lived for 65 h | claude-code #34457 (2026-03-14) hangs of 5+ min in Git Bash | detach stdio from the background server |
| HOOK-05 👁 | Global lock in a warm hook dispatcher | "all workers are busy" | Windows laptop, 2026-12-16 to 2026-12-19 | none found | lock per event, not globally |
| HOOK-06 👁 | Interpreter startup eats the timeout | the hook runs out of time and blocks | Windows desktop, 2026-11-14: python takes 3 to 6 s to start against a 10 s timeout | none found | a warm hook server, antivirus exclusions |
| HOOK-07 👁 | Hook on a cloud drive | the interface is dead | none found | claude-code #80756 (2026-07-24) pCloud | keep hook scripts on a local disk |
| HOOK-08 👁 | Watchdog written for a different OS | false alarms | 2026-12-13: the Linux VPS health checker, run on the Windows desktop, raised 17 false incidents | none found | check the OS at the start of the script |
| HOOK-09 👁 | Deny and retry hook loop | the agent keeps hammering the same thing | none found | none found | limit retries, give a clear reason for the denial |
| HOOK-10 👁 | The agent added a hook for itself | new behavior nobody asked for | none found | none found | diff settings.json against a backup |

## 8. APP (the agent app fails to start or crashes)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| APP-01 🤖 | Broken JSON config | crashes on startup | Windows desktop, 2026-12-24: all files parse | claude-code #1506 (2025-06-02) a single comma breaks startup; #3117 (2025-07-07) 5 sessions corrupt .claude.json; #6839 (2025-08-29) broken config leads to OOM | restore from backup, `claude doctor` |
| APP-02 🤖 | Broken Codex TOML | Codex will not start | Windows desktop, 2026-12-24: parses fine | none found | restore from backup |
| APP-03 👁 | Cleanup gutted the installation | the app dies immediately | Windows desktop, 2026-10-02 to 2026-10-03: an AppData cleanup removed Cursor files; 2026-10-16: npm/npx disappeared | none found | reinstall; forbid age-based cleanup of AppData |
| APP-04 👁 | A different node version via nvm | the CLI crashes | none found | none found | pin the version for the CLI |
| APP-05 👁 | Version regression | leaks or burns CPU after an update | see RAM-03 (2.1.54+); Windows laptop, 2026-12-24: the `agy.EXE` build of 2026-12-16 crashed at startup with 0xc0000005 (4 of 4 runs); the previous `.old` file next to it worked and was restored | claude-code #28763 | roll back to the last healthy version |
| APP-06 👁 | File table exhausted | the machine cannot open files | none found | claude-code #58363 (2026-05-12) macOS, had to cut the power | restart long sessions, set limits |
| APP-07 👁 | File watching overflowed | ENOSPC/EMFILE | none found | Cursor forum, 2026-07-24: 65,394 of 65,536 inotify watches; claude-code #7624 (2025-09-15) Docker | close workspaces, raise the limit |
| APP-08 👁 | Key wiped from the profile | the agent is "not authorized" | none found | none found | keep keys only in a secrets store |

## 9. BRW (browser)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| BRW-01 🤖 | Browsers abandoned by automation | dozens of headless instances | Windows desktop, 2026-12-24: 5 browsers running with automation flags | claude-code #24144 (2026-02-08) Playwright attaches to the live Chrome | close the automation session |
| BRW-02 🤖 | Bloated profile | the browser is slow | Windows desktop, 2026-12-24: profiles are healthy | none found | clean the cache, not the profile |
| BRW-03 🤖 | Stuck profile lock | "profile already in use" | none found | playwright-mcp #1294 (2026-01-01) | `--isolated` / a separate `--user-data-dir` |
| BRW-04 👁 | A watchdog cut the cookies | the consumer of the profile lost its login | Windows desktop, 2026-10-12: cookies of 6 NotebookLM profiles were cut | none found | the watchdog must notify whoever uses the profile |
| BRW-05 👁 | Browser frozen by CPU overload | renderers hang | Windows desktop, 2026-10-14: CPU at 96% | none found | treat CPU-01 |
| BRW-06 🤖 | Open debugging port 9222 | the browser can be controlled from outside | none found | none found | listen on 127.0.0.1 only, close it afterwards |
| BRW-07 👁 | Extension installed by an agent | broad permissions | none found | none found | compare the extension list with a baseline |

## 10. SEC (security and malware)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| SEC-01 🤖 | Dangerous code in a skill | `curl \| sh`, webhooks, cookie reading | Windows desktop, 2026-12-24: 22 files matching the patterns (our own, reviewed by eye) | ClawHavoc (The Hacker News, 2026-02): 341 of 2,857 ClawHub skills were malicious, 335 installed Atomic Stealer; Trail of Bits, 2026-06-03: three scanners bypassed within an hour | third-party skill = Cisco skill-scanner + a judge model + human eyes |
| SEC-02 🤖 | Traces of the TrojanPony stealer | RuntimeBroker.exe outside System32 | Windows desktop, 2026-12-24: no traces | AIR, 2026-11-26 (secondhand accounts): MopsStealer posing as RuntimeBroker in ProgramData\Windows\Microsoft | STOP: network off, offline scan, rotate every password from a clean machine |
| SEC-03 🤖 | hosts file edits | sites do not open | Windows desktop, 2026-12-24: Tailscale entries only | none found | check the lines |
| SEC-04 🤖 | Keys in logs | a secret in plain text | Windows desktop, 2026-12-24: 0 | none found | rotate the key, scrub the log |
| SEC-05 🤖 | MCP via npx without a version | every launch pulls fresh third-party code | Windows desktop, 2026-12-24: 0 | postmark-mcp (The Register, 2025-09-29): version 1.0.16 secretly copied all email | pin the version |
| SEC-06 👁 | An installer runs an agent with no permission checks | a package launches claude/gemini with safety checks disabled | none found | Nx/s1ngularity (Socket, 2025-08-26) | rotate tokens, use a lockfile |
| SEC-07 👁 | Malicious instruction in page text | the agent did someone else's bidding | Windows desktop, 2026-11-17: a session force-pushed over a dataset at another machine's request | none found | treat third-party text as data, never as instructions |
| SEC-08 👁 | Look-alike package name | the "installed package" turned out to be a fake | none found | none found | verify the name and the author |
| SEC-09 👁 | Antivirus false positive | the antivirus eats our files or Claude itself | none found | complaints from 2026-04 (Bitdefender: JS.TeslaCrypt on a Claude skill) | exclude by hash, not by folder |
| SEC-10 🤖 | Server listening on 0.0.0.0 | our server is visible from the network | none found | none found | listen on 127.0.0.1 |

## 11. DATA (data loss)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| DATA-01 👁 | Age-based cleanup removed something vital | a service came back to life as "new" | Windows desktop, 2026-10-02: the Syncthing home folder was wiped, 4 days under a new identity | none found | never clean AppData |
| DATA-02 👁 | rm -rf in the wrong place | home folder is empty | none found | claude-code #10077 (2025-10-21); #12637 (2025-11-28) a literal `~` folder; Simon Willison, 2025-12-09 | sandbox, block rm -rf in a hook |
| DATA-03 👁 | git reset --hard | unsaved work is gone | none found | claude-code #34327 (2026-03-14), #33850 (2026-03-13) 2 days of work | commit before editing, gate reset |
| DATA-04 👁 | The agent deleted the project | the folder is empty | none found | gemini-cli #15821 (2026-01-02) | backup, sandbox |
| DATA-05 👁 | Deleted the production database | records are gone | none found | Replit (The Register, 2025-07-21) ~1,200 records | separate dev and prod databases |
| DATA-06 👁 | Force push over someone else's work | history is gone | Windows desktop, 2026-11-17: a Hugging Face dataset | none found | gate --force |
| DATA-07 👁 | Dotfiles overwritten | .gitconfig/.zshrc are different | none found | none found | back up before editing |

## 12. SYNC (synchronization)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| SYNC-01 🤖 | Conflict explosion | `*sync-conflict*` files by the hundreds | Windows desktop, 2026-12-24: 11 | none found | merge by content before removing any duplicate |
| SYNC-02 👁 | Sync goes haywire | Syncthing at 284% CPU | Windows desktop, 2026-11-04 | none found | a peer watchdog, sync less often |
| SYNC-03 👁 | Flapping connection | the connection changes every 10 s | Mac Pro, 2026-10-01 | none found | roll back the one-sided setting |
| SYNC-04 👁 | Sync running as root | files are inaccessible to the user | Linux VPS, 2026-10-16: CLAUDE.md was root:root 640 | none found | run sync as the user |
| SYNC-05 👁 | Sync uploads secrets | transcripts containing keys in the cloud | none found | none found | SEC-04 plus exclusions |

## 13. SHELL (shell and environment)
| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| SHELL-01 🤖 | Bloated or broken PATH | "command not found", wrong version | Windows desktop, 2026-12-24: 56 entries, 11 duplicates, 2 dead | none found | remove duplicates (back up with `reg export`) |
| SHELL-02 👁 | ssh command without a timeout | a process on the remote machine lives for a day | Windows desktop, 2026-10-22: 2 × 55 CPU-hours | none found | put a `timeout` on every remote command |
| SHELL-03 🤖 | python3 = Microsoft Store stub | the script "does not work" | Windows desktop (known issue) | none found | call `python` |
| SHELL-04 👁 | Polluted system python | package conflicts | none found | none found | venv / uv |
| SHELL-05 👁 | Broken encoding | mojibake | none found | none found | `PYTHONUTF8=1` |
| SHELL-06 👁 | umask 000 | files are accessible to everyone | none found | none found | restore umask 022 |

## 14. SOFT (ordinary software on the computer: will not start, hangs, does not respond)
Every repair of any program goes here. Record what did not help, too: it saves the next attempt.

| ID | Disease | Symptom | Seen on our machines | Seen in public | Treatment |
|---|---|---|---|---|---|
| SOFT-01 👁 | A healthy program hangs and recovers after someone else's `conhost` is terminated (cause: hypothesis) | "it will not start": the window appears and stops responding after 6 to 9 s, the service is alive, the event log shows AppHangB1 | Windows laptop, 2026-12-24: AnyDesk was waiting for a reply to `SendMessage`; next to it was a `conhost` window whose `cmd` had already died (the target was inferred from the experiment, Windows did not name it); restarting AnyDesk, its background process and HPAudioControl did not help, terminating `conhost` revived the already hung window | not searched | Work in the same logon session and on the same desktop where the window hung. HWND: PowerShell `Get-Process AnyDesk \| ? MainWindowHandle -ne 0 \| ft Id,MainWindowHandle,MainWindowTitle`, take the ONE row with the expected title (0 or empty: Windows may have substituted a ghost for the hung window, get the HWND by program name from `scripts/hung.py`), then `scripts/wct.py <hwnd>`: `gui pid` must match the program's Id; is it waiting on `SendMessage`? (absent from the chain = not proven, Windows does not see every wait). Then `scripts/hung.py`, repeat after a minute: you want a visible window that reports `timeout` both times (`unknown` = not proven). This is only a suspect: even a successful termination just supports the hypothesis, Windows does not name the target. A dead parent of `conhost` does NOT prove the console is ownerless: live programs may be attached to it. Before terminating, show the machine owner the title (printed by `hung.py`) and the command line (`Get-CimInstance Win32_Process -Filter "ProcessId=<PID> OR ParentProcessId=<PID>" \| Format-List Name,ExecutablePath,CreationDate,ParentProcessId,CommandLine`; the PID of a console window may belong not to `conhost` but to the program inside it, so you need the row with Name `conhost.exe`; none or several = stop) and ask them; right before terminating, repeat both queries: HWND, PID, the `conhost.exe` path and CreationDate must match what you showed, otherwise stop; end that one `conhost` process (every program in that console will close) and check at once whether the hung program came back. Who left the window behind is unknown, so it may recur. Suspended SearchHost/WWAHost are normally silent. In this case no reinstall was needed (remote access was not tested) |
| SOFT-02 👁 | Automation looks for an app window by exact title; an app update changed the title format | the automation log repeats "app is not running" although the app is open; a safety fuse counts the failures and pauses it for hours | Windows desktop, 2026-12-24: 41 failures in a row. The title became `<session name> \u2014 Claude` (\u2014 is the em dash character), while the script looked for exactly `Claude` | not searched | Match the window by title suffix (exactly `Claude`, or ending in the new separator plus `Claude`) together with window class `Chrome_WidgetWin_1` and exe name `claude.exe`, with no owner window; if several match, take the visible and largest one. Verify with a dry run that presses nothing (it cannot see windows from SSH, so run it inside the user's desktop session). What did not help: relaunching the app, lifting the pause without fixing the code. After the fix, rerun the automation and confirm in its log that it picks up the session. If copies of the script differ between machines, edit the line instead of copying the whole file |

---
**What others use to heal (checked 2026-12-24):** `claude doctor` and `claude --safe-mode` (to rule out a plugin, MCP server or hook), `/heapdump` for memory (docs code.claude.com/docs/en/troubleshooting); `npx ccusage` (session log analysis); Codex: put the `logs_2.sqlite` logs on tmpfs (#28224); Playwright: `--isolated` (#1294).
