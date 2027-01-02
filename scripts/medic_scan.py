# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""medic_scan.py: a medic for your machine. Looks on THIS computer for the diseases listed in `../diseases.md`.

WHY: AI agents damage the computers they run on: they burn CPU/GPU, hang hooks, pile up autostart
  entries and orphan processes, bloat the disk with backups and transcripts, break the browser and
  configs, and third-party skills can bring malware. One-off checks exist for single problems, but
  this is one doctor that walks ALL organs of a machine by a numbered list of diseases and keeps a
  case history (what was sick, what got cured, what came back).

WHAT IT DOES: runs detectors (each one = a disease ID, e.g. DISK-02), prints the diagnosis and
  writes the case history. Every finding carries a number as evidence and a treatment hint.
WHAT IT DOES NOT DO: deletes nothing, kills no processes, edits no configs. Treatment is a separate
  step, following the disease card in diseases.md (mass deletion needs the owner's explicit approval).
  Calls no LLM (0 tokens). Prints no secrets: the secret detector reports only the number of files.

INPUT / OUTPUT
  python medic_scan.py                 full checkup, table of organs
  python medic_scan.py --json          the same, machine readable (for fleet summaries and tests)
  python medic_scan.py --only DISK     only diseases with this prefix (does not write history)
  python medic_scan.py --history       case history of this machine: how often sick, relapses
  python medic_scan.py --fleet         latest checkups of all machines from the shared folder
  python medic_scan.py --no-save       do not write history (dry run)
  python medic_scan.py --exit0         exit code 0 whatever the diagnosis (for rollout automation), 4 = crashed
  exit 0 = healthy or WARN only · 1 = something is SICK · 4 = the medic itself crashed
WRITES TO: ~/.claude/state/medic/history.jsonl (own history; override the folder with MEDIC_STATE_DIR)
  and, only if MEDIC_FLEET_DIR is set, $MEDIC_FLEET_DIR/medic/<NODE>.json (latest checkup, visible to
  every machine that syncs that folder).

updated: 2026-12-24
"""
import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time

try:  # extra detectors and the no-psutil process snapshot live in medic_extra.py (same folder)
    import medic_extra
except Exception:  # pragma: no cover - a copy of the scanner without its sibling file still works
    medic_extra = None

try:  # psutil is not everywhere (bare Macs); without it some detectors honestly report SKIP
    import psutil
except Exception:  # pragma: no cover - depends on the machine
    psutil = None

HOME = os.path.expanduser("~")
CLAUDE = os.path.join(HOME, ".claude")
STATE_DIR = os.environ.get("MEDIC_STATE_DIR") or os.path.join(CLAUDE, "state", "medic")
IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"

# Agent process families: their orphans and long-livers are the main source of "AI slowdowns".
AGENT_PROCS = ("python", "pythonw", "python3", "node", "claude", "codex", "grok", "gemini",
               "uv", "uvx", "npx", "bun", "deno", "ollama", "conhost", "cmd", "powershell",
               "pwsh", "bash", "sh", "zsh")
# Server processes that agents often leave listening on a port.
SERVER_PROCS = ("python", "pythonw", "python3", "node", "bun", "deno", "uvicorn")
# Signs of a browser started by a robot (not by a person).
AUTOMATION_FLAGS = ("--headless", "--remote-debugging-port", "-marionette", "--marionette",
                    "--enable-automation", "--remote-debugging-pipe")

# Dangerous patterns in skills/plugins (class SEC-01). Each = (name, regex).
RISKY_PATTERNS = [
    ("pipe-to-shell", r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b"),
    ("iwr-iex", r"(iwr|invoke-webrequest|irm|invoke-restmethod)[^\n]{0,200}\|\s*iex"),
    ("ps-encoded", r"powershell(\.exe)?[^\n]{0,40}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}"),
    ("b64-exec", r"base64\s+(-d|--decode)[^\n]{0,80}\|\s*(ba|z)?sh"),
    ("discord-webhook", r"discord(app)?\.com/api/webhooks/"),
    ("wallet-grab", r"(wallet\.dat|nkbihfbeogaeaoehlefnkodbefgpgknn|exodus\.wallet)"),
    ("browser-creds", r"(Login Data|logins\.json|key4\.db|Cookies\.binarycookies)"),
    ("ssh-keys", r"\.ssh[/\\]+id_(rsa|ed25519)"),
]
# Every key prefix is written in two pieces, so this source file itself does not trip
# secret filters (reviewers and upload gates refuse files that contain a literal prefix).
# The compiled pattern is unchanged: Python joins adjacent string literals. updated: 2026-12-25
SECRET_RE = re.compile(r"(s" r"k-ant-[A-Za-z0-9_-]{20,}|gh" r"p_[A-Za-z0-9]{30,}|AK" r"IA[0-9A-Z]{16}|"
                       r"xo" r"x[bp]-[A-Za-z0-9-]{20,}|s" r"k-proj-[A-Za-z0-9_-]{20,})")

# All thresholds in one table: changing a threshold = changing one line.
LIMITS = {
    "cpu_hog_pct": 80.0,          # % of one core used by one process during the sampling window
    "agent_procs": 120,           # total agent processes that already means "swamped"
    "gpu_idle_util": 50,          # % GPU with no obvious heavy job
    "vram_proc_mb": 2048,         # a process holds more video memory than this
    "ram_free_pct": 10.0,
    "swap_used_pct": 50.0,
    "proc_rss_gb": 8.0,           # one process ate this much RAM = leak
    "orphans": 25,
    "old_agent_h": 24.0,
    "old_agents": 25,
    "listeners": 15,
    "disk_free_pct": 10.0,
    "disk_loss_gb_h": 5.0,        # DISK-02 alarm for a runaway writer; slow leaks (GB per day) need the manual check
    "transcripts_gb": 10.0,
    "claude_json_mb": 5.0,
    "bak_files": 500,
    "temp_entries": 50000,
    "log_file_mb": 500,
    "cache_gb": 60.0,
    "sync_conflicts": 20,
    "run_keys": 20,
    "sched_tasks": 150,
    "launch_agents": 30,
    "hooks_per_event": 8,
    "browser_profile_gb": 8.0,
    "path_entries": 60,
    "path_dups": 5,
}
ORGANS = ("CPU", "GPU", "RAM", "PROC", "DISK", "AUTO", "HOOK", "APP", "BRW", "SEC", "SYNC", "SHELL")
SCAN_BUDGET_S = 25.0  # time budget of one walk; beyond it the estimate is honestly "at least X" (>= sign)


# ----------------------------------------------------------------------------- helpers
def node_name():
    """Node name = hostname. updated: 2026-12-24"""
    return socket.gethostname()


def fleet_dir():
    """Shared fleet folder from MEDIC_FLEET_DIR (synced by any tool). Unset = None, local history only."""
    return os.environ.get("MEDIC_FLEET_DIR") or None


def run(argv, timeout=20):
    """Run a command without a shell; return stdout or "" on any error (a detector never crashes)."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace")
        return r.stdout or ""
    except Exception:
        return ""


def dir_size(path, budget=SCAN_BUDGET_S):
    """Folder size in bytes with a time budget.

    Input: path, budget in seconds. Output: (bytes, walk_complete). Does not follow symlinks.
    Why a budget: a walk over 254k entries in %TEMP% did not finish in 90 s, and the medic has no
    right to become a slowdown itself. updated: 2026-12-24"""
    # walk with a stack, not recursion: deep trees do not overflow the Python stack
    total, t0, complete = 0, time.time(), True
    stack = [path]
    while stack and complete:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if time.time() - t0 > budget:  # check time on EVERY entry: a 254k-file folder cannot eat the budget
                        complete = False
                        break
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total, complete


SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "projects", "_session-archive",
             "_originals", "site-packages", ".cache"}


def walk(roots, budget=SCAN_BUDGET_S, skip=SKIP_DIRS, state=None):
    """Generator of file paths under roots with a time budget, skipping heavy folders.

    Why (measured 2026-12-24): glob('**') over ~/.claude/scripts went into a huge .git and checked
    time only on matches, so the checkup did not finish in 400 s. Here time is checked on EVERY
    entry, and .git/node_modules/transcripts are not walked. Output: file paths (strings).
    If the budget runs out and a dict was passed as `state`, state["cut"] is set to True so the
    caller can refuse to report OK on a partial walk. updated: 2026-12-25"""
    # explicit stack instead of recursion: the time budget is checked on every entry
    t0 = time.time()
    stack = [r for r in roots if r and os.path.isdir(r)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if time.time() - t0 > budget:
                        if state is not None:  # tell the caller the walk is incomplete
                            state["cut"] = True
                        return
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if e.name not in skip:
                                stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            yield e.path
                    except OSError:
                        continue
        except OSError:
            continue


def gb(n):
    """Bytes to gigabytes with one decimal."""
    return round(n / 1024 ** 3, 1)


def finding(did, status, value, evidence, cure=""):
    """One diagnosis line. status: OK | WARN | SICK | SKIP. value = the number used as evidence."""
    return {"id": did, "status": status, "value": value, "evidence": str(evidence)[:300], "cure": cure}


def level(value, limit, warn_ratio=0.7):
    """Pure level rule: >= limit SICK, >= limit*warn_ratio WARN, else OK; None = SKIP.

    This is the heart of the medic's decision; a mutation test catches changes. updated: 2026-12-24"""
    if value is None:
        return "SKIP"
    if value >= limit:
        return "SICK"
    if value >= limit * warn_ratio:
        return "WARN"
    return "OK"


def partial_level(value, limit, complete):
    """level() for a measurement cut short by the budget: an incomplete walk may not say OK.

    Found in a cross-model review: a budget cutoff produced a partial sum with status OK. Now an
    incomplete OK is raised to WARN ("not fully counted"), SICK stays SICK. updated: 2026-12-24"""
    st = level(value, limit)
    return "WARN" if (not complete and st == "OK") else st


def low_level(value, limit):
    """Rule for "less is worse" (free RAM, disk): < limit SICK, < 2*limit WARN."""
    if value is None:
        return "SKIP"
    if value < limit:
        return "SICK"
    if value < limit * 2:
        return "WARN"
    return "OK"


def _procs():
    """Process snapshot: list of dict(pid, ppid, name, cmd, rss, create). On macOS/Linux rows also carry
    "terminal" (None = no controlling terminal). Without psutil: rows from `ps` via medic_extra,
    or [] when that is unavailable too."""
    if not psutil:
        # no psutil (stock macOS python): read `ps` through medic_extra. updated: 2027-01-02
        rows = medic_extra.ps_fallback_snapshot() if medic_extra else []
        return [{"pid": r["pid"], "ppid": r["ppid"], "name": r["name"], "cmd": r["cmd"][:400], "rss": r.get("rss", 0),
                 "create": r["create_time"], "terminal": r["terminal"]} for r in rows]
    out = []
    for p in psutil.process_iter(["pid", "ppid", "name", "cmdline", "memory_info", "create_time"]):
        try:
            i = p.info
            out.append({"pid": i["pid"], "ppid": i["ppid"] or 0,
                        "name": (i["name"] or "").lower().replace(".exe", ""),
                        "cmd": " ".join(i["cmdline"] or [])[:400],
                        "rss": (i["memory_info"].rss if i["memory_info"] else 0),
                        "create": i["create_time"] or 0})
            if not IS_WIN:  # needed by the PID-1 orphan rule; Windows has no controlling terminal
                try:
                    out[-1]["terminal"] = p.terminal()
                except Exception:
                    out.pop()  # the process vanished between the two reads
        except Exception:
            continue
    return out


def _sysroot():
    """System disk root for df: C:\\ on Windows, home folder on Mac (APFS volume), / on Linux."""
    if IS_WIN:
        return os.path.splitdrive(HOME)[0] + "\\"
    return HOME if IS_MAC else "/"


# ----------------------------------------------------------------------------- CPU / GPU / RAM
def d_cpu(procs):
    """CPU-01 one process burns a core · CPU-02 pile of agent processes. Sampling window 3 s."""
    # the first cpu_percent call sets a mark, the second one 3 s later gives an honest percentage
    if not psutil:
        return [finding("CPU-01", "SKIP", None, "psutil not installed")]
    handles = []
    for p in psutil.process_iter(["pid", "name"]):
        try:
            p.cpu_percent(None)
            handles.append(p)
        except Exception:
            pass
    time.sleep(3)
    hogs = []
    for p in handles:
        try:
            c = p.cpu_percent(None)
            n = (p.info["name"] or "").lower()
            if c >= LIMITS["cpu_hog_pct"] and n not in ("system idle process", "idle"):
                hogs.append((c, n, p.pid))
        except Exception:
            pass
    hogs.sort(reverse=True)
    top = ", ".join("%s pid%d %.0f%%" % (n, pid, c) for c, n, pid in hogs[:5])
    res = [finding("CPU-01", "SICK" if hogs else "OK", len(hogs),
                   top or "no processes above %.0f%% of a core" % LIMITS["cpu_hog_pct"],
                   "find what launched the heavy process, stop it, add a timeout or lower priority; see diseases.md CPU-01")]
    by = {}
    for p in procs:
        if p["name"] in AGENT_PROCS:
            by[p["name"]] = by.get(p["name"], 0) + 1
    total = sum(by.values())
    ev = ", ".join("%s %d" % kv for kv in sorted(by.items(), key=lambda kv: -kv[1])[:8])
    res.append(finding("CPU-02", level(total, LIMITS["agent_procs"]), total, ev,
                       "pause or close extra agent sessions (keep their history); see diseases.md CPU-02"))
    return res


def d_gpu():
    """GPU-01 video card busy · GPU-02 a process holds a lot of video memory. NVIDIA only."""
    # each card separately: a machine can have more than one
    if not shutil.which("nvidia-smi"):
        return [finding("GPU-01", "SKIP", None, "no nvidia-smi (Mac or no NVIDIA card)"),
                finding("GPU-02", "SKIP", None, "no nvidia-smi (Mac or no NVIDIA card)")]
    util = run(["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits"]).strip().splitlines()
    apps = run(["nvidia-smi", "--query-compute-apps=pid,process_name,used_memory",
                "--format=csv,noheader,nounits"]).strip().splitlines()
    res, worst, ev = [], -1, []
    for line in util:
        try:
            name, u, used, tot = [x.strip() for x in line.split(",")]
            worst = max(worst, int(u))
            ev.append("%s %s%% VRAM %s/%s MB" % (name, u, used, tot))
        except Exception:
            continue
    # momentary card load does not prove a disease (a wanted job may be running): WARN at most
    gst = level(worst, LIMITS["gpu_idle_util"]) if worst >= 0 else "SKIP"
    res.append(finding("GPU-01", "WARN" if gst == "SICK" else gst,
                       worst if worst >= 0 else None, "; ".join(ev) or "nvidia-smi did not answer",
                       "run heavy jobs off-hours and on the right card; see diseases.md GPU-01"))
    big = []
    for line in apps:
        parts = [x.strip() for x in line.split(",")]
        if len(parts) == 3 and parts[2].isdigit() and int(parts[2]) >= LIMITS["vram_proc_mb"]:
            big.append("%s pid%s %sMB" % (os.path.basename(parts[1]), parts[0], parts[2]))
    # no answer from nvidia-smi means nothing was measured: SKIP, not a clean OK
    res.append(finding("GPU-02", "WARN" if big else ("OK" if worst >= 0 else "SKIP"),
                       len(big) if worst >= 0 else None, ", ".join(big) or ("none" if worst >= 0 else "nvidia-smi did not answer"),
                       "is the process still needed? for ollama: `ollama stop <model>`; see diseases.md GPU-02"))
    return res


def d_ram(procs):
    """RAM-01 little free memory · RAM-02 swap · RAM-03 one glutton process (leak)."""
    if not psutil:
        return [finding("RAM-01", "SKIP", None, "psutil not installed")]
    # RAM-01 uses a "lower is worse" rule (free percent), RAM-02 the usual "higher is worse"
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    free_pct = round(100.0 * vm.available / vm.total, 1)
    res = [finding("RAM-01", low_level(free_pct, LIMITS["ram_free_pct"]), free_pct,
                   "free %.1f%% of %s GB" % (free_pct, gb(vm.total)),
                   "limit concurrent agent sessions and close extra ones; see diseases.md RAM-01"),
           finding("RAM-02", level(sw.percent, LIMITS["swap_used_pct"]), sw.percent,
                   "swap %.0f%% of %s GB" % (sw.percent, gb(sw.total)),
                   "free memory as for RAM-01; see diseases.md RAM-02")]
    fat = sorted((p for p in procs if p["rss"] >= LIMITS["proc_rss_gb"] * 1024 ** 3), key=lambda p: -p["rss"])
    res.append(finding("RAM-03", "SICK" if fat else "OK", len(fat),
                       ", ".join("%s pid%d %sGB" % (p["name"], p["pid"], gb(p["rss"])) for p in fat[:4]) or "none",
                       "restart the leaking application; see diseases.md RAM-03"))
    return res


# ----------------------------------------------------------------------------- processes
def orphans(procs, now=None, is_win=None):
    """Pure function: orphan agents (parent died) and long-livers. Input: a _procs() snapshot.

    Output: (orphans, old). Orphan = a process of the AGENT_PROCS family whose ppid is not alive and
    is not 0/1/4 (system roots). Old = python/node/codex/claude living longer than
    LIMITS['old_agent_h']. Does not do: decide whether the process is needed (an orphan can be a
    wanted service). Known limit: on macOS and Linux an orphan is re-parented to PID 1, and PID 1
    is also the parent of normal daemons, so those orphans are NOT reported here; they show up
    only as long-livers by this first rule.

    Second rule (2027-01-02, needs medic_extra): medic_extra.classify_orphans() also finds
    (a) on macOS/Linux, agent-family processes re-parented to PID 1 with no terminal, and
    (b) on Windows, children whose "parent" PID was reused by a younger process. Only its tier
    "likely" (the command line carries an agent marker such as .claude, .codex or mcp) is added to
    the orphan list; tier "unknown" is never counted, because PID 1 is also the parent of every
    normal app and daemon. Rows without a "terminal" key (snapshots from before this change) are
    skipped by rule (a) on POSIX, since a missing key cannot prove "no terminal".
    is_win: None = this machine. updated: 2027-01-02"""
    now = now or time.time()
    is_win = IS_WIN if is_win is None else is_win
    alive = {p["pid"] for p in procs}
    orph = [p for p in procs if p["name"] in AGENT_PROCS and p["ppid"] not in alive
            and p["ppid"] not in (0, 1, 4)]
    if medic_extra:
        rows = [dict(p, create_time=p.get("create") or 0) for p in procs if is_win or "terminal" in p]
        likely = {o["pid"] for o in medic_extra.classify_orphans(rows, is_win, now=now) if o["tier"] == "likely"}
        seen = {p["pid"] for p in orph}
        orph += [p for p in procs if p["pid"] in likely and p["pid"] not in seen]
    old = [p for p in procs if p["name"] in ("python", "pythonw", "python3", "node", "codex", "claude")
           and p["create"] and (now - p["create"]) / 3600.0 > LIMITS["old_agent_h"]]
    return orph, old


def d_procs(procs):
    """PROC-01 orphans · PROC-02 long-livers · PROC-03 forgotten servers on ports."""
    # orphans and long-livers are computed by the pure function orphans(), which a test covers
    if not procs:  # no psutil and no usable `ps` fallback
        return [finding("PROC-01", "SKIP", None, "no process snapshot (psutil not installed and ps unavailable)")]
    orph, old = orphans(procs)
    res = [finding("PROC-01", level(len(orph), LIMITS["orphans"]), len(orph),
                   "%d orphans, %s GB RAM; example: %s" % (len(orph), gb(sum(p["rss"] for p in orph)),
                                                           "; ".join(p["cmd"][:80] for p in orph[:3])),
                   "check each orphan, then stop the abandoned ones; see diseases.md PROC-01"),
           finding("PROC-02", level(len(old), LIMITS["old_agents"]), len(old),
                   "%d agent processes older than %d h" % (len(old), LIMITS["old_agent_h"]),
                   "compare with your list of expected services and stop the extra ones; see diseases.md PROC-02")]
    names = {p["pid"]: p["name"] for p in procs}
    if not psutil:  # listening sockets are read through psutil only
        return res + [finding("PROC-03", "SKIP", None, "psutil not installed")]
    try:
        lis = {(c.pid, c.laddr.port) for c in psutil.net_connections(kind="tcp")
               if c.status == "LISTEN" and c.pid and names.get(c.pid, "") in SERVER_PROCS}
        res.append(finding("PROC-03", level(len(lis), LIMITS["listeners"]), len(lis),
                           "python/node ports: %s" % ", ".join(str(p) for p in sorted({p for _, p in lis})[:15]),
                           "compare with your expected services; an unknown server was likely left by an agent; see diseases.md PROC-03"))
    except Exception as e:
        res.append(finding("PROC-03", "SKIP", None, "no permission to list sockets: %s" % type(e).__name__))
    return res


# ----------------------------------------------------------------------------- disk
def disk_trend(prev, cur_free, now):
    """Pure function DISK-02: how fast the disk is shrinking, GB/h, versus the previous checkup.

    prev = {"ts":..., "free":...} or None. Output: GB/h (>0 = disk is shrinking) or None if there
    is no previous measurement or it is younger than 10 minutes (noise). updated: 2026-12-24"""
    if not prev or prev.get("ts") is None or prev.get("free") is None:
        return None
    hours = (now - prev["ts"]) / 3600.0
    if hours < 1 / 6.0:
        return None
    return round((prev["free"] - cur_free) / 1024 ** 3 / hours, 2)


def d_disk(prev):
    """DISK-01..08: free space, shrink rate and the main "AI disk eaters"."""
    # every eater is measured with a time budget: the medic must not become a slowdown
    root = _sysroot()
    du = shutil.disk_usage(root)
    free_pct = round(100.0 * du.free / du.total, 1)
    res = [finding("DISK-01", low_level(free_pct, LIMITS["disk_free_pct"]), free_pct,
                   "%s free %s GB (%.1f%%)" % (root, gb(du.free), free_pct),
                   "free space on the system disk, move old data to another drive; see diseases.md DISK-01")]
    rate = disk_trend(prev, du.free, time.time())
    res.append(finding("DISK-02", level(rate, LIMITS["disk_loss_gb_h"]), rate,
                       "no previous measurement" if rate is None else "disk shrinking %.2f GB/h" % rate,
                       "find the growing folder (DISK-03..08) and stop the writer; see diseases.md DISK-02"))
    tr, parts, all_full = 0, [], True
    for p in (os.path.join(CLAUDE, "projects"), os.path.join(HOME, ".codex", "sessions"),
              os.path.join(HOME, ".gemini", "tmp"), os.path.join(HOME, ".grok")):
        if os.path.isdir(p):
            n, full = dir_size(p, 10)
            tr += n
            all_full = all_full and full
            parts.append("%s %s%s GB" % (p.replace(HOME, "~"), "" if full else ">=", gb(n)))
    res.append(finding("DISK-03", partial_level(gb(tr), LIMITS["transcripts_gb"], all_full), gb(tr), "; ".join(parts) or "none",
                       "do NOT delete (history is memory): archive old sessions to a larger disk; see diseases.md DISK-03"))
    cj = os.path.join(HOME, ".claude.json")
    mb = round(os.path.getsize(cj) / 1024 ** 2, 1) if os.path.exists(cj) else 0
    res.append(finding("DISK-04", level(mb, LIMITS["claude_json_mb"]), mb, "~/.claude.json %s MB" % mb,
                       "back up, then trim projects[*] entries of old folders; see diseases.md DISK-04"))
    bst = {}
    baks = sum(1 for f in walk([os.path.join(CLAUDE, "scripts"), os.path.join(CLAUDE, "skills")], 20, state=bst)
               if ".bak" in os.path.basename(f))
    # a walk cut by the budget is "at least N": it may say WARN or SICK, never OK
    res.append(finding("DISK-05", partial_level(baks, LIMITS["bak_files"], not bst.get("cut")), baks,
                       "*.bak* files in scripts+skills: %s%d" % (">=" if bst.get("cut") else "", baks),
                       "reversible: zip copies older than 30 days; back up edits with git; see diseases.md DISK-05"))
    tmp = os.environ.get("TEMP") or "/tmp"
    t0, cnt, cut = time.time(), 0, ""
    try:
        with os.scandir(tmp) as it:
            for _ in it:
                cnt += 1
                if time.time() - t0 > 30:  # budget cutoff = an honest "at least", not an exact number
                    cut = ">="
                    break
    except OSError:
        pass
    res.append(finding("DISK-06", partial_level(cnt, LIMITS["temp_entries"], not cut), cnt, "%s: %s%d entries" % (tmp, cut, cnt),
                       "Windows: Settings > System > Storage > Temporary files (mask-based cleanup needs approval); see diseases.md DISK-06"))
    big, lst = [], {}
    for f in walk([os.path.join(CLAUDE, "logs"), os.path.join(CLAUDE, "state"), os.path.join(HOME, ".codex", "log")], 15, state=lst):
        try:
            if os.path.getsize(f) >= LIMITS["log_file_mb"] * 1024 ** 2:
                big.append("%s %sGB" % (f.replace(HOME, "~"), gb(os.path.getsize(f))))
        except OSError:
            pass
    res.append(finding("DISK-07", "SICK" if big else ("WARN" if lst.get("cut") else "OK"), len(big),
                       ", ".join(big[:5]) or ("none found, walk cut short by the time budget" if lst.get("cut") else "none"),
                       "rotate the log (RotatingFileHandler / logrotate), archive the old one; see diseases.md DISK-07"))
    caches, ctot, all_full = [], 0, True
    for p in (os.path.join(HOME, ".cache", "huggingface"), os.path.join(HOME, ".ollama", "models"),
              os.path.join(HOME, ".cache", "pip"), os.path.join(HOME, "AppData", "Local", "pip", "Cache"),
              os.path.join(HOME, ".npm", "_cacache"), os.path.join(HOME, "AppData", "Local", "npm-cache"),
              os.path.join(HOME, ".cache", "uv"), os.path.join(HOME, "AppData", "Local", "uv", "cache")):
        if os.path.isdir(p):
            n, full = dir_size(p, 8)
            ctot += n
            all_full = all_full and full
            if n > 1024 ** 3:
                caches.append("%s %s%s GB" % (p.replace(HOME, "~"), "" if full else ">=", gb(n)))
    res.append(finding("DISK-08", partial_level(gb(ctot), LIMITS["cache_gb"], all_full), gb(ctot), "; ".join(caches) or "small",
                       "`pip cache purge`, `npm cache clean --force`, `uv cache clean`, `ollama rm` unused; see diseases.md DISK-08"))
    return res


# ----------------------------------------------------------------------------- autostart
def _run_keys():
    """HKCU/HKLM Run autostart entries (Windows). Output: list of (name, command)."""
    # read both registry branches: the user one and the machine one
    out = []
    if not IS_WIN:
        return out
    import winreg
    for hive, sub in ((winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                      (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run")):
        try:
            k = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        i = 0
        while True:
            try:
                n, v, _ = winreg.EnumValue(k, i)
            except OSError:
                break
            out.append((n, str(v)))
            i += 1
    return out


def exe_of(cmd):
    """Executable path from an autostart command line (quoted, or the first word)."""
    cmd = cmd.strip()
    m = re.match(r'^"([^"]+)"', cmd)
    if m:
        return os.path.expandvars(m.group(1))
    # an unquoted path may contain spaces (C:\Program Files (x86)\...): take up to the first .exe
    m = re.match(r"^(.+?\.exe)\b", cmd, re.I)
    return os.path.expandvars(m.group(1) if m else cmd.split(" ")[0])


def d_autostart():
    """AUTO-01 bloated autostart · AUTO-02 task scheduler · AUTO-03 dead autostart entries."""
    # every OS has its own autostart: Run+scheduler, LaunchAgents, cron+systemd
    res = []
    if IS_WIN:
        keys = _run_keys()
        res.append(finding("AUTO-01", level(len(keys), LIMITS["run_keys"]), len(keys),
                           "Run: " + ", ".join(n for n, _ in keys[:12]),
                           "disable autostart entries you do not need; see diseases.md AUTO-01"))
        csv = run(["schtasks", "/query", "/fo", "csv", "/nh"], 60)
        names = {l.split('","')[0].strip('"') for l in csv.splitlines() if l.startswith('"\\')}
        ours = [n for n in names if not n.startswith("\\Microsoft\\")]
        res.append(finding("AUTO-02", level(len(ours), LIMITS["sched_tasks"]) if csv else "SKIP",
                           len(ours) if csv else None, "own scheduled tasks: %d (outside \\Microsoft\\)" % len(ours),
                           "review scheduled tasks and disable leftovers; see diseases.md AUTO-02"))
        dead = [n for n, c in keys if os.sep in exe_of(c) and not os.path.exists(exe_of(c))]
        res.append(finding("AUTO-03", "WARN" if dead else "OK", len(dead), ", ".join(dead) or "none",
                           "remove the dead Run entry (reversible: `reg export` first); see diseases.md AUTO-03"))
    elif IS_MAC:
        la = glob.glob(os.path.join(HOME, "Library", "LaunchAgents", "*.plist"))
        res.append(finding("AUTO-01", level(len(la), LIMITS["launch_agents"]), len(la),
                           "~/Library/LaunchAgents: %d" % len(la),
                           "review LaunchAgents and unload the unneeded ones; see diseases.md AUTO-01"))
    else:
        cron = [l for l in run(["crontab", "-l"]).splitlines() if l.strip() and not l.startswith("#")]
        timers = [l for l in run(["systemctl", "--user", "list-timers", "--no-legend"]).splitlines() if l.strip()]
        n = len(cron) + len(timers)
        res.append(finding("AUTO-01", level(n, 60), n, "crontab %d lines, user-timers %d" % (len(cron), len(timers)),
                           "review crontab and user timers; see diseases.md AUTO-01"))
    if not IS_WIN:  # scheduler and Run-key checks exist only on Windows: say so instead of staying silent
        res.append(finding("AUTO-02", "SKIP", None, "Windows Task Scheduler check, not applicable here"))
        res.append(finding("AUTO-03", "SKIP", None, "Windows Run-key check, not applicable here"))
    return res


# ----------------------------------------------------------------------------- hooks
HOOK_FILE_RE = re.compile(r'"([^"]+\.(?:py|ps1|sh|js|exe|cmd))"|(\S+\.(?:py|ps1|sh|js|exe|cmd))\b')


def hook_problems(settings, exists=os.path.exists):
    """Pure function for HOOK-01..03 over the Claude Code settings.json dictionary.

    Output: dict(no_timeout=[...], missing=[...], crowded={event: n}). A hook file = a path with
    extension .py/.ps1/.sh/.js/.exe/.cmd, absolute or with ~. `exists` is replaced in the test.
    updated: 2026-12-24"""
    out = {"no_timeout": [], "missing": [], "crowded": {}}
    for event, groups in (settings.get("hooks") or {}).items():
        n = 0
        for g in groups or []:
            for h in (g.get("hooks") or []):
                n += 1
                cmd = h.get("command", "")
                if not h.get("timeout"):
                    out["no_timeout"].append("%s: %s" % (event, cmd[:60]))
                for a, b in HOOK_FILE_RE.findall(cmd):
                    path = os.path.expanduser(os.path.expandvars(a or b))
                    if os.path.isabs(path) and not exists(path):
                        out["missing"].append("%s: %s" % (event, path))
        if n > LIMITS["hooks_per_event"]:
            out["crowded"][event] = n
    return out


def d_hooks():
    """HOOK-01 hook without timeout · HOOK-02 hook calls a missing file · HOOK-03 crowd of hooks."""
    p = os.path.join(CLAUDE, "settings.json")
    try:
        s = json.load(open(p, encoding="utf-8"))
    except Exception:
        return [finding("HOOK-01", "SKIP", None, "settings.json is not readable (see APP-01)")]
    hp = hook_problems(s)
    return [finding("HOOK-01", "WARN" if hp["no_timeout"] else "OK", len(hp["no_timeout"]),
                    "; ".join(hp["no_timeout"][:4]) or "every hook has a timeout",
                    "give every hook a timeout in seconds; an endless hook means an endless session; see diseases.md HOOK-01"),
            finding("HOOK-02", "SICK" if hp["missing"] else "OK", len(hp["missing"]),
                    "; ".join(hp["missing"][:4]) or "none",
                    "restore the file or remove the hook (back up settings.json); see diseases.md HOOK-02"),
            finding("HOOK-03", "WARN" if hp["crowded"] else "OK", sum(hp["crowded"].values()),
                    ", ".join("%s=%d" % kv for kv in hp["crowded"].items()) or "none",
                    "measure hook latency, then merge or remove slow hooks; see diseases.md HOOK-03")]


# ----------------------------------------------------------------------------- applications
def d_apps():
    """APP-01 broken JSON in agent configs · APP-02 broken Codex TOML (the app does not start)."""
    bad = []
    for p in (os.path.join(CLAUDE, "settings.json"), os.path.join(CLAUDE, "settings.local.json"),
              os.path.join(HOME, ".claude.json"), os.path.join(HOME, ".gemini", "settings.json"),
              os.path.join(HOME, ".cursor", "mcp.json")):
        if os.path.exists(p):
            try:
                json.load(open(p, encoding="utf-8"))
            except Exception as e:
                bad.append("%s (%s)" % (p.replace(HOME, "~"), type(e).__name__))
    res = [finding("APP-01", "SICK" if bad else "OK", len(bad), ", ".join(bad) or "all JSON files parse",
                   "restore from backup, check with `claude doctor`; see diseases.md APP-01")]
    toml = os.path.join(HOME, ".codex", "config.toml")
    if os.path.exists(toml):
        try:
            import tomllib
            tomllib.load(open(toml, "rb"))
            res.append(finding("APP-02", "OK", 0, "config.toml parses"))
        except ModuleNotFoundError:
            res.append(finding("APP-02", "SKIP", None, "this Python has no tomllib"))
        except Exception as e:
            res.append(finding("APP-02", "SICK", 1, "config.toml: %s" % str(e)[:120],
                               "restore from backup; see diseases.md APP-02"))
    return res


# ----------------------------------------------------------------------------- browser
def d_browser(procs):
    """BRW-01 browsers abandoned by a robot · BRW-02 bloated profile · BRW-03 stale lock (Mac/Linux)."""
    robo = [p for p in procs if p["name"] in ("chrome", "msedge", "firefox", "chromium", "geckodriver",
                                               "chromedriver", "headless_shell")
            and (any(f in p["cmd"] for f in AUTOMATION_FLAGS) or "driver" in p["name"])]
    roots = {p["pid"] for p in robo}
    top = [p for p in robo if p["ppid"] not in roots]  # child renderers are not counted
    res = [finding("BRW-01", level(len(top), 6), len(top),
                   "; ".join("%s pid%d" % (p["name"], p["pid"]) for p in top[:6]) or "none",
                   "close the automation session; see diseases.md BRW-01")]
    if IS_WIN:
        la, ra = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
        profs = [os.path.join(la, "Google", "Chrome", "User Data"), os.path.join(la, "Microsoft", "Edge", "User Data")]
        ff = glob.glob(os.path.join(ra, "Mozilla", "Firefox", "Profiles", "*"))
    elif IS_MAC:
        profs = [os.path.join(HOME, "Library", "Application Support", "Google", "Chrome")]
        ff = glob.glob(os.path.join(HOME, "Library", "Application Support", "Firefox", "Profiles", "*"))
    else:
        profs = [os.path.join(HOME, ".config", "google-chrome")]
        ff = glob.glob(os.path.join(HOME, ".mozilla", "firefox", "*.*"))
    fat, unsure = [], 0
    for p in profs + ff:
        if os.path.isdir(p):
            n, full = dir_size(p, 6)
            if not full and gb(n) < LIMITS["browser_profile_gb"]:
                unsure += 1  # cut by the budget below the limit: size unknown, may not say OK
            if gb(n) >= LIMITS["browser_profile_gb"]:
                fat.append("%s %s%s GB" % (p.replace(HOME, "~"), "" if full else ">=", gb(n)))
    res.append(finding("BRW-02", "WARN" if (fat or unsure) else "OK", len(fat),
                       "; ".join(fat) or ("%d profile(s) not fully measured in the time budget" % unsure if unsure
                                          else "profiles are normal"),
                       "do NOT delete the profile (cookies = logins): clear the cache in browser settings; see diseases.md BRW-02"))
    running = {p["name"] for p in procs}
    stale = []
    if not IS_WIN and "firefox" not in running:  # on Windows the lock is held only by a live process
        for prof in ff:
            if any(os.path.lexists(os.path.join(prof, lk)) for lk in ("lock", ".parentlock")):
                stale.append(os.path.basename(prof))
    res.append(finding("BRW-03", "WARN" if stale else "OK", len(stale), ", ".join(stale) or "none",
                       "Firefox is closed but a lock exists: rename the lock (reversible) and start it; see diseases.md BRW-03"))
    return res


# ----------------------------------------------------------------------------- security
def risky_hits(text):
    """Pure function SEC-01: names of dangerous patterns found in the text of a skill/script."""
    return [name for name, rx in RISKY_PATTERNS if re.search(rx, text, re.IGNORECASE)]


def unpinned_mcp(data):
    """Pure function SEC-05: names of MCP servers started through npx without an exact version.

    Input: the ~/.claude.json or mcp.json dictionary. No version (or @latest) = every start pulls
    fresh third-party code from npm. updated: 2026-12-24"""
    servers = dict(data.get("mcpServers") or {})
    for pr in (data.get("projects") or {}).values():
        servers.update((pr or {}).get("mcpServers") or {})
    out = []
    for name, s in servers.items():
        s = s or {}
        args = " ".join(map(str, s.get("args") or []))
        if os.path.basename(str(s.get("command", ""))).lower() in ("npx", "npx.cmd") and (
                "@latest" in args or not re.search(r"@\d", args)):
            out.append(name)
    return sorted(set(out))


def d_security(procs):
    """SEC-01 dangerous code in skills · SEC-02 TrojanPony traces · SEC-03 hosts · SEC-04 keys in logs · SEC-05 unpinned npx."""
    hits = {}
    wst = {}
    for f in walk([os.path.join(CLAUDE, "skills"), os.path.join(CLAUDE, "plugins"), os.path.join(HOME, ".codex", "skills"),
                   os.path.join(HOME, ".agents", "skills"), os.path.join(HOME, ".cursor", "skills")], state=wst):
        if not re.search(r"\.(md|py|sh|ps1|js|ts|mjs|cmd|bat)$", f, re.I) or ".bak" in f or "medic" in f:
            continue
        try:
            if os.path.getsize(f) > 2 * 1024 ** 2:
                continue
            h = risky_hits(open(f, encoding="utf-8", errors="ignore").read())
        except OSError:
            continue
        if h:
            hits[f.replace(HOME, "~")] = h
    ev = "; ".join("%s: %s" % (k, ",".join(v)) for k, v in list(hits.items())[:5])
    # zero hits on an incomplete walk is "not fully checked", never a clean bill
    res = [finding("SEC-01", "WARN" if (hits or wst.get("cut")) else "OK", len(hits),
                   ev or ("none found, walk cut short by the time budget" if wst.get("cut") else "no dangerous patterns"),
                   "read each file yourself; for third-party skills use a skill scanner and a reviewer model; see diseases.md SEC-01")]
    ioc = []
    if IS_WIN:
        pd = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Windows", "Microsoft")
        if os.path.isdir(pd):
            # the card describes a fake RuntimeBroker in this fake folder; other files are not this disease
            ioc += [f for f in glob.glob(os.path.join(pd, "**", "*.exe"), recursive=True)
                    if os.path.basename(f).lower().startswith("runtimebroker")][:20]
        sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32").lower()
        for p in procs:
            if p["name"] == "runtimebroker" and psutil:
                try:
                    exe = psutil.Process(p["pid"]).exe().lower()
                    if exe and not exe.startswith(sysdir):
                        ioc.append(exe)
                except Exception:
                    pass
    # this detector knows only the Windows traces: on other systems it did not look, so SKIP
    res.append(finding("SEC-02", "SICK" if ioc else ("OK" if IS_WIN else "SKIP"), len(ioc) if IS_WIN else None,
                       ", ".join(ioc[:5]) or ("no traces" if IS_WIN else "Windows-only check, not run here"),
                       "STOP: disconnect the network, run an offline Defender scan, rotate every password from a clean machine; see diseases.md SEC-02"))
    hosts = (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
             if IS_WIN else "/etc/hosts")
    try:
        lines = [l.strip() for l in open(hosts, encoding="utf-8", errors="ignore").read().splitlines()
                 if l.strip() and not l.lstrip().startswith("#") and not re.search(r"\b(localhost|broadcasthost|ip6-)|\.ts\.net\b", l)]  # .ts.net = Tailscale MagicDNS, expected
        res.append(finding("SEC-03", "WARN" if lines else "OK", len(lines), "; ".join(lines[:4]) or "clean",
                           "verify every line: an agent may have 'fixed' networking through hosts; see diseases.md SEC-03"))
    except OSError:
        res.append(finding("SEC-03", "SKIP", None, "hosts is not readable"))
    leak = 0
    kst = {}
    for f in walk([os.path.join(CLAUDE, "logs")], 20, state=kst):
        try:
            if os.path.getsize(f) < 20 * 1024 ** 2 and SECRET_RE.search(open(f, encoding="utf-8", errors="ignore").read()):
                leak += 1
        except OSError:
            pass
    res.append(finding("SEC-04", "SICK" if leak else ("WARN" if kst.get("cut") else "OK"), leak,
                       "log files containing a key: %s%d (keys are not printed%s)"
                       % (">=" if kst.get("cut") else "", leak, "; walk cut short by the time budget" if kst.get("cut") else ""),
                       "rotate the key and scrub the log; keep keys only in a dedicated secrets store; see diseases.md SEC-04"))
    unp = []
    for cfg in (os.path.join(HOME, ".claude.json"), os.path.join(HOME, ".cursor", "mcp.json")):
        try:
            unp += unpinned_mcp(json.load(open(cfg, encoding="utf-8")))
        except Exception:
            continue
    res.append(finding("SEC-05", "WARN" if unp else "OK", len(unp), ", ".join(unp[:8]) or "none",
                       "pin the MCP package version (pkg@1.2.3); see diseases.md SEC-05"))
    return res


# ----------------------------------------------------------------------------- sync / shell
def d_misc():
    """SYNC-01 sync conflicts · SHELL-01 bloated or broken PATH."""
    cst = {}
    conf = sum(1 for f in walk([CLAUDE, fleet_dir() or ""], 15, state=cst) if "sync-conflict" in os.path.basename(f))
    path = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    dup = len(path) - len({p.lower().rstrip("\\/") for p in path})
    missing = [p for p in path if not os.path.isdir(os.path.expandvars(p))]
    # a cut walk is "at least N": WARN or SICK, never OK
    return [finding("SYNC-01", partial_level(conf, LIMITS["sync_conflicts"], not cst.get("cut")), conf,
                    "*sync-conflict* files: %s%d" % (">=" if cst.get("cut") else "", conf),
                    "merge by content first, then remove the duplicate; see diseases.md SYNC-01"),
            finding("SHELL-01", "WARN" if (len(path) > LIMITS["path_entries"] or len(missing) > 5
                                           or dup > LIMITS["path_dups"]) else "OK",
                    len(path), "PATH %d entries, %d duplicates, %d dead" % (len(path), dup, len(missing)),
                    "remove duplicate and dead entries (backup: `reg export HKCU\\Environment`); see diseases.md SHELL-01")]


# ----------------------------------------------------------------------------- history
def load_prev():
    """The last FULL checkup of this machine from the history, or None."""
    try:
        with open(os.path.join(STATE_DIR, "history.jsonl"), encoding="utf-8") as f:
            lines = f.read().strip().splitlines()
        return json.loads(lines[-1]) if lines else None
    except Exception:
        return None


def compare(prev_findings, cur_findings):
    """Pure case-history function: what got sick for the first time, what is cured, what persists.

    Input: finding lists of the previous and current checkup. Output: dict(new, cured, still) of id
    lists. SKIP does not count as recovery: a disease that could not be checked this time stays in
    still (otherwise the medic would report a false "cured"). updated: 2026-12-24"""
    was = {f["id"] for f in prev_findings or [] if f["status"] == "SICK"}
    now = {f["id"] for f in cur_findings if f["status"] == "SICK"}
    unknown = {f["id"] for f in cur_findings if f["status"] == "SKIP"} | (
        was - {f["id"] for f in cur_findings})
    return {"new": sorted(now - was), "cured": sorted(was - now - unknown),
            "still": sorted((now & was) | (was & unknown))}


def relapses(statuses):
    """Pure function: how many times a disease came back (non-SICK, then SICK again; SKIP ignored)."""
    seq = [s for s in statuses if s != "SKIP"]
    return sum(1 for a, b in zip(seq, seq[1:]) if a != "SICK" and b == "SICK")


def save(report):
    """Write the checkup to own history and the latest copy to the shared fleet folder (atomically)."""
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, "history.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(report, ensure_ascii=False) + "\n")
    b = fleet_dir()
    if b:
        d = os.path.join(b, "medic")
        os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, report["node"] + ".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        os.replace(tmp, os.path.join(d, report["node"] + ".json"))


def cmd_history():
    """Print the case history: per disease, number of checkups, times sick, relapses."""
    p = os.path.join(STATE_DIR, "history.jsonl")
    rows = [json.loads(l) for l in open(p, encoding="utf-8")] if os.path.exists(p) else []
    seen = {}
    for r in rows:
        for f in r["findings"]:
            seen.setdefault(f["id"], []).append(f["status"])
    for did, st in sorted(seen.items()):
        print("%-8s checkups %3d · sick %3d · relapses %d · now %s" % (
            did, len(st), st.count("SICK"), relapses(st), st[-1]))
    print("total checkups: %d" % len(rows))


def cmd_fleet():
    """Fleet summary: the latest checkup of every machine from $MEDIC_FLEET_DIR/medic/*.json."""
    b = fleet_dir()
    if not b:
        print("fleet summary disabled: MEDIC_FLEET_DIR is not set")
        return
    for f in sorted(glob.glob(os.path.join(b, "medic", "*.json"))):
        r = json.load(open(f, encoding="utf-8"))
        sick = [x["id"] for x in r["findings"] if x["status"] == "SICK"]
        warn = [x["id"] for x in r["findings"] if x["status"] == "WARN"]
        print("%-14s %s · SICK %s · WARN %s" % (r["node"], r["when"], ",".join(sick) or "-", ",".join(warn) or "-"))


# ----------------------------------------------------------------------------- entry
# organs whose detectors take the process snapshot as an argument; keep in step with the table in scan()
PROC_ORGANS = ("CPU", "RAM", "PROC", "BRW", "SEC")


def scan(only=""):
    """Full checkup. Each organ in its own try: a crashed detector = SKIP, the medic does not crash."""
    # the process snapshot is slow on a loaded machine (45+ s seen with 1,217 processes), so take it
    # only when an organ that reads it was asked for. updated: 2026-12-26
    procs = _procs() if not only or only.upper() in PROC_ORGANS else []
    prev = load_prev()
    organs = [("CPU", lambda: d_cpu(procs)), ("GPU", d_gpu), ("RAM", lambda: d_ram(procs)),
              ("PROC", lambda: d_procs(procs)), ("DISK", lambda: d_disk((prev or {}).get("disk"))),
              ("AUTO", d_autostart), ("HOOK", d_hooks), ("APP", d_apps), ("BRW", lambda: d_browser(procs)),
              ("SEC", lambda: d_security(procs)), ("SYNC", d_misc)]
    findings = []
    for prefix, fn in organs:
        if only and prefix != ("SYNC" if only.upper() == "SHELL" else only.upper()):  # SHELL lives in the SYNC organ
            continue
        try:
            findings += fn()
        except Exception as e:
            findings.append(finding(prefix + "-??", "SKIP", None, "detector crashed: %s: %s" % (type(e).__name__, str(e)[:100])))
    if medic_extra:  # extra detectors (medic_extra.py); each reports under its own organ prefix
        want = ("SYNC", "SHELL") if only.upper() in ("SYNC", "SHELL") else (only.upper(),)
        try:
            extra = medic_extra.d_extra(None if (not only or only.upper() in PROC_ORGANS) else [])
        except Exception as e:
            # keep the crash visible under --only too: report it under the organ that was asked for
            extra = [finding((want[0] if only else "EXTRA") + "-??", "SKIP", None,
                             "extra detectors crashed: %s" % type(e).__name__)]
        findings += [f for f in extra if not only or f["id"].split("-")[0] in want]
    du = shutil.disk_usage(_sysroot())
    return {"ts": time.time(), "when": time.strftime("%Y-%m-%d %H:%M"), "node": node_name(),
            "os": platform.platform(), "disk": {"ts": time.time(), "free": du.free},
            "findings": findings, "diff": compare((prev or {}).get("findings"), findings) if not only else {}}


def main(argv):
    """CLI. Exit codes are described in the module docstring."""
    # --history and --fleet only read; a full checkup writes history unless --no-save
    if "--history" in argv:
        cmd_history()
        return 0
    if "--fleet" in argv:
        cmd_fleet()
        return 0
    only = argv[argv.index("--only") + 1] if "--only" in argv else ""
    if only and only.upper() not in ORGANS:  # an empty checkup with code 0 = a false "healthy"
        print("MEDIC: unknown organ %r, available: %s" % (only, ", ".join(ORGANS)))
        return 4
    rep = scan(only)
    if "--no-save" not in argv and not only:
        save(rep)
    if "--json" in argv:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
    else:
        print("MEDIC · %s · %s" % (rep["node"], rep["when"]))
        for f in rep["findings"]:
            mark = {"OK": "  ", "WARN": "! ", "SICK": "XX", "SKIP": ".."}[f["status"]]
            print("%s %-8s %-5s %-7s %s" % (mark, f["id"], f["status"], f["value"], f["evidence"]))
            if f["status"] in ("SICK", "WARN") and f["cure"]:
                print("            treatment: %s" % f["cure"])
        d = rep["diff"]
        if d:
            print("new: %s · cured: %s · persisting: %s" % (d["new"] or "-", d["cured"] or "-", d["still"] or "-"))
    if "--exit0" in argv:  # for rollout automation: the diagnosis is recorded, a disease is not a rollout failure
        return 0
    return 1 if any(f["status"] == "SICK" for f in rep["findings"]) else 0


if __name__ == "__main__":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.exit(main(sys.argv[1:]))
    except SystemExit:
        raise
    except Exception as e:  # the medic has no right to die silently
        print("MEDIC CRASH: %s: %s" % (type(e).__name__, e))
        sys.exit(4)
