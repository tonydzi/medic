# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""medic_extra.py: extra read-only detectors for the medic (companion of medic_scan.py).

WHY: the main scanner walks the big organs (CPU, RAM, disk, autostart). Agents also leave smaller
  debris that slows a workstation or opens it up: zombie processes, forgotten tmux sessions, five
  copies of the same MCP server, a browser with an open debug port, dev servers bound to every
  network interface, dead PATH entries in shell profiles, leftover worktrees, task output in the
  temp folder, docker layers nobody uses. Each of those gets its own disease ID here.

WHAT IT DOES: d_extra() returns a list of finding dicts {"id","status","value","evidence","cure"}
  with status OK | WARN | SICK | SKIP, the same shape medic_scan.py uses.
WHAT IT DOES NOT DO: deletes nothing, kills nothing, edits nothing, opens no network connection,
  calls no LLM. It imports NOTHING from medic_scan (so medic_scan may import this file without a
  circular import). It never prints a full command line: commands are masked and cut to 80 chars.
  The masking is a heuristic (see mask_secrets); it does not promise to catch every secret format.

DESIGN: every decision lives in a PURE function that takes injected data (process list, file text,
  command output, directory facts, clock). Thin `_collect_*` wrappers gather the real data. A
  detector that cannot measure says SKIP; a measurement that is incomplete (time budget, unreadable
  folder, command line cut, a tool that failed) never says OK: it says WARN "not fully counted".
  One crashing detector becomes one SKIP finding.

INPUT / OUTPUT
  python medic_extra.py            print the findings as JSON (read-only)
  from medic_extra import d_extra, classify_orphans

Python 3.9+, stdlib only; psutil is optional. Without it the process detectors read `ps` on
macOS and Linux (ps_fallback_snapshot) and report SKIP only where `ps` gives nothing, as on Windows.
updated: 2027-01-02
"""
import glob
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time

try:  # psutil is optional; without it the process detectors use `ps`, and SKIP where it is absent
    import psutil
except Exception:  # pragma: no cover - depends on the machine
    psutil = None

HOME = os.path.expanduser("~")
IS_WIN = os.name == "nt"

# All thresholds of this file in one table: changing a threshold = changing one line.
EXTRA_LIMITS = {
    "zombies": 20,               # PROC-08: zombie/defunct processes
    "detached_sessions": 5,      # PROC-07: detached tmux + screen sessions
    "mcp_copies": 4,             # RAM-04: identical copies of one MCP server
    "debug_ports_sick": 5,       # BRW-06: any open debug port = WARN, this many = SICK
    "wide_listeners": 5,         # SEC-10: agent-family servers bound to all interfaces
    "profile_problems": 6,       # AUTO-06: dead PATH entries + background launches in profiles
    "worktrees": 15,             # DISK-17: leftover agent worktree entries
    "agent_temp_gb": 5.0,        # DISK-18: agent task/temp output
    "docker_reclaimable_gb": 20.0,  # DISK-14
    "size_budget_s": 10.0,       # time budget of one size walk (DISK-17, DISK-18)
    "cmd_timeout_s": 10.0,       # timeout of one external command (docker, tmux, screen)
    "cmd_keep_chars": 32768,     # chars of a command line kept in memory; longer ones are marked cut
    "orphan_min_age_s": 60.0,    # younger processes are not judged: they may still be starting
    "profile_max_bytes": 1024 * 1024,  # a shell profile larger than this is read only up to here
}

# Process families that agents start. Names are compared after base_name() (no ".exe", no version).
AGENT_FAMILY = ("python", "node", "bun", "deno", "uv", "uvx", "npx", "claude", "codex", "gemini", "grok")
# Families that typically run a network server left behind by an agent.
SERVER_FAMILY = ("python", "node", "bun", "deno", "uvicorn")
# Substrings of a command line that tie a process to an AI agent or its tooling.
AGENT_MARKERS = (".claude", ".codex", ".cursor", ".gemini", "mcp", "modelcontextprotocol",
                 "playwright", "--remote-debugging")

CURE_OWNED = ("close the session that owns it, or stop it gracefully after confirming ownership; "
              "never kill by name")

# Key prefixes are written in two pieces so this source file does not trip secret scanners.
_SECRET_RES = (
    re.compile(r"(s" r"k-[A-Za-z0-9_-]{16,}|gh" r"[pousr]_[A-Za-z0-9]{20,}|AK" r"IA[0-9A-Z]{16}|"
               r"xo" r"x[abprs]-[A-Za-z0-9-]{10,}|ey" r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]+)"),
)
_SECRET_WORDS = r"(?:api[_-]?key|token|secret|passw(?:or)?d|pwd|auth|credential|bearer)"
_VALUE = r"(?:\"[^\"]*\"|'[^']*'|[^\s&\"']+)"
_AUTH_SCHEME = r"(?:(?:bearer|basic|token|digest)\s+)?"
# --header / -H "Name: value": the whole value is masked whatever the header is called.
_HEADER_RE = re.compile(r"(?i)((?:--header|-H)[=\s]+[\"']?[\w-]+\s*[:=]\s*)" + _AUTH_SCHEME + r"[^\s\"']+")
# Authorization: <scheme> <token> and a bare "Bearer <token>" anywhere.
_AUTHZ_RE = re.compile(r"(?i)(authorization\s*[:=]?\s*)" + _AUTH_SCHEME + r"[^\s\"']+")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[^\s\"']+")
# name=value / name: value where the name contains a secret word or "key" (also ?key=, --key=).
_KV_SECRET_RE = re.compile(r"(?i)([\w-]*(?:" + _SECRET_WORDS + r"|key)[\w-]*\s*[=:]\s*)" + _VALUE)
# name value (space separated): secret words anywhere, "key" only inside a -flag / --flag.
_WS_SECRET_RE = re.compile(r"(?i)((?:[\w-]*" + _SECRET_WORDS + r"[\w-]*|--?[\w-]*key[\w-]*)\s+)" + _VALUE)
# -p VALUE / -p=VALUE / -pVALUE (password flag of many clients, also written glued to the flag as
# in `mysql -pSECRET`; this also hides a harmless port, prompt or the tail of a flag like -print).
_DASH_P_RE = re.compile(r"(?<!\S)(-p(?:\s+|=)?)" + _VALUE)
_URL_USERINFO_RE = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")
_OPAQUE_RE = re.compile(r"(?=[A-Za-z0-9_\-]*[A-Za-z])(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{32,}")

# ----------------------------------------------------------------------------- helpers
def finding(did, status, value, evidence, cure=""):
    """Build one diagnosis dict.

    Input: disease id, status (OK | WARN | SICK | SKIP), the number used as evidence, a short text,
    a treatment hint. Output: {"id","status","value","evidence","cure"}; evidence is cut to 300 chars.
    Does not mask anything itself: callers pass text that is already safe."""
    return {"id": did, "status": status, "value": value, "evidence": str(evidence)[:300], "cure": cure}


def level(value, limit, warn_ratio=0.7):
    """Pure level rule: value >= limit is SICK, >= limit*warn_ratio is WARN, else OK; None is SKIP.

    Same rule as medic_scan.level, duplicated on purpose so this file imports nothing from it."""
    if value is None:
        return "SKIP"
    if value >= limit:
        return "SICK"
    if value >= limit * warn_ratio:
        return "WARN"
    return "OK"


def partial_level(value, limit, complete):
    """level() for a measurement that may be incomplete: an incomplete OK is raised to WARN.

    Input: value, limit, complete (bool). Output: status string. SICK stays SICK, SKIP stays SKIP.
    Why: a walk stopped by its time budget only proves "at least this much", never "healthy"."""
    st = level(value, limit)
    return "WARN" if (not complete and st == "OK") else st


def gb(n):
    """Bytes to gigabytes (1024**3) with one decimal."""
    return round(n / 1024.0 ** 3, 1)


def mask_secrets(text):
    """Replace anything that looks like a key or token with "***".

    Input: any string. Output: the string with these parts masked:
      - known key prefixes and JWT-shaped tokens;
      - the value of a --header / -H argument ("Name: value", with or without an auth scheme);
      - "Authorization: <scheme> <token>" and "Bearer <token>" (scheme word and token both go);
      - name=value and name: value where the name contains token, secret, password, pwd, api-key,
        auth, credential, bearer or key (so ?key=, --api-key=, FOO_TOKEN= are covered);
      - the word after such a name when separated by a space ("key" only as part of a -flag);
      - the value after -p (space or "=");
      - URL user:password parts and opaque letter+digit runs of 32+ chars.
    Heuristic on purpose: it over-masks harmless things (a port after -p, a word after "--auth-mode")
    and it does NOT promise to catch every secret format: a short secret passed as a bare positional
    argument, or glued to a flag ("-pVALUE"), is not recognised. Callers also cut the text short."""
    s = str(text or "")
    for rx in _SECRET_RES:
        s = rx.sub("***", s)
    for rx in (_HEADER_RE, _AUTHZ_RE, _BEARER_RE, _KV_SECRET_RE, _WS_SECRET_RE, _DASH_P_RE):
        s = rx.sub(lambda m: m.group(1) + "***", s)
    s = _URL_USERINFO_RE.sub(r"\1***@", s)
    s = _OPAQUE_RE.sub("***", s)
    return s


def safe_cmd(cmd, home=None, width=80):
    """Make a command line printable: home folder replaced by "~", secrets masked, cut to `width`.

    Input: command string, optional home path (defaults to this user's home), width (default 80).
    Output: at most `width` characters. Masking happens BEFORE the cut so a cut cannot expose the
    tail of a half-masked token. Does not guarantee that no private detail is left (see mask_secrets)."""
    s = str(cmd or "")
    h = HOME if home is None else home
    if h and len(h) > 1:
        s = s.replace(h, "~")
    return mask_secrets(s)[:width]


def base_name(name):
    """Normalise a process name for family matching.

    Input: "Python3.11", "node.exe", "uvx". Output: lower case, no ".exe", no trailing version
    ("python", "node", "uvx"). Does not look at the command line."""
    n = str(name or "").lower().strip()
    if n.endswith(".exe"):
        n = n[:-4]
    return re.sub(r"[\d.]+$", "", n)


def run_cmd(argv, timeout=None):
    """Run a command without a shell. Output: (returncode, stdout, stderr); (None, "", "") on failure.

    Failure = program missing, timeout, or OS error. timeout defaults to
    EXTRA_LIMITS["cmd_timeout_s"]. The child gets LC_ALL=C so its messages are in English (callers
    match on them). Never raises. Only used here for read-only queries (ps, tmux ls, screen -ls,
    docker system df)."""
    try:
        env = dict(os.environ, LC_ALL="C")
        r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout or EXTRA_LIMITS["cmd_timeout_s"], stdin=subprocess.DEVNULL,
                           env=env)
        return r.returncode, r.stdout or "", r.stderr or ""
    except Exception:
        return None, "", ""


def is_reparse_attrs(attrs):
    """Pure: True when Windows file attributes mark a reparse point (junction, symlink, mount point).

    Input: st_file_attributes as an int (0 or None where the platform has no such field).
    Output: bool. Why: a directory junction is NOT a symlink for os.DirEntry, so a walk that only
    asks is_dir(follow_symlinks=False) descends into it, counts the target again and can loop."""
    return bool((attrs or 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _entry_is_reparse(entry):
    """Thin: is this os.DirEntry a Windows reparse point? False on POSIX and when stat fails."""
    try:
        return is_reparse_attrs(getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0))
    except OSError:
        return False


def dir_size(path, budget):
    """Folder size in bytes with a time budget. Output: (bytes, complete, seconds_used, unreadable).

    Walks with an explicit stack and checks the clock on every entry. Does not follow symlinks (a root
    that is itself a symlink or junction counts as 0 bytes; a root that cannot be stat-ed counts as
    one unreadable entry) and does not descend into Windows reparse points (directory junctions, mount points); the junction
    rule is read from st_file_attributes and was not exercised on a Windows host by the author.
    complete is False when the budget ran out. unreadable counts folders that could not be listed
    and entries that could not be stat-ed (permission denied, vanished): their bytes are missing
    from the sum, so with unreadable > 0 the sum is only a lower bound and the caller must not
    report it as an exact, healthy size. Reads metadata only; changes nothing."""
    total, t0, complete, unreadable = 0, time.time(), True, 0
    try:  # a root that is itself a link or junction is not followed either: its bytes live elsewhere
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or is_reparse_attrs(getattr(st, "st_file_attributes", 0)):
            return 0, True, 0.0, 0
    except OSError:
        return 0, True, 0.0, 1
    stack = [path]
    while stack and complete:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if time.time() - t0 > budget:
                        complete = False
                        break
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if not _entry_is_reparse(e):
                                stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        unreadable += 1
        except OSError:
            unreadable += 1
    return total, complete, time.time() - t0, unreadable


def parse_etime(text):
    """Pure: turn the ps "etime" field ([[dd-]hh:]mm:ss) into seconds; None when it does not parse."""
    m = re.match(r"^(?:(?:(\d+)-)?(\d+):)?(\d+):(\d+)$", str(text or "").strip())
    if not m:
        return None
    d, h, mi, s = (int(x) if x else 0 for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + s


def parse_ps(main_text, cmd_text, now):
    """Pure: build the extra_snapshot() row shape from two `ps` outputs (the no-psutil path).

    Input: main_text = output of `ps -axo pid=,ppid=,state=,tty=,etime=,rss=,comm=` (comm last because it
    may contain spaces); cmd_text = output of `ps -axo pid=,command=`; now = epoch seconds.
    Output: list of dict(pid, ppid, name, cmd, cmd_cut, rss, create_time, status, terminal); rss is in
    bytes (ps prints kilobytes), 0 when it does not parse.
    status is "zombie" when the ps state starts with Z, otherwise the raw state letter(s);
    terminal is None for "??", "?" or "-". create_time is now minus the elapsed time (second
    resolution, 0 when etime does not parse). Lines that do not parse are skipped. A process with
    no row in cmd_text gets its comm as the command. Why it exists: a stock macOS python has no
    psutil, and without this every process detector would answer SKIP there."""
    cmds = {}
    for line in str(cmd_text or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            cmds[int(parts[0])] = parts[1]
    keep = EXTRA_LIMITS["cmd_keep_chars"]
    out = []
    for line in str(main_text or "").splitlines():
        parts = line.strip().split(None, 6)
        if len(parts) < 7 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, ppid, state, tty, etime, rss, comm = parts
        name = os.path.basename(comm.strip()).lower()
        if name.endswith(".exe"):
            name = name[:-4]
        age = parse_etime(etime)
        cmd = cmds.get(int(pid), comm)
        out.append({"pid": int(pid), "ppid": int(ppid), "name": name,
                    "cmd": cmd[:keep], "cmd_cut": len(cmd) > keep,
                    "rss": int(rss) * 1024 if rss.isdigit() else 0,
                    "create_time": (now - age) if age is not None else 0,
                    "status": "zombie" if state.upper().startswith("Z") else state.lower(),
                    "terminal": None if tty in ("??", "?", "-") else tty})
    return out


def ps_fallback_snapshot():
    """Thin wrapper: process snapshot through `ps` when psutil is missing. POSIX only.

    Output: rows in the extra_snapshot() shape, or [] on Windows, when ps is absent, fails or
    times out (the detectors then say SKIP, as before). Read-only."""
    if IS_WIN:
        return []
    rc1, main_text, _ = run_cmd(["ps", "-axo", "pid=,ppid=,state=,tty=,etime=,rss=,comm="], timeout=15)
    rc2, cmd_text, _ = run_cmd(["ps", "-axo", "pid=,command="], timeout=15)
    if rc1 != 0 or not main_text:
        return []
    return parse_ps(main_text, cmd_text if rc2 == 0 else "", time.time())


def extra_snapshot():
    """Thin wrapper: take a process snapshot richer than the main scanner's.

    Output: list of dict(pid, ppid, name, cmd, create_time, status, terminal). name is lower case
    without ".exe"; cmd is the joined command line (kept in memory for matching, never printed
    raw), cut only beyond EXTRA_LIMITS["cmd_keep_chars"], in which case the row also carries
    "cmd_cut": True so detectors that search the command do not claim a full answer; terminal is None where there is no controlling terminal or where the
    platform has no such notion (Windows). Without psutil it falls back to ps_fallback_snapshot()
    (POSIX `ps`; [] on Windows). Processes that vanish or deny
    access while being read are skipped."""
    if not psutil:
        return ps_fallback_snapshot()
    attrs = ["pid", "ppid", "name", "cmdline", "create_time", "status"]
    if hasattr(psutil.Process, "terminal"):  # POSIX only
        attrs.append("terminal")
    out = []
    for p in psutil.process_iter(attrs):
        try:
            i = p.info
            name = (i.get("name") or "").lower()
            if name.endswith(".exe"):
                name = name[:-4]
            cmd = " ".join(i.get("cmdline") or [])
            keep = EXTRA_LIMITS["cmd_keep_chars"]
            out.append({"pid": i.get("pid"), "ppid": i.get("ppid") or 0, "name": name,
                        "cmd": cmd[:keep], "cmd_cut": len(cmd) > keep,
                        "create_time": i.get("create_time") or 0,
                        "status": str(i.get("status") or "").lower(),
                        "terminal": i.get("terminal")})
        except Exception:
            continue
    return out


# ----------------------------------------------------------------------------- 1. orphans (exported)
def cut_count(procs, needle=None):
    """Pure: how many processes carry a command line that was cut (row has "cmd_cut": True).

    Input: procs; needle = optional lower-case substring the kept part of the command must contain.
    Output: int. Detectors that search command lines use it to turn an OK into "not fully counted"."""
    return sum(1 for p in procs if p.get("cmd_cut")
               and (needle is None or needle in str(p.get("cmd") or "").lower()))


def classify_orphans(procs, is_win, mcp_markers=None, now=None):
    """Pure: find agent-family processes whose launcher is gone and grade how sure we are.

    Input: procs = list of dict(pid, ppid, name, cmd, create_time, terminal); is_win; mcp_markers =
    command-line substrings that tie a process to an agent (None = AGENT_MARKERS); now = epoch
    seconds (None = time.time()).
    Output: list of {"pid", "tier", "reasons"} sorted by pid.

    Only processes of AGENT_FAMILY are considered. A process younger than
    EXTRA_LIMITS["orphan_min_age_s"] is not judged (it may still be starting; unknown age IS judged).
    POSIX rule: ppid == 1 and no controlling terminal.
    Windows rule: the parent pid is absent from the snapshot, OR the parent's creation time is later
    than the child's. Windows keeps the dead parent's pid in the child forever and reuses pids, so a
    "parent" that was created after its child is a different, unrelated process. This is the same
    test as comparing Win32_Process.CreationDate of parent and child.

    Tiers: "likely" when the command line also contains an agent marker, otherwise "unknown".
    There is NO "proven" tier: no launcher recorded the process tree, so this function can show that
    a process is parentless, never that an agent session started it.
    What it does NOT know: whether a ppid-1 process is a legitimate service (launchd/systemd units
    also have ppid 1 and no terminal; that cannot be read from the snapshot, which is why the tier,
    not the count alone, should drive any decision). Linux orphans adopted by a per-user
    "systemd --user" or another subreaper (ppid != 1) are not detected. A marker that sits beyond
    the kept part of a cut command line (row has "cmd_cut": True) is not seen: such a row gets the
    extra reason "command line cut" so an "unknown" tier is not read as "no marker"."""
    markers = tuple(m.lower() for m in (AGENT_MARKERS if mcp_markers is None else mcp_markers))
    now = time.time() if now is None else now
    by_pid = {p.get("pid"): p for p in procs}
    out = []
    for p in procs:
        pid, ppid = p.get("pid"), p.get("ppid") or 0
        if base_name(p.get("name")) not in AGENT_FAMILY:
            continue
        born = p.get("create_time") or 0
        if born and now - born < EXTRA_LIMITS["orphan_min_age_s"]:
            continue
        reasons = []
        if is_win:
            if pid in (0, 4) or ppid in (0, 4):  # children of Idle/System are system processes
                continue
            parent = by_pid.get(ppid)
            if parent is None:
                reasons.append("parent pid not running")
            else:
                pborn = parent.get("create_time") or 0
                if pborn and born and pborn > born:
                    reasons.append("parent pid reused (parent created after child)")
        else:
            if ppid == 1 and not p.get("terminal"):
                reasons.extend(["ppid 1", "no controlling terminal"])
        if not reasons:
            continue
        cmd = str(p.get("cmd") or "").lower()
        hit = [m for m in markers if m and m in cmd]
        tier = "likely" if hit else "unknown"
        if hit:
            reasons.append("agent marker: " + ", ".join(hit[:3]))
        if p.get("cmd_cut") and not hit:
            reasons.append("command line cut")
        if born:
            reasons.append("age %.1f h" % ((now - born) / 3600.0))
        out.append({"pid": pid, "tier": tier, "reasons": reasons})
    return sorted(out, key=lambda o: (o["pid"] is None, o["pid"]))


# ----------------------------------------------------------------------------- 2. PROC-08 zombies
def count_zombies(procs):
    """Pure: count processes whose status is zombie/defunct.

    Input: procs with a "status" field. Output: int, or None when no process carries a status
    (then nothing was measured). Windows has no zombie state, so the count there is 0."""
    if not procs or not any(p.get("status") for p in procs):
        return None
    return sum(1 for p in procs if str(p.get("status") or "").lower() in ("zombie", "defunct"))


def f_zombies(procs):
    """PROC-08 finding from a process list. SKIP without a usable snapshot; limit from EXTRA_LIMITS.

    Does not name the parents that fail to reap their children (the cure tells how to find them)."""
    n = count_zombies(procs)
    if n is None:
        return finding("PROC-08", "SKIP", None, "no process snapshot (psutil missing or no status field)")
    return finding("PROC-08", level(n, EXTRA_LIMITS["zombies"]), n,
                   "%d zombie/defunct processes (limit %d)" % (n, EXTRA_LIMITS["zombies"]),
                   "zombies hold no memory; find the parent that does not reap them (ps -o ppid) and "
                   "restart that parent gracefully after confirming ownership")


# ----------------------------------------------------------------------------- 3. PROC-07 tmux/screen
def parse_tmux_ls(text):
    """Pure: names of detached sessions in `tmux ls` output.

    Input: stdout text. Output: list of session names for lines that look like "name: N windows ..."
    and do not contain "(attached)". Lines of any other shape (errors, blanks) are ignored."""
    out = []
    for line in str(text or "").splitlines():
        m = re.match(r"^(.+?):\s+\d+\s+windows?\b", line.strip())
        if m and "(attached)" not in line:
            out.append(m.group(1))
    return out


def parse_screen_ls(text):
    """Pure: names of detached sessions in `screen -ls` output.

    Input: stdout text. Output: list of "pid.name" ids for lines that contain "(Detached)".
    Dead sessions ("(Dead ???)") and attached ones are not counted."""
    out = []
    for line in str(text or "").splitlines():
        if "(Detached)" in line:
            parts = line.split()
            if parts:
                out.append(parts[0])
    return out


def f_detached_sessions(tmux_text, screen_text, failed=()):
    """PROC-07 finding. Pure.

    Input: tmux_text / screen_text = command output, or None when that tool is not installed or its
    query failed; failed = names of installed tools whose query timed out, could not run, or
    answered with an error that is not "there are no sessions".
    Output: SKIP when neither tool gave an answer; otherwise the count of detached sessions graded
    against EXTRA_LIMITS["detached_sessions"], raised from OK to WARN when one tool failed.
    Does not print session names (they may carry project names) and does not know what runs inside."""
    if tmux_text is None and screen_text is None:
        why = "query failed: " + ", ".join(failed) if failed else "neither tmux nor screen is installed"
        return finding("PROC-07", "SKIP", None, why)
    nt = len(parse_tmux_ls(tmux_text)) if tmux_text is not None else 0
    ns = len(parse_screen_ls(screen_text)) if screen_text is not None else 0
    n = nt + ns
    st = partial_level(n, EXTRA_LIMITS["detached_sessions"], not failed)
    ev = "%d detached sessions (tmux %d, screen %d; limit %d)" % (n, nt, ns, EXTRA_LIMITS["detached_sessions"])
    if failed:
        ev += "; not fully counted: " + ", ".join(failed) + " did not answer"
    return finding("PROC-07", st, n, ev,
                   "attach and look first (tmux attach -t NAME / screen -r ID); end a session from "
                   "inside once its work is confirmed done")


def session_answer(tool, rc, out, err):
    """Pure: turn one `tmux ls` / `screen -ls` result into its session text, or None = query failed.

    Input: tool ("tmux" or "screen"), return code (None = could not run / timed out), stdout, stderr
    (messages in the C locale).
    tmux: rc 0 -> stdout. A non-zero rc is a valid EMPTY answer only when stderr says that no server
    exists ("no server running", "no sessions", or "error connecting ... No such file or
    directory"); any other error (permission denied on the socket, broken TMUX_TMPDIR) is a failure.
    screen: it exits non-zero both with and without sessions depending on the version, so the rc is
    not used; the answer is valid when stdout carries its own summary line (contains "Socket": "No
    Sockets found in ...", "1 Socket in ..."); anything else is a failure.
    Message matching is by substring; a tmux or screen version with different wording is reported
    as failed (WARN/SKIP), never as an empty OK."""
    if rc is None:
        return None
    if tool == "tmux":
        if rc == 0:
            return out
        e = (err or "").lower()
        if ("no server running" in e or "no sessions" in e
                or ("error connecting" in e and "no such file or directory" in e)):
            return ""
        return None
    return out if "socket" in (out or "").lower() else None


def _collect_sessions():
    """Thin wrapper: ask tmux and screen for their session lists (read-only).

    Output: (tmux_text_or_None, screen_text_or_None, failed_list). None = tool not installed or its
    query failed (failed tools are named in the list); session_answer() decides which results count
    as a valid answer. Each command runs with the timeout EXTRA_LIMITS["cmd_timeout_s"]."""
    failed = []
    texts = []
    for tool, argv in (("tmux", ["tmux", "ls"]), ("screen", ["screen", "-ls"])):
        if not shutil.which(tool):
            texts.append(None)
            continue
        text = session_answer(tool, *run_cmd(argv))
        if text is None:
            failed.append(tool)
        texts.append(text)
    return texts[0], texts[1], failed


# ----------------------------------------------------------------------------- 4. RAM-04 duplicate MCP
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TMP_RES = (re.compile(r"(?:/private)?/tmp/\S+"), re.compile(r"/var/folders/\S+"),
            re.compile(r"/var/tmp/\S+"), re.compile(r"(?i)[a-z]:\\\S*?\\temp\\\S+"))
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{12,}\b")
_PORT_RE = re.compile(r":\d{2,5}\b")
_NUM_RE = re.compile(r"(?<![\w.@-])\d{2,}(?![\w.])")
# the value of a --port / --pid style flag is a launch number whatever its length ("--port 7")
_PORT_FLAG_RE = re.compile(r"(?i)(--?(?:port|pid|ppid)(?:=|\s+))\d+(?![\w.])")


def normalise_mcp_cmd(cmd):
    """Pure: reduce a command line to the identity of the server it starts.

    Input: command string. Output: the string with uuid-like tokens, temp paths, long hex tokens,
    ":port" suffixes, the value of a --port/--pid/--ppid flag and standalone numbers of two or more
    digits (pids, ports) replaced by placeholders and whitespace
    collapsed, so two launches of the same server compare equal. Version numbers inside a package
    name (pkg@1.2.3) are kept, so different versions stay different servers.
    The result may still contain secrets: it is a grouping key and must not be printed raw."""
    s = str(cmd or "")
    s = _UUID_RE.sub("<uuid>", s)
    for rx in _TMP_RES:
        s = rx.sub("<tmp>", s)
    s = _HEX_RE.sub("<hex>", s)
    s = _PORT_RE.sub(":<n>", s)
    s = _PORT_FLAG_RE.sub(r"\1<n>", s)
    s = _NUM_RE.sub("<n>", s)
    return " ".join(s.split())


def duplicate_mcp(procs):
    """Pure: find MCP servers that run in several identical copies.

    Input: procs with pid, ppid, cmd. Output: dict(max_copies, duplicated, total, sample) where
    max_copies = the largest number of processes sharing one normalised command, duplicated = how
    many distinct servers have 2+ copies, total = MCP processes counted, sample = one raw command
    of the most-copied server (caller must pass it through safe_cmd).
    An MCP process = command line contains "mcp" (case-insensitive); that substring can also match
    unrelated programs, so read the sample. A child whose parent has the very same normalised
    command (a launcher re-executing itself) is counted once with its parent.
    Does not know whether copies are wanted (one server per open agent session is normal).
    Commands that were cut in the snapshot (cmd_cut) are compared on their kept part only, so two
    servers that differ beyond it would be merged; f_duplicate_mcp reports that case."""
    keyed = {}
    for p in procs:
        cmd = str(p.get("cmd") or "")
        if "mcp" in cmd.lower():
            keyed[p.get("pid")] = (normalise_mcp_cmd(cmd), cmd, p.get("ppid"))
    groups = {}
    for pid, (key, cmd, ppid) in keyed.items():
        parent = keyed.get(ppid)
        if parent is not None and parent[0] == key and ppid != pid:
            continue  # same server re-executed by its own launcher
        groups.setdefault(key, []).append(cmd)
    if not groups:
        return {"max_copies": 0, "duplicated": 0, "total": 0, "sample": ""}
    top = max(groups.values(), key=len)
    return {"max_copies": len(top), "duplicated": sum(1 for g in groups.values() if len(g) > 1),
            "total": sum(len(g) for g in groups.values()), "sample": top[0] if len(top) > 1 else ""}


def f_duplicate_mcp(procs):
    """RAM-04 finding from a process list. SKIP on an empty snapshot; limit = copies of one server.

    An OK becomes WARN "not fully counted" when an MCP command line was cut in the snapshot (the
    grouping then compared only the kept part). The sample command is printed through safe_cmd."""
    if not procs:
        return finding("RAM-04", "SKIP", None, "no process snapshot (psutil missing)")
    d = duplicate_mcp(procs)
    cut = cut_count(procs, "mcp")
    ev = "largest group %d identical copies, %d servers duplicated, %d MCP processes (limit %d copies)" % (
        d["max_copies"], d["duplicated"], d["total"], EXTRA_LIMITS["mcp_copies"])
    if cut:
        ev += "; not fully counted (%d command lines cut)" % cut
    if d["sample"]:
        ev += "; e.g. " + safe_cmd(d["sample"])
    return finding("RAM-04", partial_level(d["max_copies"], EXTRA_LIMITS["mcp_copies"], not cut),
                   d["max_copies"], ev,
                   "close the agent sessions you no longer use (each starts its own servers); stop a "
                   "leftover copy gracefully only after confirming which session owns it; never kill by name")


# ----------------------------------------------------------------------------- 5. BRW-06 debug port
_DEBUG_PORT_RE = re.compile(r"--remote-debugging-port(?:=|\s+)(\d+)")
# Chromium/Electron child processes repeat the parent's flags; they are told apart by --type=<role>.
_BROWSER_HELPER_RE = re.compile(
    r"--type=(?:renderer|gpu-process|utility|zygote|broker|ppapi|ppapi-broker|crashpad-handler|"
    r"sandbox-ipc|nacl-loader|service)(?![\w-])")


def debug_ports(procs):
    """Pure: processes started with a fixed remote debugging port.

    Input: procs with cmd. Output: sorted list with ONE entry per process: its port N from
    --remote-debugging-port=N where N != 0. Two processes on the same port give two entries (the
    list length is the number of processes, not of distinct ports). Port 0 means "pick a random free
    port", which automation tools use and which is far harder to guess, so it is not counted.
    Browser helper processes (--type=renderer, gpu-process, utility, zygote and the like) are
    skipped so one browser counts once; any other --type= value (for example --type=module) does
    not hide a process.
    Does not test whether the port really accepts connections or on which interface it listens, and
    sees only the part of a command line the snapshot kept (see cut_count)."""
    out = []
    for p in procs:
        cmd = str(p.get("cmd") or "")
        if _BROWSER_HELPER_RE.search(cmd):
            continue
        m = _DEBUG_PORT_RE.search(cmd)
        if m and int(m.group(1)) != 0:
            out.append(int(m.group(1)))
    return sorted(out)


def f_debug_ports(procs):
    """BRW-06 finding: value = number of processes with a fixed debug port.

    0 = OK, any = WARN, EXTRA_LIMITS["debug_ports_sick"] or more = SICK; SKIP on an empty snapshot.
    A 0 is raised to WARN "not fully counted" when some command line was cut in the snapshot,
    because the flag may sit in the part that was not kept."""
    if not procs:
        return finding("BRW-06", "SKIP", None, "no process snapshot (psutil missing)")
    ports = debug_ports(procs)
    n = len(ports)
    cut = cut_count(procs)
    st = "SICK" if n >= EXTRA_LIMITS["debug_ports_sick"] else ("WARN" if (n or cut) else "OK")
    ev = "%d processes with a fixed debug port" % n
    if ports:
        ev += ": " + ", ".join(str(x) for x in sorted(set(ports))[:10])
    if cut:
        ev += "; not fully counted (%d command lines cut)" % cut
    return finding("BRW-06", st, n, ev,
                   "any local program can drive a browser through this port (cookies, sessions); close "
                   "that browser window normally when the automation is done, and prefer port 0 or a pipe")


# ----------------------------------------------------------------------------- 6. SEC-10 wide listeners
WIDE_ADDRS = ("0.0.0.0", "::", "::0", "*")


def wide_listeners(conns, procs):
    """Pure: listening sockets of server-family processes bound to every interface.

    Input: conns = list of dict(pid, ip, port) for sockets in LISTEN state; procs = snapshot giving
    pid -> name. Output: list of {"pid","name","port"}, one per (pid, port) (an IPv4 and an IPv6
    bind of the same port count once), sorted by port.
    Only SERVER_FAMILY names are reported. Does not check firewall rules, so "bound to all
    interfaces" means reachable from the network only if nothing else blocks it."""
    names = {p.get("pid"): base_name(p.get("name")) for p in procs}
    seen = {}
    for c in conns:
        name = names.get(c.get("pid"))
        if name in SERVER_FAMILY and str(c.get("ip")) in WIDE_ADDRS:
            seen[(c.get("pid"), c.get("port"))] = {"pid": c.get("pid"), "name": name, "port": c.get("port")}
    return sorted(seen.values(), key=lambda r: (r["port"] or 0, r["pid"] or 0))


def f_wide_listeners(conns, procs, complete=True):
    """SEC-10 finding. Pure.

    Input: conns (or None when sockets could not be read at all), procs, complete = False when some
    processes denied access. Output: SKIP for conns None; else count vs EXTRA_LIMITS["wide_listeners"],
    with an incomplete OK raised to WARN."""
    if conns is None:
        return finding("SEC-10", "SKIP", None, "cannot read listening sockets (psutil missing or permission denied)")
    rows = wide_listeners(conns, procs)
    n = len(rows)
    ev = "%d agent-family servers listen on all interfaces (limit %d)" % (n, EXTRA_LIMITS["wide_listeners"])
    if rows:
        ev += ": " + ", ".join("%s:%s" % (r["name"], r["port"]) for r in rows[:8])
    if not complete:
        ev += "; not fully counted (some processes denied access)"
    return finding("SEC-10", partial_level(n, EXTRA_LIMITS["wide_listeners"], complete), n, ev,
                   "rebind dev servers to 127.0.0.1 (--host 127.0.0.1); stop a forgotten server "
                   "gracefully after confirming which session owns it; never kill by name")


def _collect_listeners(procs):
    """Thin wrapper: read TCP sockets in LISTEN state. Output: (conns_or_None, complete).

    Tries the system-wide table first (psutil.net_connections, kind tcp). Where that needs elevated
    rights (macOS), falls back to asking each server-family process of the snapshot; processes that
    deny access make the result incomplete, and if every one denies, the result is None (SKIP).
    Opens no socket and sends nothing."""
    if not psutil:
        return None, False

    def rows(pid, items):
        return [{"pid": pid if pid is not None else getattr(c, "pid", None), "ip": c.laddr[0], "port": c.laddr[1]}
                for c in items if c.status == psutil.CONN_LISTEN and c.laddr]

    try:
        return rows(None, psutil.net_connections(kind="tcp")), True
    except (psutil.AccessDenied, PermissionError):
        pass
    except Exception:
        return None, False
    out, measured, denied = [], 0, 0
    for p in procs:
        if base_name(p.get("name")) not in SERVER_FAMILY:
            continue
        try:
            pr = psutil.Process(p["pid"])
            fn = getattr(pr, "net_connections", None) or pr.connections
            out.extend(rows(p["pid"], fn(kind="tcp")))
            measured += 1
        except (psutil.AccessDenied, PermissionError):
            denied += 1
        except Exception:
            continue
    if denied and not measured:
        return None, False
    return out, denied == 0


# ----------------------------------------------------------------------------- 7. AUTO-06 profile rot
_POSIX_PATH_RE = re.compile(r"^\s*(?:export\s+|typeset\s+-x\s+|declare\s+-x\s+)?PATH=(.*)$")
_ZSH_PATH_RE = re.compile(r"^\s*(?:export\s+)?path\+?=\((.*?)\)")
_PS_PATH_RE = re.compile(r"(?i)\$env:path\b")
_QUOTED_RE = re.compile(r"\"([^\"]*)\"|'([^']*)'")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PS_COLON_RE = re.compile(r"(?i)(?<!env):")          # a ":" that is not the one inside $env:NAME
_PS_HOME_RE = re.compile(r"(?i)\$\{?env:(?:userprofile|home)\}?|\$home\b")
_MSYS_DRIVE_RE = re.compile(r"^/([A-Za-z])(?:/(.*))?$")
_BG_AMP_RE = re.compile(r"(?<![&>|<;\\])&(?![&>])")   # a lone "&": not &&, >&, &>, <&, |&, ;&, \&
_BG_TRAILING_RE = re.compile(r"(?<![&>|<])&[!|]?\s*(?:disown\b.*)?$")
_BG_RES = (
    ("nohup", re.compile(r"(?i)(?:^|[\s;|({])nohup\s")),
    ("Start-Process", re.compile(r"(?i)\bstart-process\b")),
    ("start /b", re.compile(r"(?i)\bstart\s+(?:\"[^\"]*\"\s+)?/b\b")),
)


def _strip_comment(line):
    """Pure: cut a trailing "# comment" off one profile line, respecting quotes.

    A "#" starts a comment only outside single and double quotes and only at the start of the line
    or after whitespace, so "/tmp/a #b" inside quotes and "$#" / "a#b" are kept. Backslash escapes
    of quotes are not interpreted (a rare \\" inside a string can end the quote early here)."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line


def _shell_word(val):
    """Pure: the first shell word of `val` with its quotes removed.

    Reads up to the first unquoted whitespace, ";", "&" or "|" (so `a:b; export X=1` gives "a:b")
    and drops the quote characters (so `"$HOME/bin":$PATH` gives "$HOME/bin:$PATH"). No expansion."""
    out, quote = [], ""
    for ch in val:
        if quote:
            if ch == quote:
                quote = ""
            else:
                out.append(ch)
        elif ch in "\"'":
            quote = ch
        elif ch.isspace() or ch in ";&|":
            break
        else:
            out.append(ch)
    return "".join(out)


def _path_entries(line, is_powershell):
    """Pure: PATH directory strings written on one profile line, or [] when the line sets no PATH.

    Understands `export PATH=a:b`, `PATH=a:b` (first shell word only, quotes removed), zsh
    `path+=(a b)` / `path=(a b)` and, for PowerShell, quoted strings on a line that mentions
    $env:PATH. PowerShell pieces are split on ";"; a piece that is not a drive path is also split on
    ":" (the POSIX separator), except the ":" that belongs to a $env:NAME variable, so
    "$env:USERPROFILE\\bin" stays one entry. Entries are returned unexpanded; the caller filters and
    expands them."""
    if is_powershell:
        if not _PS_PATH_RE.search(line):
            return []
        out = []
        for a, b in _QUOTED_RE.findall(line):
            for piece in (a or b).split(";"):
                piece = piece.strip()
                if _DRIVE_RE.match(piece):
                    out.append(piece)
                else:
                    out.extend(x.strip() for x in _PS_COLON_RE.split(piece))
        return [e for e in out if ("/" in e or "\\" in e or e.startswith("~"))]
    m = _ZSH_PATH_RE.match(line)
    if m:
        return [e.strip("\"'") for e in m.group(1).split()]
    m = _POSIX_PATH_RE.match(line)
    if not m:
        return []
    return _shell_word(m.group(1).strip()).split(":")


def _background_kind(line, is_powershell):
    """Pure: the kind of background launch on one comment-free profile line, or "" for none.

    Kinds: "nohup", "Start-Process", "start /b", "background &". For POSIX shells a lone "&"
    anywhere outside quotes counts (`foo &`, `(foo &)`, `{ foo & }`, `foo & bar`, `foo &!`,
    `foo & disown`); a keyword or "&" inside a quoted string does not count
    (`echo "use nohup"`), while a quoted argument after the keyword still does
    (`Start-Process "worker.exe"`); "&&", ">&", "&>", "<&", "|&", ";&" and "\\&" do not. For PowerShell only a "&"
    at the end of the line counts, because a leading "&" is its call operator."""
    bare = _QUOTED_RE.sub('""', line)  # words inside a quoted string start nothing
    for kind, rx in _BG_RES:
        if rx.search(bare):
            return kind
    if is_powershell:
        return "background &" if _BG_TRAILING_RE.search(line) else ""
    return "background &" if _BG_AMP_RE.search(bare) else ""


def profile_problems(text, exists, home=None, is_powershell=False, msys=False):
    """Pure: count the rot in one shell profile.

    Input: text = file content; exists = callable(path) -> bool (injected so tests need no disk);
    home = home folder used to expand "~" and $HOME (None = this user's home); is_powershell = parse
    as a PowerShell profile; msys = the text is a POSIX-shell profile on Windows (Git Bash, MSYS2),
    whose paths live in a virtual root the native `exists` cannot see.
    Output: {"dead_paths": [directories added to PATH that do not exist],
             "background": [kind of each line that launches a background program]}.

    (a) PATH entries: only "~", $HOME and ${HOME} are expanded (in PowerShell also $env:USERPROFILE
        and $env:HOME, any letter case). Ignored, because their real location is unknown here:
        an entry that still contains another variable, a command substitution, a glob or a %VAR%;
        $PATH itself and empty pieces; a relative entry (it depends on the shell's current folder);
        with msys=True every POSIX-absolute entry except "/c/..." drive paths, which are checked as
        "C:/...". Each dead directory is listed once.
    (b) background launches: see _background_kind. One line counts once.
    Comment lines (first non-blank char "#") are ignored and a trailing "# comment" outside quotes
    is cut off.
    Does NOT execute or source anything, does not follow `source other_file`, does not understand
    PowerShell block comments or lines continued with a backslash, and cannot tell a line inside a
    function body (which does not run at shell start) from a top-level line, so such lines may be
    over-counted."""
    home = HOME if home is None else home
    dead, background = [], []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = _strip_comment(line)
        for entry in _path_entries(line, is_powershell):
            e = entry.strip().strip("\"'")
            if not e:
                continue
            if e == "~" or e.startswith("~/") or e.startswith("~\\"):
                e = home + e[1:]
            if is_powershell:
                e = _PS_HOME_RE.sub(lambda m: home, e)
            else:
                e = e.replace("${HOME}", home).replace("$HOME", home)
            if any(ch in e for ch in "$`%()*?{}"):
                continue  # unexpanded variable (also $PATH itself), substitution or glob
            if msys and e.startswith("/"):
                m = _MSYS_DRIVE_RE.match(e)
                if not m:
                    continue  # /usr/bin, /mingw64/bin: inside the MSYS root, not checkable natively
                e = "%s:/%s" % (m.group(1).upper(), m.group(2) or "")
            if not (e.startswith("/") or e.startswith("\\") or _DRIVE_RE.match(e)):
                continue  # relative entry
            if not exists(e) and e not in dead:
                dead.append(e)
        kind = _background_kind(line, is_powershell)
        if kind:
            background.append(kind)
    return {"dead_paths": dead, "background": background}


def decode_profile(data):
    """Pure: bytes of a profile file -> text.

    UTF-16 with a byte order mark, UTF-8 with or without one, and BOM-less UTF-16LE (recognised by
    NUL bytes in at least a third of the odd positions, the shape of mostly-ASCII text) are decoded
    as such; undecodable bytes become replacement characters. Why: Windows PowerShell 5 writes
    profiles as UTF-16LE by default, and read as UTF-8 such a file matches nothing and looks clean.
    Other legacy encodings (ANSI code pages) are read as UTF-8 with replacements, which keeps the
    ASCII parts (paths, keywords) intact."""
    data = bytes(data or b"")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", errors="replace")
    odd = data[1::2]
    if odd and odd.count(b"\x00") * 3 >= len(odd):
        return data.decode("utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


def profile_files(home=None, is_win=None):
    """Pure: list of (path, is_powershell) for the shell profiles this detector reads.

    POSIX shells: ~/.zshrc ~/.zprofile ~/.bashrc ~/.bash_profile ~/.profile. PowerShell: the
    CurrentUser profiles of PowerShell 7 and Windows PowerShell 5 under Documents on Windows, and
    under ~/.config/powershell elsewhere. Does not cover a Documents folder redirected to a cloud
    drive, system-wide profiles (/etc/profile, AllUsers) or fish/nushell configs."""
    home = HOME if home is None else home
    is_win = IS_WIN if is_win is None else is_win
    out = [(os.path.join(home, n), False) for n in (".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".profile")]
    if is_win:
        roots = [os.path.join(home, "Documents", "PowerShell"), os.path.join(home, "Documents", "WindowsPowerShell")]
    else:
        roots = [os.path.join(home, ".config", "powershell")]
    for r in roots:
        for n in ("Microsoft.PowerShell_profile.ps1", "profile.ps1"):
            out.append((os.path.join(r, n), True))
    return out


def f_profile_rot(results, unreadable=0):
    """AUTO-06 finding. Pure.

    Input: results = list of (file_label, profile_problems() dict) for profiles that exist and were
    read; unreadable = number of existing profiles that could not be read.
    Output: value = dead PATH entries + background launches over all profiles, graded against
    EXTRA_LIMITS["profile_problems"]; an OK with unreadable profiles becomes WARN; SKIP when nothing
    could be read but profiles exist. No profile at all is a measured 0 (OK).
    Evidence names files and counts only, never the profile lines (they can hold secrets)."""
    if not results and unreadable:
        return finding("AUTO-06", "SKIP", None, "%d shell profiles exist but could not be read" % unreadable)
    dead = sum(len(r["dead_paths"]) for _, r in results)
    bg = sum(len(r["background"]) for _, r in results)
    n = dead + bg
    per = ["%s: %d dead PATH, %d background" % (label, len(r["dead_paths"]), len(r["background"]))
           for label, r in results if r["dead_paths"] or r["background"]]
    ev = "%d problems in %d profiles (%d dead PATH entries, %d background launches; limit %d)" % (
        n, len(results), dead, bg, EXTRA_LIMITS["profile_problems"])
    if per:
        ev += "; " + "; ".join(per[:5])
    if unreadable:
        ev += "; not fully counted (%d unreadable)" % unreadable
    return finding("AUTO-06", partial_level(n, EXTRA_LIMITS["profile_problems"], not unreadable), n, ev,
                   "back up the profile, then comment out (do not delete) dead PATH lines and background "
                   "launches; open a new shell to verify before removing anything")


def _collect_profiles():
    """Thin wrapper: read the existing shell profiles and run profile_problems on each.

    Output: (results, unreadable) as f_profile_rot expects. Reads at most
    EXTRA_LIMITS["profile_max_bytes"] of each file as bytes and decodes them with decode_profile;
    labels are file names without the home folder. On Windows the POSIX-shell profiles are parsed
    with msys=True (their /usr/bin style entries cannot be checked with the native os.path.isdir)."""
    results, unreadable = [], 0
    for path, is_ps in profile_files():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as fh:
                text = decode_profile(fh.read(EXTRA_LIMITS["profile_max_bytes"]))
        except OSError:
            unreadable += 1
            continue
        label = os.path.basename(path) if not is_ps else os.path.join(os.path.basename(os.path.dirname(path)),
                                                                      os.path.basename(path))
        results.append((label, profile_problems(text, os.path.isdir, is_powershell=is_ps,
                                                msys=IS_WIN and not is_ps)))
    return results, unreadable


# ----------------------------------------------------------------------------- 8. DISK-17 worktrees
WORKTREE_ROOTS = (".claude", ".codex", ".cursor")


def f_worktrees(count, size_bytes, complete, roots_found, unreadable=0, unreadable_inside=0):
    """DISK-17 finding. Pure.

    Input: count = entries directly under the worktree folders; size_bytes = their summed size;
    complete = False when the size walk hit its time budget; roots_found = how many worktree folders
    exist; unreadable = worktree folders that could not be listed at all; unreadable_inside =
    folders or files deeper inside that could not be read while sizing.
    Output: status from the entry count vs EXTRA_LIMITS["worktrees"]; an OK becomes WARN when the
    size was not fully counted or anything was unreadable (the size is then printed as ">="); SKIP
    when folders exist but none could be listed. No worktree folder at all is a measured 0 (OK).
    Does not know whether a worktree still has uncommitted work: that is the cure's first step."""
    if unreadable and unreadable >= roots_found:
        return finding("DISK-17", "SKIP", None, "worktree folders exist but could not be listed")
    whole = complete and not unreadable and not unreadable_inside
    ev = "%d worktree entries in %d folders, %s%s GB (limit %d entries)" % (
        count, roots_found, "" if whole else ">= ", gb(size_bytes), EXTRA_LIMITS["worktrees"])
    if not whole:
        why = []
        if not complete:
            why.append("time budget")
        if unreadable or unreadable_inside:
            why.append("%d unreadable" % (unreadable + unreadable_inside))
        ev += "; not fully counted (%s)" % ", ".join(why)
    return finding("DISK-17", partial_level(count, EXTRA_LIMITS["worktrees"], whole), count, ev,
                   "for each entry run git status and git worktree list in its repository; keep any with "
                   "uncommitted work, remove finished ones with git worktree remove (not rm)")


def _collect_worktrees(home=None, budget=None):
    """Thin wrapper: list and size ~/.claude/worktrees, ~/.codex/worktrees, ~/.cursor/worktrees.

    Output: (count, size_bytes, complete, roots_found, unreadable, unreadable_inside). One shared
    time budget (EXTRA_LIMITS["size_budget_s"]) covers all folders; when it runs out the remaining
    folders are still counted but not sized and complete is False. Symlinks and Windows junctions
    are not followed (see dir_size)."""
    home = HOME if home is None else home
    left = EXTRA_LIMITS["size_budget_s"] if budget is None else budget
    count = size = roots_found = unreadable = inside = 0
    complete = True
    for agent in WORKTREE_ROOTS:
        root = os.path.join(home, agent, "worktrees")
        if not os.path.isdir(root):
            continue
        roots_found += 1
        try:
            count += len(os.listdir(root))
        except OSError:
            unreadable += 1
            continue
        if left <= 0:
            complete = False
            continue
        n, ok, used, bad = dir_size(root, left)
        size += n
        left -= used
        inside += bad
        complete = complete and ok
    return count, size, complete, roots_found, unreadable, inside


# ----------------------------------------------------------------------------- 9. DISK-18 agent temp
def agent_temp_candidates(is_win, uid, temp_dir, win_matches=()):
    """Pure: folders where agents drop task and temp output.

    Input: is_win; uid (POSIX user id, may be None); temp_dir = the user's temp folder on Windows;
    win_matches = entries already found by the glob temp_dir\\claude* (injected).
    Output: POSIX -> ["/private/tmp/claude-<uid>", "/tmp/claude-<uid>"] ([] without a uid);
    Windows -> the given matches. Does not check that the paths exist and does not resolve the
    /tmp -> /private/tmp link (the wrapper de-duplicates by real path)."""
    if is_win:
        return list(win_matches)
    if uid is None:
        return []
    return ["/private/tmp/claude-%s" % uid, "/tmp/claude-%s" % uid]


def f_agent_temp(size_bytes, complete, found, unreadable=0, roots_unreadable=0):
    """DISK-18 finding. Pure.

    Input: size_bytes summed over the found folders; complete = False when the time budget cut the
    walk; found = number of existing folders (None = the location could not be determined);
    unreadable = folders or files inside them that could not be read; roots_unreadable = found
    folders that could not be listed at all.
    Output: SKIP for found None and when every found folder is unlistable (nothing was measured);
    else GB vs EXTRA_LIMITS["agent_temp_gb"], where an OK becomes WARN "not fully counted" when the
    budget ran out or anything was unreadable (the size is then printed as ">=").
    No such folder is a measured 0 (OK)."""
    if found is None:
        return finding("DISK-18", "SKIP", None, "cannot determine the agent temp folder on this system")
    if found and roots_unreadable >= found:
        return finding("DISK-18", "SKIP", None,
                       "%d agent temp folders exist but could not be listed (permission denied)" % found)
    g = gb(size_bytes)
    bad = unreadable + roots_unreadable
    whole = complete and not bad
    ev = "%s%s GB of agent task/temp output in %d folders (limit %s GB)" % (
        "" if whole else ">= ", g, found, EXTRA_LIMITS["agent_temp_gb"])
    if not whole:
        why = []
        if not complete:
            why.append("time budget")
        if bad:
            why.append("%d unreadable" % bad)
        ev += "; not fully counted (%s)" % ", ".join(why)
    return finding("DISK-18", partial_level(g, EXTRA_LIMITS["agent_temp_gb"], whole), g, ev,
                   "close finished agent sessions first (running ones still write here); then move old "
                   "task folders to the trash rather than deleting, newest last")


def size_agent_temp(cands, budget):
    """Size a list of candidate paths. Output: (size_bytes, complete, found, unreadable, roots_unreadable).

    Takes the paths as input so a test can point it at a temp folder. Paths are de-duplicated by
    real path (on macOS /tmp is a link to /private/tmp); missing ones are skipped; a plain file
    counts with its own size; folders are walked with dir_size under one shared time budget. A
    folder that cannot be listed at all is counted in roots_unreadable and adds no bytes.
    Reads metadata only."""
    left = budget
    seen, size, complete, found, unreadable, roots_unreadable = set(), 0, True, 0, 0, 0
    for c in cands:
        real = os.path.realpath(c)
        if real in seen or not os.path.lexists(real):
            continue
        seen.add(real)
        found += 1
        if not os.path.isdir(real):
            try:
                size += os.lstat(real).st_size
            except OSError:
                unreadable += 1
            continue
        try:
            with os.scandir(real):
                pass
        except OSError:
            roots_unreadable += 1
            continue
        if left <= 0:
            complete = False
            continue
        n, ok, used, bad = dir_size(real, left)
        size += n
        left -= used
        unreadable += bad
        complete = complete and ok
    return size, complete, found, unreadable, roots_unreadable


def _collect_agent_temp(budget=None):
    """Thin wrapper: size the agent temp folders.

    Output: (size_bytes, complete, found_or_None, unreadable, roots_unreadable) for f_agent_temp.
    POSIX: /private/tmp/claude-<uid> and /tmp/claude-<uid>. Windows: every %TEMP%\\claude* entry.
    One shared time budget (EXTRA_LIMITS["size_budget_s"]). found is None when neither a uid nor a
    temp folder is known."""
    left = EXTRA_LIMITS["size_budget_s"] if budget is None else budget
    if IS_WIN:
        temp = os.environ.get("TEMP") or os.environ.get("TMP")
        if not temp:
            return 0, False, None, 0, 0
        cands = agent_temp_candidates(True, None, temp, glob.glob(os.path.join(temp, "claude*")))
    else:
        uid = os.getuid() if hasattr(os, "getuid") else None
        if uid is None:
            return 0, False, None, 0, 0
        cands = agent_temp_candidates(False, uid, None)
    return size_agent_temp(cands, left)


# ----------------------------------------------------------------------------- 10. DISK-14 docker
_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kKMGTP]?i?[bB])(?![\w.,])")
_UNIT = {"b": 1.0, "kb": 1e3, "mb": 1e6, "gb": 1e9, "tb": 1e12, "pb": 1e15,
         "kib": 1024.0, "mib": 1024.0 ** 2, "gib": 1024.0 ** 3, "tib": 1024.0 ** 4, "pib": 1024.0 ** 5}


def parse_docker_df(text):
    """Pure: total reclaimable space from `docker system df --format {{json .}}`.

    Input: stdout text, one JSON object per line with a "Reclaimable" field like "1.2GB (52%)".
    Output: gigabytes (10**9 bytes, the unit docker prints) as float rounded to one decimal, or None
    when nothing was measured: no row parsed, or ANY row's Reclaimable value is not a plain
    "<number><unit>" at its start (for example "1,5GB"), because a sum that silently drops or
    half-reads a row would be reported as a healthy total. Lines that are not JSON objects are
    ignored (docker prints warnings there)."""
    total, parsed = 0.0, 0
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or "Reclaimable" not in row:
            continue
        m = _SIZE_RE.match(str(row.get("Reclaimable", "")))
        if not m:
            return None
        total += float(m.group(1)) * _UNIT.get(m.group(2).lower(), 1.0)
        parsed += 1
    return round(total / 1e9, 1) if parsed else None


def f_docker(text, state="ok"):
    """DISK-14 finding. Pure.

    Input: text = docker output; state = "ok", "absent" (docker not installed) or "failed" (daemon
    not running, timeout, error). Output: SKIP unless state is ok and the output parses; else
    reclaimable GB vs EXTRA_LIMITS["docker_reclaimable_gb"].
    "Reclaimable" is docker's own estimate; it includes stopped containers and unused volumes that
    may still hold data someone wants."""
    if state != "ok":
        return finding("DISK-14", "SKIP", None,
                       "docker is not installed" if state == "absent" else "docker did not answer (not running or timed out)")
    g = parse_docker_df(text)
    if g is None:
        return finding("DISK-14", "SKIP", None, "docker output could not be parsed")
    return finding("DISK-14", level(g, EXTRA_LIMITS["docker_reclaimable_gb"]), g,
                   "%s GB reclaimable in docker (limit %s GB)" % (g, EXTRA_LIMITS["docker_reclaimable_gb"]),
                   "start with docker builder prune and docker image prune (dangling only); check volumes "
                   "by hand before any volume prune, their data does not come back")


def _collect_docker():
    """Thin wrapper: run `docker system df --format {{json .}}` (read-only; timeout
    EXTRA_LIMITS["cmd_timeout_s"]).

    Output: (text, state) for f_docker. Does not start the docker daemon."""
    if not shutil.which("docker"):
        return "", "absent"
    rc, out, _err = run_cmd(["docker", "system", "df", "--format", "{{json .}}"])
    if rc != 0:
        return "", "failed"
    return out, "ok"


# ----------------------------------------------------------------------------- 11. SHELL-03 store stub
def f_store_python(is_win, resolved):
    """SHELL-03 finding. Pure.

    Input: is_win; resolved = list of (command_name, resolved_path_or_None) for "python3" and
    "python" as the PATH search finds them.
    Output: SKIP off Windows; WARN when ANY of the commands resolves into a folder NAMED WindowsApps (a whole
    path component, so "WindowsAppsBackup" is a regular install; the
    Microsoft Store stub, which opens the Store or exits silently instead of running Python, so
    agent commands fail in confusing ways), even if another command is a real install; value = how
    many commands are stubs; OK otherwise, including "no python on PATH".
    Does not run the interpreter, so a real Store-installed Python in WindowsApps is also flagged."""
    if not is_win:
        return finding("SHELL-03", "SKIP", None, "Windows-only check")
    found = [(name, path) for name, path in resolved if path]
    stubs = [name for name, path in found
             if "windowsapps" in [c for c in re.split(r"[\\/]+", path.lower()) if c]]
    if stubs:
        return finding("SHELL-03", "WARN", len(stubs),
                       "%s resolves into a WindowsApps folder (Store stub)" % ", ".join(stubs),
                       "turn off the python/python3 App execution aliases in Windows settings, or put "
                       "a real Python earlier on PATH; both are reversible")
    if found:
        return finding("SHELL-03", "OK", 0, "%s resolve to a regular install" % ", ".join(n for n, _ in found))
    return finding("SHELL-03", "OK", 0, "no python on PATH")


def _collect_store_python():
    """Thin wrapper: resolve "python3" and "python" through PATH. Output: list of (name, path_or_None)."""
    return [(n, shutil.which(n)) for n in ("python3", "python")]


# ----------------------------------------------------------------------------- entry
def _detectors(procs):
    """List of (disease id, zero-argument callable returning one finding) in report order.

    Kept separate from d_extra so each detector can be wrapped in its own try. The callables that
    need the machine call their thin wrapper here; process-based ones only read `procs`."""
    return [
        ("PROC-08", lambda: f_zombies(procs)),
        ("PROC-07", lambda: f_detached_sessions(*_collect_sessions())),
        ("RAM-04", lambda: f_duplicate_mcp(procs)),
        ("BRW-06", lambda: f_debug_ports(procs)),
        ("SEC-10", lambda: f_wide_listeners(*((lambda r: (r[0], procs, r[1]))(_collect_listeners(procs))))),
        ("AUTO-06", lambda: f_profile_rot(*_collect_profiles())),
        ("DISK-17", lambda: f_worktrees(*_collect_worktrees())),
        ("DISK-18", lambda: f_agent_temp(*_collect_agent_temp())),
        ("DISK-14", lambda: f_docker(*_collect_docker())),
        ("SHELL-03", lambda: f_store_python(IS_WIN, _collect_store_python())),
    ]


def d_extra(procs=None):
    """Public entry: run every extra detector and return the list of finding dicts.

    Input: procs = a process snapshot in the extra_snapshot() shape, or None to take one now (an
    empty list, e.g. without psutil, makes the process-based detectors report SKIP).
    Output: one finding per disease id, in a fixed order: PROC-08, PROC-07, RAM-04, BRW-06, SEC-10,
    AUTO-06, DISK-17, DISK-18, DISK-14, SHELL-03. A detector that raises becomes a SKIP finding for
    its id (only the exception type is reported, never its message, which could quote a command).
    Orphans (PROC-01) are NOT reported here: classify_orphans() is exported for the main scanner.
    Read-only: may run tmux ls, screen -ls and docker system df; changes nothing."""
    if procs is None:
        try:
            procs = extra_snapshot()
        except Exception:
            procs = []
    out = []
    for did, fn in _detectors(procs):
        try:
            out.append(fn())
        except Exception as e:  # one broken detector must not take the others down
            out.append(finding(did, "SKIP", None, "detector crashed: %s" % type(e).__name__))
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1:  # no options exist; any argument (such as --help) prints the usage
        sys.stdout.write("usage: python medic_extra.py   (read-only; prints the extra findings as JSON)\n")
        sys.exit(0 if sys.argv[1] in ("-h", "--help") else 2)
    json.dump(d_extra(), sys.stdout, indent=2)
    sys.stdout.write("\n")
