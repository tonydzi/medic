# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""medic_heal.py: the only part of medic that changes the machine. It quarantines (moves) paths
that a human or an agent typed explicitly, and it can move them back.

WHY: the scanner (`medic_scan.py`) only diagnoses. Most cures are "this folder is junk, get it out
  of the way". Deleting on a diagnosis is how data gets lost, so the cure here is a reversible move
  into a quarantine folder with a journal (manifest.json) that says where every item came from.

WHAT IT NEVER DOES
  - never deletes your data: a path is moved, not removed. The one place a source is removed is
    `_remove_verified_source`, and only after a cross-volume copy matched the source in two totals:
    number of entries and number of bytes (see `move_verified`). That is a count check, not a
    content check: file contents are not compared. If that removal stops halfway (a read-only
    subfolder, a file in use) the complete copy is in the quarantine and the leftovers of the source
    stay where they are; the journal says so. Nothing in the quarantine is ever purged by this tool.
  - never kills or signals a process (it only looks at open files, and only if psutil is present).
  - never edits a config file, a registry key, a scheduler entry or a hook.
  - never uses masks, globs, age rules or "find things to clean": it touches only the exact paths
    given on the command line. A `*` in an argument is treated as a literal file name.
  - never moves a symlink or through one: a typed path that is a link is refused, links inside a
    tree are moved as links, measuring never descends into a link or another mounted volume, and a
    manifest that is a link is refused. (Parent folders of a typed path may be links; they are
    resolved and the protected-location rules are applied to the resolved place.)
  - calls no LLM and sends nothing over the network.
UNDO EXISTS: `medic_heal.py undo MANIFEST` moves every item back to its original path.

HOW PROTECTED PLACES ARE RECOGNISED: twice. By path text (after normalising Windows `\\\\?\\`, UNC
  and admin-share spellings) and by file identity (device + inode of the path and of each of its
  parents, compared with the identity of every protected folder), so another spelling of the same
  folder (macOS Data-volume firmlink, a bind mount) is refused too. The home folder is taken from
  the environment AND from the operating system's user record, so a changed $HOME does not switch
  the protection off. Not verified on Windows by the author: the Windows branches (known-folder
  lookup, system folders, OneDrive) were written from the documentation and not run there.

INPUT / OUTPUT
  medic_heal.py plan PATH [PATH ...]                 read-only: validate, show size and entry count
                                                     of every path, print a plan id
  medic_heal.py apply --plan-id ID PATH [PATH ...]   recompute the plan, refuse unless the id equals
                                                     the one `plan` printed, then move every path
  medic_heal.py undo MANIFEST                        move everything back (MANIFEST = manifest.json
                                                     or its batch folder); an item whose original
                                                     path exists again is reported and left alone
  medic_heal.py list                                 quarantine batches: date, items, size, restored
  --allow-inside PREFIX (plan/apply/undo)            the human allows strict sub-paths of PREFIX,
                                                     valid only for ~/.claude or ~/.codex
  undo accepts only a manifest that sits in a batch folder directly under the quarantine root and
  whose entries have the shape this tool writes; it checks the original path with the same
  location rules as `plan` before moving anything back.
  exit 0 = done · 2 = refused, nothing moved · 3 = partial failure · 4 = the healer itself crashed
WRITES TO: $MEDIC_QUARANTINE_DIR or ~/.medic-quarantine, one folder per batch:
  <UTC YYYYMMDD-HHMMSS>-<first 8 of plan id>/manifest.json and .../0001/<basename>, 0002/...
  The manifest is written BEFORE the first move and rewritten atomically after every item, so a
  crash leaves a truthful journal.
ENVIRONMENT: MEDIC_QUARANTINE_DIR (quarantine root), MEDIC_HEAL_BUDGET_S (seconds allowed to measure
  one path, default 60; a path that cannot be fully measured is refused, never guessed).

updated: 2027-01-02
"""
import argparse
import datetime
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time

try:  # psutil is optional; without it the open-file check honestly reports "could not check"
    import psutil
except Exception:  # pragma: no cover - depends on the machine
    psutil = None

IS_WIN = os.name == "nt"
VERSION = 1

# All thresholds in one table: changing a threshold = changing one line.
LIMITS = {
    "measure_budget_s": 60.0,     # time allowed to size one path; past it the path is refused
    "open_files_budget_s": 10.0,  # time allowed to ask running processes for their open files
    "text_cut": 80,               # longest process name / error fragment ever printed
}

# Home-relative locations that are refused as a whole AND for everything inside them.
# The first group is credentials and agent state, the second is OS/app state, the third is the
# default homes of browser profiles that are not already under Library / AppData / .config.
PROTECTED_INSIDE = (
    ".ssh", ".gnupg", ".aws", ".kube", ".password-store",
    ".claude", ".codex", ".cursor", ".gemini", ".config",
    "Library", "AppData", "Documents",
    ".mozilla", ".librewolf", ".waterfox", "snap/firefox", "snap/chromium", ".var/app",
)
# Refused only as a whole folder; things inside may be quarantined.
PROTECTED_WHOLE = ("Desktop",)
# The only protected roots that --allow-inside may open, and only for strict sub-paths.
ALLOWABLE = (".claude", ".codex")
# A directory holding one of these names is the root of a synced folder: moving something out of it
# would be replayed as a deletion on every other machine that syncs it.
SYNC_MARKERS = (".stfolder", ".dropbox", ".dropbox.cache", ".sync", ".owncloudsync.log",
                ".nextcloudsync.log", ".tmp.driveupload", ".tmp.drivedownload")
# A directory holding one of these names is a browser (or embedded-browser) profile.
PROFILE_MARKERS = ("places.sqlite", "cookies.sqlite", "Local State")
# These three names side by side in one folder mean a bare git repository.
BARE_GIT_NAMES = frozenset(("HEAD", "objects", "refs"))
# Component sequences that mean "browser profile" wherever they appear in a path.
BROWSER_SEQS = (("google", "chrome"), ("bravesoftware", "brave-browser"), ("microsoft", "edge"),
                ("mozilla", "firefox"), ("firefox", "profiles"))

# Key prefixes are written in two pieces so this source file does not trip secret filters.
SECRET_RE = re.compile(r"(s" r"k-[A-Za-z0-9_-]{16,}|gh" r"[pousr]_[A-Za-z0-9]{20,}|AK" r"IA[0-9A-Z]{16}|"
                       r"xo" r"x[abp]-[A-Za-z0-9-]{16,}|eyJ[A-Za-z0-9_-]{16,}|[A-Za-z0-9+=_-]{40,})")


# ----------------------------------------------------------------------------- pure helpers
def safe_text(text, cut=None):
    """Make a process name or an error message safe to print.

    Input: any value, optional length cut (default LIMITS["text_cut"] = 80 chars).
    Output: one line, key/token look-alikes replaced by "***", cut to the limit.
    Does NOT guarantee that every secret format is caught; that is why the healer never prints a
    command line at all, only process names and pids.
    """
    cut = LIMITS["text_cut"] if cut is None else cut
    s = SECRET_RE.sub("***", " ".join(str(text).split()))
    return s if len(s) <= cut else s[:cut - 3] + "..."


def human_size(n):
    """Bytes as a short human string ("1.5 GB"). Input: int. Output: str. Pure."""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f TB" % n  # pragma: no cover - unreachable, keeps the return type obvious


def _split(p):
    """Normalise a path string and split it. Pure, text only.

    Input: a path string (POSIX or Windows style).
    Output: (is_unc, parts). parts = case-folded components without "" and ".".
    Windows spellings that name the same place are folded together first:
      `\\\\?\\C:\\x`, `\\\\.\\C:\\x`, `\\??\\C:\\x`      -> c:/x   (extended-length / device prefix)
      `\\\\?\\UNC\\host\\share\\x`                   -> //host/share/x
      `\\\\host\\C$\\x` (administrative drive share) -> c:/x, for ANY host name: the text cannot
        tell whether the host is this machine, and treating it as local only refuses more.
    is_unc is True for a remaining `\\\\host\\share` path (written with backslashes).
    Does NOT resolve "..", 8.3 short names or trailing dots; callers pass absolute, resolved paths.
    """
    raw = str(p)
    s = raw.replace("\\", "/")
    low = s.casefold()
    backslashed = raw.startswith("\\\\") or raw.startswith("\\??\\")
    if low.startswith("//?/unc/") or low.startswith("//./unc/"):
        s = "//" + s[8:]
    elif low.startswith("//?/") or low.startswith("//./") or low.startswith("/??/"):
        s = s[4:]
    unc = backslashed and s.startswith("//")
    parts = [c.casefold() for c in s.split("/") if c and c != "."]
    if unc and len(parts) >= 2 and len(parts[1]) == 2 and parts[1][1] == "$" and parts[1][0].isalpha():
        parts, unc = [parts[1][0] + ":"] + parts[2:], False
    return unc, parts


def path_parts(p):
    """Split a path into comparable components.

    Input: a path string (POSIX or Windows style). Output: list of case-folded components; the
    filesystem root gives [], a Windows drive root gives ["c:"]. Windows extended-length, device
    and administrative-share spellings are folded to the plain drive form (see `_split`).
    Why case-folded everywhere: macOS and Windows volumes ignore case, and on Linux treating
    "~/.SSH" like "~/.ssh" only makes the healer refuse more, never less.
    Does NOT touch the disk and does not resolve "..": callers pass absolute, normalised paths.
    """
    return _split(p)[1]


def same_path(a, b):
    """True if two absolute paths name the same location by text (case-folded). Pure."""
    return path_parts(a) == path_parts(b)


def is_inside(child, parent):
    """True if `child` is a STRICT sub-path of `parent` (equal paths give False). Pure, text only."""
    c, p = path_parts(child), path_parts(parent)
    return len(c) > len(p) and c[:len(p)] == p


def is_fs_root(p):
    """True for "/", a drive root such as "C:\\" in any Windows spelling (`\\\\?\\C:\\`,
    `\\\\host\\C$`), and a network share root (`\\\\host\\share`). Pure, text only."""
    unc, parts = _split(p)
    if unc:
        return len(parts) <= 2
    return not parts or (len(parts) == 1 and parts[0].endswith(":"))


def _has_seq(parts, seq):
    """True if the tuple `seq` appears as consecutive components in `parts`. Pure."""
    n = len(seq)
    return any(tuple(parts[i:i + n]) == tuple(seq) for i in range(len(parts) - n + 1))


def is_reparse_point(st):
    """True if a Windows lstat result is a reparse point (junction, symlink, volume mount point).

    Input: an os.stat_result (or anything with st_file_attributes). Output: bool; always False
    where the attribute does not exist (POSIX). Pure.
    """
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def plan_id(rows):
    """Plan id: sha256 over the sorted list of (absolute real path, size, entry count, newest mtime).

    Input: iterable of 4-item rows (str, int, int, int mtime in ns). Output: 64 hex chars.
    Why: `apply` recomputes it and refuses on a mismatch, so you move exactly what `plan` showed;
    any file added, removed, resized or rewritten in between changes the id.
    Does NOT hash file contents (a same-size rewrite with a forged mtime would go unseen).
    """
    norm = sorted([str(r[0]), int(r[1]), int(r[2]), int(r[3])] for r in rows)
    blob = json.dumps(norm, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def check_allow_prefixes(prefixes, homes):
    """Validate --allow-inside values.

    Input: list of absolute prefixes, list of home folder spellings (as typed and resolved).
    Output: (accepted prefixes, error strings). A prefix is accepted only if it is ~/.claude or
    ~/.codex or lies inside one of them; anything else is an error and the command is refused.
    Does NOT check that the prefix exists. Pure.
    """
    ok, errors = [], []
    for pre in prefixes:
        roots = [h.rstrip("/\\") + "/" + rel for h in homes for rel in ALLOWABLE]
        if any(same_path(pre, r) or is_inside(pre, r) for r in roots):
            ok.append(pre)
        else:
            errors.append("--allow-inside %s: only ~/.claude or ~/.codex (or a folder inside them) "
                          "can be opened this way" % pre)
    return ok, errors


def location_reasons(p, ctx):
    """Reasons to refuse a path because of WHERE it is. Text only, no disk access.

    Input: p = absolute path; ctx = {"homes": [...], "quarantine_roots": [...], "allow": [...]}
      (each list holds the as-typed and the symlink-resolved spelling). Optional ctx keys, each a
      list of (label, path) unless noted: "extra_inside" (folders protected like ~/Documents, e.g.
      a redirected Documents), "extra_whole" (like ~/Desktop), "system_roots" (OS folders),
      "sync_roots" (cloud-sync folders), "profile_dirs" (plain paths: the folder that holds all
      user profiles; anything in it outside our own home is another user's).
    Output: list of reason strings, empty = the location is acceptable BY TEXT.
    Rules: filesystem root, home, ancestors of home, the quarantine (is / contains / inside),
      protected home folders (is / inside / contains), ~/Desktop as a whole, ~/OneDrive*, the
      optional lists above, any ".git" component, browser profile path patterns. --allow-inside
      lifts ONLY the ~/.claude and ~/.codex rule and only for a strict sub-path of the prefix.
    Does NOT recognise another spelling of the same folder that the caller did not list; that is
      the job of `identity_reasons`, and `validate` always applies both.
    """
    out = []
    parts = path_parts(p)
    if is_fs_root(p):
        out.append(MSG["root"])
    for h in ctx["homes"]:
        if same_path(p, h):
            out.append(MSG["home"])
        elif is_inside(h, p):
            out.append(MSG["home_anc"])
    for q in ctx["quarantine_roots"]:
        if same_path(p, q) or is_inside(q, p):
            out.append(MSG["q"])
        elif is_inside(p, q):
            out.append(MSG["in_q"])
    for h in ctx["homes"]:
        base = h.rstrip("/\\")
        for rel in PROTECTED_INSIDE:
            root = base + "/" + rel
            if same_path(p, root) or is_inside(p, root):
                if rel in ALLOWABLE and any(is_inside(p, a) for a in ctx.get("allow", ())):
                    continue
                out.append(_msg_inside("~/" + rel, rel in ALLOWABLE))
            elif is_inside(root, p) and is_inside(p, base):
                out.append(MSG["contains"] % ("~/" + rel))
        for rel in PROTECTED_WHOLE:
            if same_path(p, base + "/" + rel):
                out.append(MSG["whole"] % ("~/" + rel))
        hp = path_parts(base)
        if len(parts) > len(hp) and parts[:len(hp)] == hp and (
                parts[len(hp)] == "onedrive" or parts[len(hp)].startswith("onedrive - ")):
            out.append(MSG["sync"] % "OneDrive")
    for label, root in ctx.get("extra_inside", ()):
        if same_path(p, root) or is_inside(p, root):
            out.append(_msg_inside(label, False))
    for label, root in ctx.get("extra_whole", ()):
        if same_path(p, root):
            out.append(MSG["whole"] % label)
    for label, root in ctx.get("system_roots", ()):
        if same_path(p, root) or is_inside(p, root):
            out.append(MSG["system"] % label)
        elif is_inside(root, p):
            out.append(MSG["contains"] % label)
    for label, root in ctx.get("sync_roots", ()):
        if same_path(p, root) or is_inside(p, root):
            out.append(MSG["sync"] % label)
        elif is_inside(root, p):
            out.append(MSG["contains"] % label)
    for d in ctx.get("profile_dirs", ()):
        if is_inside(p, d) and not any(same_path(p, h) or is_inside(p, h) for h in ctx["homes"]):
            out.append(MSG["other_user"])
    if ".git" in parts:
        out.append("has a .git component (inside git's own data)")
    if any(_has_seq(parts, s) for s in BROWSER_SEQS):
        out.append("is or is inside a browser profile folder")
    return list(dict.fromkeys(out))


# Refusal texts shared by the text rules and the identity rules, so one fact is reported once.
MSG = {
    "root": "is the filesystem root",
    "home": "is the home folder",
    "home_anc": "is an ancestor of the home folder",
    "q": "is or contains the quarantine root",
    "in_q": "is already inside the quarantine (use undo to move it back)",
    "contains": "contains the protected location %s",
    "whole": "is %s as a whole (name the items inside it instead)",
    "system": "is or is inside the system location %s",
    "sync": "is or is inside the synced folder %s: a move would be replayed as a deletion elsewhere",
    "other_user": "is inside another user's profile folder",
}


def _msg_inside(label, allowable):
    """Refusal text for "is or is inside <protected folder>", with the --allow-inside hint. Pure."""
    hint = " (a human may open a sub-path with --allow-inside)" if allowable else ""
    return "is or is inside the protected location %s%s" % (label, hint)


def identity_reasons(self_ids, anc_ids, ids):
    """Reasons to refuse a path because of WHAT FOLDER IT IS, whatever it is called. Pure.

    Why: text rules only know the spellings they were given. The same folder can be reached under
    another name that no link resolution rewrites (macOS Data-volume firmlink, a Linux bind mount,
    a Windows spelling the text rules missed). A folder's identity (device number + inode / file
    index) is the same under every name.
    Input: self_ids = set of (dev, ino) of the candidate; anc_ids = set of (dev, ino) of every
      parent folder of the candidate; ids = the table built by `collect_ids`: {"fsroot", "home",
      "home_anc", "q", "q_anc", "allow": sets; "inside": [(label, allowable, key)];
      "inside_parents", "whole", "system", "sync": [(label, key)]}.
    Output: list of reason strings in the same wording as `location_reasons`; empty = nothing found.
    Does NOT touch the disk. An empty self_ids (identity unknown) finds nothing about the candidate
      itself; `validate` then adds a warning that only the text rules were applied.
    """
    out = []
    self_ids, anc_ids = set(self_ids or ()), set(anc_ids or ())
    if not ids:
        return out
    here = self_ids | anc_ids
    if self_ids & ids.get("fsroot", set()):
        out.append(MSG["root"])
    if self_ids & ids.get("home", set()):
        out.append(MSG["home"])
    if self_ids & ids.get("home_anc", set()):
        out.append(MSG["home_anc"])
    if self_ids & (ids.get("q", set()) | ids.get("q_anc", set())):
        out.append(MSG["q"])
    if anc_ids & ids.get("q", set()):
        out.append(MSG["in_q"])
    for label, allowable, key in ids.get("inside", ()):
        if key in here:
            if allowable and anc_ids & ids.get("allow", set()):
                continue
            out.append(_msg_inside(label, allowable))
    for label, key in ids.get("inside_parents", ()):
        if key in self_ids:
            out.append(MSG["contains"] % label)
    for label, key in ids.get("whole", ()):
        if key in self_ids:
            out.append(MSG["whole"] % label)
    for label, key in ids.get("system", ()):
        if key in here:
            out.append(MSG["system"] % label)
    for label, key in ids.get("sync", ()):
        if key in here:
            out.append(MSG["sync"] % label)
    return list(dict.fromkeys(out))


def open_file_findings(real, open_files):
    """Which running processes hold files open at or under a path.

    Input: real = resolved path; open_files = iterable of (pid, process name, file path, mode)
      where mode is "" when the platform cannot tell (macOS, Windows).
    Output: (writers, unknown): two sorted lists of "name (pid N)" strings. `writers` have a mode
      with w, a or +; `unknown` are open with an unknown mode. Read-only opens are ignored.
    Does NOT look at memory maps or working directories. Pure.
    """
    writers, unknown = set(), set()
    for pid, name, fpath, mode in open_files:
        if not (same_path(fpath, real) or is_inside(fpath, real)):
            continue
        label = "%s (pid %s)" % (safe_text(name, 40), pid)
        if not mode:
            unknown.add(label)
        elif any(ch in mode for ch in "wa+"):
            writers.add(label)
    return sorted(writers), sorted(unknown)


def validate(facts, ctx):
    """Decide whether one path may be quarantined. The core safety gate; pure.

    Input: facts = dict from `path_facts` (or hand-built in a test): path, abs, real, exists,
      is_symlink, is_reparse, is_mount, uid, complete, unreadable, top_marks, nested, ancestor,
      writers, open_unknown, open_check, self_ids, anc_ids. ctx = dict from `make_context` (homes,
      quarantine_roots, allow, uid, budget, ids and the optional location lists).
    Location is judged on three spellings with `location_reasons`: the typed one made absolute as
      text ("abs"), its resolved form ("real") and the place the system itself would open
      ("os_real", which differs from "real" only for "link/.." spellings, itself a refusal), and by
      `identity_reasons` on the (device, inode) of the path and its parents.
    Output: (reasons, warnings). Any reason = refuse the whole command with exit 2.
    Does NOT read the disk, so a stale `facts` gives a stale verdict: callers collect facts right
      before calling and `apply` collects them again.
    """
    reasons, warnings = [], []
    if not facts.get("exists"):
        return ["does not exist"], warnings
    if facts.get("is_symlink"):
        reasons.append("is a symlink (name the real folder instead; links are never followed)")
    if facts.get("is_reparse"):
        reasons.append("is a Windows junction or reparse point")
    if facts.get("is_mount"):
        reasons.append("is a mount point")
    if facts.get("os_real") and facts.get("real") and not same_path(facts["os_real"], facts["real"]):
        reasons.append("is spelled with '..' after a symlink, so the system reads it as a different "
                       "place than its text says; name the real folder without '..'")
    seen = set(reasons)
    for form in (facts.get("abs"), facts.get("real"), facts.get("os_real")):
        for r in (location_reasons(form, ctx) if form else []):
            if r not in seen:
                seen.add(r)
                reasons.append(r)
    for r in identity_reasons(facts.get("self_ids"), facts.get("anc_ids"), ctx.get("ids")):
        if r not in seen:
            seen.add(r)
            reasons.append(r)
    if ctx.get("ids") and "self_ids" in facts and not facts["self_ids"]:
        warnings.append("this filesystem gives no file identity: protected locations were checked "
                        "by path text only")
    top = facts.get("top_marks") or {}
    nested = facts.get("nested") or {}
    anc = facts.get("ancestor") or {}
    if top.get("git"):
        reasons.append("is a git repository root (holds %s)" % top["git"])
    if anc.get("gitdata"):
        reasons.append("is inside a git repository's own data (bare repository at %s)" % anc["gitdata"])
    if top.get("sync"):
        reasons.append("holds a sync marker (%s): it is the root of a synced folder" % top["sync"])
    if top.get("profile"):
        reasons.append("looks like a browser profile (holds %s)" % top["profile"])
    if nested.get("sync"):
        reasons.append("contains %d synced folder(s) deeper inside (sync marker found)" % nested["sync"])
    if nested.get("profile"):
        reasons.append("contains %d browser profile(s) deeper inside" % nested["profile"])
    if nested.get("mounts"):
        reasons.append("contains %d mount point(s) or junction(s) deeper inside" % nested["mounts"])
    if anc.get("sync"):
        reasons.append("is inside a synced folder (marker in %s): the move would be replayed as a "
                       "deletion on other machines" % anc["sync"])
    if anc.get("profile"):
        reasons.append("is inside a browser profile folder (%s)" % anc["profile"])
    uid, owner = ctx.get("uid"), facts.get("uid")
    if uid is not None and owner is not None and owner != uid:
        reasons.append("is not owned by the current user (owner uid %s)" % owner)
    if facts.get("unreadable"):
        reasons.append("%d entr(y/ies) inside could not be read, so it cannot be measured" % facts["unreadable"])
    if facts.get("complete") is False:
        reasons.append("could not be fully measured within %ss (raise MEDIC_HEAL_BUDGET_S); a partial "
                       "count is never treated as a plan" % ctx.get("budget", LIMITS["measure_budget_s"]))
    if facts.get("writers"):
        reasons.append("is open for writing by: %s" % ", ".join(facts["writers"][:5]))
    if facts.get("open_unknown"):
        warnings.append("has files open in: %s (this system cannot tell read from write)"
                        % ", ".join(facts["open_unknown"][:5]))
    check = facts.get("open_check", "unavailable")
    if check == "unavailable":
        warnings.append("open-file check not done (psutil missing): make sure nothing is writing here")
    elif check == "partial":
        warnings.append("open-file check incomplete (some processes could not be inspected)")
    if anc.get("git"):
        warnings.append("is inside a git working tree (%s): git will show it as deleted" % anc["git"])
    if nested.get("git"):
        warnings.append("contains %d nested git repositor(y/ies)" % nested["git"])
    if nested.get("foreign"):
        warnings.append("%d entr(y/ies) inside belong to another user" % nested["foreign"])
    return reasons, warnings


def overlap_reasons(reals):
    """Refuse a command whose paths repeat or contain each other.

    Input: list of resolved paths in command-line order. Output: dict index -> reason for every
    path that duplicates an earlier one or lies inside another one. Pure.
    """
    out = {}
    for i, a in enumerate(reals):
        for j, b in enumerate(reals):
            if i == j:
                continue
            if same_path(a, b) and j < i:
                out[i] = "is given twice"
            elif is_inside(a, b):
                out[i] = "is inside another path of this command (%s)" % b
    return out


def utc_stamp(now):
    """UTC timestamp "YYYYMMDD-HHMMSS" used in batch folder names. Input: aware or naive-UTC datetime. Pure."""
    return now.strftime("%Y%m%d-%H%M%S")


def new_manifest(pid, items, batch_dir, now):
    """Build the manifest of a batch before anything is moved.

    Input: plan id, plan items (dicts with real, size, entries), batch folder, datetime (UTC).
    Output: dict {version, plan_id, created_utc, items:[{orig, dest, size, entries, state:"planned",
      error:""}]}; dest = <batch>/<NNNN>/<basename>, numbered from 0001 in command-line order.
    Does NOT write anything. Pure.
    """
    rows = []
    for n, it in enumerate(items, 1):
        dest = os.path.join(batch_dir, "%04d" % n, os.path.basename(it["real"].rstrip("/\\")))
        rows.append({"orig": it["real"], "dest": dest, "size": it["size"], "entries": it["entries"],
                     "state": "planned", "error": ""})
    return {"version": VERSION, "plan_id": pid, "created_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "items": rows}


def summarize_manifest(manifest):
    """One-line facts about a batch for `list`.

    Input: manifest dict. Output: {created_utc, items, size, states:{state: count}, restored} where
    restored is "yes" only when EVERY item is in state "restored"; "partly" when some are; "no"
    otherwise. An item in state planned or failed may be sitting in the quarantine (a crash between
    a move and a journal write), so it never counts as back; the states are printed next to the
    word so the reader sees why. `size` is the sum recorded at quarantine time, not a fresh
    measurement. Pure; reads the journal only, not the disk; tolerates missing keys.
    """
    items = [it for it in (manifest.get("items") or []) if isinstance(it, dict)]
    states = {}
    for it in items:
        states[it.get("state", "?")] = states.get(it.get("state", "?"), 0) + 1
    back = states.get("restored", 0)
    restored = "yes" if items and back == len(items) else ("partly" if back else "no")
    return {"created_utc": manifest.get("created_utc", "?"), "items": len(items),
            "size": sum(int(it.get("size") or 0) for it in items), "states": states,
            "restored": restored}


# ----------------------------------------------------------------------------- thin collectors
def measure_tree(path, budget=None, clock=time.monotonic):
    """Size one path without following symlinks and without leaving its volume.

    Input: path; budget in seconds (None = no limit, used for verification); clock for tests.
    Output: dict size (bytes of non-directory entries, lstat), entries (the path itself + everything
      under it), newest_mtime_ns, complete (False if the budget ran out), unreadable (entries that
      could not be listed or stat'ed), top_marks {git, sync, profile} for markers directly inside
      the path, nested {git, sync, profile, mounts, foreign} for things found deeper. "git" means
      a child named .git, or HEAD + objects + refs side by side (a bare repository).
    Does NOT open files: a file that can be stat'ed but not read is counted as readable here, and
      a cross-volume copy of it fails later (the item then ends "failed", see `move_verified`).
    Does NOT descend into symlinks, junctions or other mounted volumes (those are counted in
      nested["mounts"] and make `validate` refuse). Read-only.
    """
    t0 = clock()
    st = os.lstat(path)
    uid = getattr(st, "st_uid", None)
    out = {"size": 0, "entries": 1, "newest_mtime_ns": st.st_mtime_ns, "complete": True,
           "unreadable": 0, "top_marks": {"git": "", "sync": "", "profile": ""},
           "nested": {"git": 0, "sync": 0, "profile": 0, "mounts": 0, "foreign": 0}}
    if not stat.S_ISDIR(st.st_mode):
        out["size"] = st.st_size
        return out
    stack = [(path, True)]
    while stack:
        if budget is not None and clock() - t0 > budget:
            out["complete"] = False
            break
        d, is_top = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            out["unreadable"] += 1
            continue
        names = set()
        with it:
            for e in it:
                names.add(e.name)
                try:
                    est = e.stat(follow_symlinks=False)
                except OSError:
                    out["unreadable"] += 1
                    continue
                out["entries"] += 1
                if est.st_mtime_ns > out["newest_mtime_ns"]:
                    out["newest_mtime_ns"] = est.st_mtime_ns
                if not IS_WIN and uid is not None and est.st_uid != uid:
                    out["nested"]["foreign"] += 1
                kind = ("git" if e.name == ".git" else "sync" if e.name in SYNC_MARKERS
                        else "profile" if e.name in PROFILE_MARKERS else "")
                if kind and is_top:
                    out["top_marks"][kind] = e.name
                elif kind:
                    out["nested"][kind] += 1
                if stat.S_ISDIR(est.st_mode) or is_reparse_point(est):
                    # scandir stat has no device number on Windows; there a mounted volume or a
                    # junction shows up as a reparse point instead.
                    if is_reparse_point(est) or (not IS_WIN and est.st_dev != st.st_dev):
                        out["nested"]["mounts"] += 1
                    elif stat.S_ISDIR(est.st_mode):
                        stack.append((e.path, False))
                else:
                    out["size"] += est.st_size
        if BARE_GIT_NAMES <= names and os.path.basename(d) != ".git":
            # HEAD + objects + refs side by side: a bare repository (git clone --bare, a mirror).
            # A ".git" folder has the same look and is already counted through its name.
            if is_top:
                out["top_marks"]["git"] = "HEAD, objects and refs: a bare repository"
            else:
                out["nested"]["git"] += 1
    return out


def ancestor_marks(real):
    """Look at every parent folder of a path for sync, git and browser-profile markers.

    Input: resolved absolute path (it need not exist: undo checks a place it is about to refill).
    Output: {"sync": dir or "", "git": dir or "", "profile": dir or "", "gitdata": dir or ""}
    naming the nearest parent that holds such a marker; "gitdata" is a parent that IS a bare git
    repository (HEAD + objects + refs), i.e. the path lies in git's own data.
    Read-only (a few lexists calls per level).
    Does NOT look at the path itself (that is `measure_tree`'s top_marks).
    """
    out = {"sync": "", "git": "", "profile": "", "gitdata": ""}
    d = os.path.dirname(real.rstrip("/\\"))
    while d:
        for kind, names in (("sync", SYNC_MARKERS), ("git", (".git",)), ("profile", PROFILE_MARKERS)):
            if not out[kind] and any(os.path.lexists(os.path.join(d, n)) for n in names):
                out[kind] = d
        if not out["gitdata"] and all(os.path.lexists(os.path.join(d, n)) for n in BARE_GIT_NAMES):
            out["gitdata"] = d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return out


def collect_open_files(budget=None, clock=time.monotonic):
    """Ask running processes which files they hold open (best effort, read-only).

    Input: time budget in seconds, clock for tests.
    Output: (rows, status). rows = list of (pid, name, path, mode); mode is "" where the platform
      does not report it. status = "ok", "partial" (a process refused inspection or the budget ran
      out) or "unavailable" (no psutil). Never raises, never signals a process.
    """
    if psutil is None:
        return [], "unavailable"
    budget = LIMITS["open_files_budget_s"] if budget is None else budget
    rows, status, t0 = [], "ok", clock()
    try:
        for p in psutil.process_iter(["pid", "name"]):
            if clock() - t0 > budget:
                status = "partial"
                break
            try:
                for f in p.open_files():
                    rows.append((p.info.get("pid"), p.info.get("name") or "?", f.path,
                                 getattr(f, "mode", "") or ""))
            except Exception:
                status = "partial"
    except Exception:
        status = "partial"
    return rows, status


def path_facts(path, ctx, open_files=None, open_check="unavailable", clock=time.monotonic):
    """Collect every fact `validate` needs about one typed path. Read-only.

    Input: path as typed; ctx from `make_context` (for the measuring budget); open_files rows and
      open_check status from `collect_open_files` (collected once per command).
    Output: the facts dict described in `validate`, plus size, entries, newest_mtime_ns.
    Does NOT decide anything and does not expand globs: "~" is the only thing expanded.
    """
    typed = os.path.expanduser(path)
    ab = os.path.abspath(typed)
    # abspath drops "link/.." as text, but the system first follows `link` and only then goes up,
    # so "link/../x" can name a different place for the system than for us. os_real is the place
    # the system would open (realpath follows links component by component before applying "..").
    facts = {"path": path, "abs": ab, "real": os.path.realpath(ab),
             "os_real": os.path.realpath(os.path.join(os.getcwd(), typed)),
             "exists": os.path.lexists(ab), "open_check": open_check}
    if not facts["exists"]:
        return facts
    st = os.lstat(ab)
    facts["is_symlink"] = stat.S_ISLNK(st.st_mode)
    facts["is_reparse"] = is_reparse_point(st)
    facts["is_mount"] = os.path.ismount(ab)
    facts["uid"] = None if IS_WIN else getattr(st, "st_uid", None)
    facts["self_ids"] = set(k for k in (id_of(ab, False), id_of(ab, True)) if k)
    facts["anc_ids"] = set(ancestor_ids(ab)) | set(ancestor_ids(facts["real"]))
    if facts["is_symlink"] or facts["is_reparse"]:
        facts.update({"size": 0, "entries": 1, "newest_mtime_ns": st.st_mtime_ns, "complete": True})
        return facts
    if (facts["is_mount"] or location_reasons(ab, ctx) or location_reasons(facts["real"], ctx)
            or location_reasons(facts["os_real"], ctx) or not same_path(facts["os_real"], facts["real"])
            or identity_reasons(facts["self_ids"], facts["anc_ids"], ctx.get("ids"))):
        # Already refused by where it is (home, root, a protected folder...): do not spend a
        # minute walking it. Without "complete" the facts can never pass as a measured plan row.
        facts.update({"size": 0, "entries": 0, "newest_mtime_ns": 0})
        return facts
    facts.update(measure_tree(ab, budget=ctx.get("budget"), clock=clock))
    facts["ancestor"] = ancestor_marks(facts["real"])
    facts["writers"], facts["open_unknown"] = open_file_findings(facts["real"], open_files or [])
    return facts


def id_of(path, follow=True):
    """Identity of a path: (device, inode / file index), the same under every name of one folder.

    Input: path; follow=False reads the link itself instead of its target.
    Output: (st_dev, st_ino) or None when the path cannot be stat'ed or the filesystem reports no
      index (st_ino 0, seen on some network and FAT volumes). Read-only.
    """
    try:
        st = os.stat(path) if follow else os.lstat(path)
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino) if st.st_ino else None


def ancestor_ids(path):
    """Identities of every parent folder of a path, nearest first (the path itself excluded).

    Input: absolute path; it and some of its parents may not exist (those give no entry).
    Output: list of (dev, ino). Read-only: one stat per level, following links, so a parent that
      is a link counts as the folder it points to.
    """
    out = []
    d = os.path.dirname(str(path).rstrip("/\\") or str(path))
    while d:
        key = id_of(d)
        if key:
            out.append(key)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return out


def _win_known_folder(guid):
    """Ask Windows where a known folder really is (it may be redirected, e.g. into OneDrive).

    Input: the folder's GUID string. Output: path or "" (not Windows, or the call failed).
    Read-only. NOT run on Windows by the author: written from the SHGetKnownFolderPath docs.
    """
    if not IS_WIN:
        return ""
    try:
        import ctypes
        import uuid
        from ctypes import wintypes

        class _Guid(ctypes.Structure):
            _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD),
                        ("d4", ctypes.c_ubyte * 8)]

        u = uuid.UUID(guid)
        g = _Guid(u.time_low, u.time_mid, u.time_hi_version, (ctypes.c_ubyte * 8)(*u.bytes[8:]))
        ptr = ctypes.c_void_p()
        fn = ctypes.windll.shell32.SHGetKnownFolderPath
        fn.argtypes = [ctypes.POINTER(_Guid), wintypes.DWORD, wintypes.HANDLE,
                       ctypes.POINTER(ctypes.c_void_p)]
        fn.restype = ctypes.c_long
        if fn(ctypes.byref(g), 0, None, ctypes.byref(ptr)) != 0 or not ptr.value:
            return ""
        val = ctypes.wstring_at(ptr.value)
        free = ctypes.windll.ole32.CoTaskMemFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
        free(ptr)
        return val
    except Exception:
        return ""


def os_home_dirs(environ=None):
    """Home folders of the current user according to the OPERATING SYSTEM, not only $HOME.

    Why: $HOME / USERPROFILE can point anywhere (sandbox, CI, sudo -E, an agent that exports it).
      The real home is still there and still owned by the user, so it must stay protected.
    Input: environment mapping (injectable).
    Output: list of absolute paths without duplicates: POSIX = the passwd record of the real and
      the effective uid; Windows = the profile known folder, USERPROFILE and HOMEDRIVE+HOMEPATH.
      May be empty (no passwd entry); callers always add expanduser("~") themselves.
    Read-only.
    """
    environ = os.environ if environ is None else environ
    found = []
    if IS_WIN:
        found.append(_win_known_folder("{5E6C858F-0E22-4760-9AFE-EA3317B67173}"))
        found.append(environ.get("USERPROFILE") or "")
        if environ.get("HOMEDRIVE") and environ.get("HOMEPATH"):
            found.append(environ["HOMEDRIVE"] + environ["HOMEPATH"])
    else:
        try:
            import pwd
            for uid in (os.getuid(), os.geteuid()):
                found.append(pwd.getpwuid(uid).pw_dir or "")
        except Exception:
            pass
    return list(dict.fromkeys(os.path.abspath(p) for p in found if p))


def _both(p):
    """A path as typed and symlink-resolved, without duplicates. Read-only."""
    return list(dict.fromkeys([p, os.path.realpath(p)]))


def quarantine_root(environ=None, home=None):
    """Quarantine root folder: $MEDIC_QUARANTINE_DIR or ~/.medic-quarantine. Does not create it.

    "~" here is the environment's home ($HOME / USERPROFILE): a sandbox that redirects the home
    gets its quarantine inside the sandbox. Protection of the real home does not depend on this.
    """
    environ = os.environ if environ is None else environ
    home = os.path.expanduser("~") if home is None else home
    return os.path.abspath(os.path.expanduser(environ.get("MEDIC_QUARANTINE_DIR")
                                              or os.path.join(home, ".medic-quarantine")))


def windows_locations(environ, homes):
    """Extra protected places that exist only on Windows. Read-only.

    Why: Windows has no owner check here, so without this list nothing outside the home would be
      refused by location, and Documents / Desktop moved into OneDrive would match no home rule.
    Input: environment mapping, list of home folders.
    Output: dict with system_roots [(label, path)] from %SystemRoot%, %ProgramFiles%,
      %ProgramFiles(x86)%, %ProgramW6432%, %ProgramData%; profile_dirs [path] = the folders that
      hold the user profiles; sync_roots [(label, path)] from the OneDrive variables; extra_inside
      / extra_whole = the real Documents / Desktop folders as Windows reports them.
      Everything is empty on other systems and when homes is None (a test injected its own home).
    NOT run on Windows by the author.
    """
    out = {"system_roots": [], "profile_dirs": [], "sync_roots": [], "extra_inside": [], "extra_whole": []}
    if not IS_WIN or homes is None:
        return out
    for var in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        if environ.get(var):
            out["system_roots"].append(("%" + var + "%", os.path.abspath(environ[var])))
    for var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        if environ.get(var):
            out["sync_roots"].append(("OneDrive", os.path.abspath(environ[var])))
    out["profile_dirs"] = list(dict.fromkeys(os.path.dirname(h.rstrip("/\\")) for h in homes))
    docs = _win_known_folder("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}")
    desk = _win_known_folder("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}")
    if docs:
        out["extra_inside"].append(("Documents", docs))
    if desk:
        out["extra_whole"].append(("Desktop", desk))
    return out


def collect_ids(ctx):
    """Read the file identity of every protected place named in ctx. Read-only.

    Input: ctx with homes, quarantine_roots, allow and the optional location lists.
    Output: the `ids` table that `identity_reasons` takes. A protected folder that does not exist
      simply has no entry. A quarantine root that does not exist yet still contributes its existing
      parents to "q_anc", so a folder that WOULD contain the quarantine is refused.
    """
    ids = {"fsroot": set(), "home": set(), "home_anc": set(), "q": set(), "q_anc": set(),
           "allow": set(), "inside": [], "inside_parents": [], "whole": [], "system": [], "sync": []}

    def add(bucket, label, path, *extra):
        """Append (label, [extra,] identity) to a list bucket if the path exists."""
        key = id_of(path)
        if key:
            ids[bucket].append((label,) + extra + (key,))

    for h in ctx["homes"]:
        key = id_of(h)
        if not key:
            continue
        ids["home"].add(key)
        ids["home_anc"].update(ancestor_ids(h))
        root = os.path.abspath(os.path.join(h, os.pardir))
        while os.path.dirname(root) != root:
            root = os.path.dirname(root)
        if id_of(root):
            ids["fsroot"].add(id_of(root))
        base = h.rstrip("/\\")
        for rel in PROTECTED_INSIDE:
            add("inside", "~/" + rel, os.path.join(base, *rel.split("/")), rel in ALLOWABLE)
            pieces = rel.split("/")
            for n in range(1, len(pieces)):
                add("inside_parents", "~/" + rel, os.path.join(base, *pieces[:n]))
        for rel in PROTECTED_WHOLE:
            add("whole", "~/" + rel, os.path.join(base, rel))
        try:
            for name in os.listdir(base):
                if name.casefold() == "onedrive" or name.casefold().startswith("onedrive - "):
                    add("sync", "OneDrive", os.path.join(base, name))
        except OSError:
            pass
    ids["home_anc"] -= ids["home"]
    for q in ctx["quarantine_roots"]:
        key = id_of(q)
        if key:
            ids["q"].add(key)
        ids["q_anc"].update(ancestor_ids(q))
    for a in ctx.get("allow", ()):
        key = id_of(a)
        if key:
            ids["allow"].add(key)
    for label, p in ctx.get("extra_inside", ()):
        add("inside", label, p, False)
    for label, p in ctx.get("extra_whole", ()):
        add("whole", label, p)
    for label, p in ctx.get("system_roots", ()):
        add("system", label, p)
    for label, p in ctx.get("sync_roots", ()):
        add("sync", label, p)
    return ids


def make_context(allow_inside=(), environ=None, home=None, os_homes=None):
    """Gather the machine-level facts shared by all paths of one command.

    Input: --allow-inside values; environment mapping and home folder (injectable for tests);
      os_homes = extra home folders to protect. In a real run (home not given) the home is
      expanduser("~") PLUS what the operating system records for the user (`os_home_dirs`) PLUS
      the Windows-only places of `windows_locations`. When a test injects `home`, only that home
      and the given os_homes are used, so a test in a temp folder is not judged by the real home.
    Output: (ctx, errors). ctx = {homes, quarantine_roots, allow, uid, budget, qroot, ids,
      system_roots, profile_dirs, sync_roots, extra_inside, extra_whole}; every folder is listed
      as typed and symlink-resolved, and `ids` holds the file identities (`collect_ids`), so a
      path cannot slip past through a link or through another spelling.
      errors = invalid --allow-inside values (the command must then be refused).
    Does NOT create or change anything.
    """
    environ = os.environ if environ is None else environ
    real_run = home is None
    home = os.path.abspath(os.path.expanduser("~") if home is None else home)
    qroot = quarantine_root(environ, home)
    if os_homes is None:
        os_homes = os_home_dirs(environ) if real_run else []
    homes = []
    for h in [home] + [os.path.abspath(x) for x in os_homes]:
        homes.extend(_both(h))
    homes = list(dict.fromkeys(homes))
    allow, errors = [], []
    for pre in allow_inside or ():
        ok, err = check_allow_prefixes(_both(os.path.abspath(os.path.expanduser(pre))), homes)
        allow.extend(ok)
        errors.extend(err[:1] if not ok else [])
    try:
        budget = float(environ.get("MEDIC_HEAL_BUDGET_S") or LIMITS["measure_budget_s"])
    except ValueError:
        budget = LIMITS["measure_budget_s"]
    ctx = {"homes": homes, "quarantine_roots": _both(qroot), "allow": allow, "qroot": qroot,
           "uid": os.getuid() if hasattr(os, "getuid") else None, "budget": budget}
    ctx.update(windows_locations(environ, homes if real_run else None))
    ctx["ids"] = collect_ids(ctx)
    return ctx, errors


def build_plan(paths, ctx, facts_fn=None):
    """Validate all paths and compute the plan id. Read-only.

    Input: typed paths, ctx, optional facts_fn(path) -> facts (tests inject it; by default the real
      collectors are used and open files are asked for once).
    Output: {"items": [facts + "reasons" + "warnings"], "refused": bool, "plan_id": str or ""}.
      The plan id is "" when anything is refused: a refused plan cannot be applied.
    """
    if facts_fn is None:
        rows, status = collect_open_files()
        facts_fn = lambda p: path_facts(p, ctx, rows, status)  # noqa: E731 - tiny adapter
    items = [dict(facts_fn(p)) for p in paths]
    overlaps = overlap_reasons([it["real"] for it in items])
    for i, a in enumerate(items):  # the same folder typed under two names, seen by identity
        for j, b in enumerate(items):
            if i == j or i in overlaps:
                continue
            mine, theirs = a.get("self_ids") or set(), b.get("self_ids") or set()
            if j < i and mine & theirs:
                overlaps[i] = "is given twice (same folder as %s)" % b.get("abs", "?")
            elif theirs & (a.get("anc_ids") or set()):
                overlaps[i] = "is inside another path of this command (%s)" % b.get("abs", "?")
    refused = False
    for i, it in enumerate(items):
        it["reasons"], it["warnings"] = validate(it, ctx)
        if i in overlaps:
            it["reasons"].append(overlaps[i])
        refused = refused or bool(it["reasons"])
    pid = "" if refused or not items else plan_id(
        (it["real"], it["size"], it["entries"], it["newest_mtime_ns"]) for it in items)
    return {"items": items, "refused": refused, "plan_id": pid}


# ----------------------------------------------------------------------------- manifest + moves
def write_manifest(path, manifest):
    """Write the manifest atomically: temp file in the same folder, fsync, os.replace.

    Why: a crash in the middle of a write must leave either the old or the new journal, never half.
    Input: manifest.json path, dict. Output: none. Changes only that one file.
    """
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read_manifest(arg):
    """Load a manifest from a manifest.json path or from its batch folder.

    Output: (manifest path, dict). Raises ValueError with a plain reason if it is not a manifest:
      unreadable, not JSON, no items list, an item that is not an object, or the manifest file
      (or the batch folder given) is a symlink / reparse point. Read-only.
    Does NOT check where the manifest lives or what its entries point to; `cmd_undo` does.
    """
    path = os.path.abspath(os.path.expanduser(arg))
    try:
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode) and not is_reparse_point(st):
            path = os.path.join(path, "manifest.json")
            st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or is_reparse_point(st):
            raise ValueError("%s is a link or not a regular file; links are never followed" % path)
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise ValueError("cannot read manifest %s: %s" % (path, safe_text(exc, 160)))
    except ValueError as exc:
        raise ValueError("cannot use manifest %s: %s" % (path, safe_text(exc, 160)))
    if not isinstance(data, dict) or not isinstance(data.get("items"), list) or not all(
            isinstance(it, dict) for it in data["items"]):
        raise ValueError("%s is not a medic manifest (no list of item objects)" % path)
    return path, data


def make_batch_dir(qroot, now, pid):
    """Create the batch folder <qroot>/<UTC stamp>-<first 8 of plan id> and return its path.

    A folder of the same name (same second, same plan) gets a "-2", "-3"... suffix; an existing
    batch is never reused. Creates the quarantine root (mode 0700) if needed. Creates folders only.
    """
    os.makedirs(qroot, mode=0o700, exist_ok=True)
    base = os.path.join(qroot, "%s-%s" % (utc_stamp(now), pid[:8]))
    for n in range(1, 100):
        cand = base if n == 1 else "%s-%d" % (base, n)
        try:
            os.mkdir(cand, 0o700)
            return cand
        except FileExistsError:
            continue
    raise OSError("could not create a fresh batch folder under %s" % qroot)


def _remove_verified_source(src):
    """Remove the source of a cross-volume move AFTER its copy was verified.

    THIS IS THE SINGLE PLACE WHERE THE HEALER REMOVES ANYTHING. It is called only by
    `move_verified`, only when a rename was impossible because source and destination are on
    different volumes, and only after the copy matched the source in entry count and byte total.
    The data still exists at the destination, so this completes a move; it is not a deletion.
    """
    if os.path.isdir(src) and not os.path.islink(src):
        shutil.rmtree(src)
    else:
        os.remove(src)


class SourceLeftover(OSError):
    """A cross-volume move whose copy is complete and verified, but whose source could not be
    fully removed. The data is at the destination; leftovers of the source are still in place."""


def rename_noreplace(src, dst):
    """Rename that refuses to replace an existing destination, enforced by the system call.

    Why: os.rename on POSIX silently replaces an existing file or empty folder, so "check that the
      destination is free, then rename" has a gap between the check and the act.
    How: Linux renameat2(RENAME_NOREPLACE), macOS renamex_np(RENAME_EXCL), Windows os.rename (which
      already refuses an existing destination).
    Fallback: where the call is missing or the filesystem does not support the flag (old kernels,
      some network filesystems, other Unixes) it does check-then-os.rename, and the gap remains.
    Output: none. Raises OSError; a cross-volume rename raises with errno EXDEV like os.rename.
    Does NOT copy and does not remove anything.
    """
    if IS_WIN:
        os.rename(src, dst)
        return
    rc = None
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        s, d = os.fsencode(src), os.fsencode(dst)
        if sys.platform == "darwin":
            fn = libc.renamex_np
            fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            rc = fn(s, d, 0x4)  # RENAME_EXCL
        elif sys.platform.startswith("linux"):
            fn = libc.renameat2
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            rc = fn(-100, s, -100, d, 1)  # AT_FDCWD, RENAME_NOREPLACE
        err = ctypes.get_errno() if rc else 0
    except Exception:
        rc = None
    if rc == 0:
        return
    if rc is not None and err not in (errno.ENOSYS, errno.EINVAL, getattr(errno, "ENOTSUP", -1),
                                      getattr(errno, "EOPNOTSUPP", -1)):
        raise OSError(err, os.strerror(err), src, None, dst)
    if os.path.lexists(dst):
        raise FileExistsError(errno.EEXIST, "destination already exists", dst)
    os.rename(src, dst)


def content_mismatch(src, dst):
    """First difference in content between a tree (or file) and its copy, or "" when they agree.

    Why: equal entry counts and byte totals do not prove equal bytes; the source of a
      cross-volume move is removed only after this returns "".
    Input: two existing paths of the same kind. Read-only.
    Output: "" or a short text naming the first differing relative path. Regular files are
      compared byte by byte, links by their target text, folders by their entry names. Anything
      unreadable counts as a difference.
    Does NOT compare permissions, owners or timestamps.
    """
    import filecmp
    try:
        stack = [""]
        while stack:
            rel = stack.pop()
            a, b = os.path.join(src, rel) if rel else src, os.path.join(dst, rel) if rel else dst
            sa, sb = os.lstat(a), os.lstat(b)
            if stat.S_IFMT(sa.st_mode) != stat.S_IFMT(sb.st_mode):
                return "different kind at %s" % (rel or ".")
            if stat.S_ISLNK(sa.st_mode):
                if os.readlink(a) != os.readlink(b):
                    return "link target differs at %s" % (rel or ".")
            elif stat.S_ISDIR(sa.st_mode):
                names = sorted(os.listdir(a))
                if names != sorted(os.listdir(b)):
                    return "entry names differ in %s" % (rel or ".")
                stack.extend(os.path.join(rel, n) for n in names)
            elif stat.S_ISREG(sa.st_mode):
                if not filecmp.cmp(a, b, shallow=False):
                    return "bytes differ at %s" % (rel or ".")
            else:
                return "not a file, folder or link at %s" % (rel or ".")
    except OSError as exc:
        return "cannot read while comparing (%s)" % safe_text(exc, 120)
    return ""


def move_verified(src, dst, rename=rename_noreplace):
    """Move one path; used for quarantine and for undo alike.

    Input: existing src, non-existing dst whose parent exists; `rename` is injectable so tests can
      simulate a cross-volume move.
    Same volume: one rename that refuses an existing destination (`rename_noreplace`; atomic,
      nothing is copied, nothing is removed).
    Other volume (rename fails with EXDEV): check free space, copy (symlinks stay symlinks; a
      folder copy refuses an existing destination, a file copy creates it exclusively), measure
      source and copy again, require the same two totals (entry count, byte total), compare every
      regular file byte by byte and every link target (`content_mismatch`), and only then remove
      the source through `_remove_verified_source`.
    Output: "renamed" or "copied". Raises OSError with a plain reason on any failure:
      - the copy failed or did not match: the source is untouched and the partial copy is left at
        dst for inspection (the healer does not delete it);
      - SourceLeftover: the copy is complete and verified, but removing the source stopped halfway
        (read-only subfolder, file in use); the data is at dst, leftovers of the source remain.
    Does NOT move sockets, pipes or device files across volumes (refused).
    """
    if os.path.lexists(dst):
        raise OSError("destination already exists: %s" % dst)
    try:
        rename(src, dst)
        return "renamed"
    except OSError as exc:
        if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:
            raise
    before = measure_tree(src)
    free = shutil.disk_usage(os.path.dirname(dst)).free
    if free < before["size"]:
        raise OSError("not enough free space at the destination (%s needed, %s free)"
                      % (human_size(before["size"]), human_size(free)))
    mode = os.lstat(src).st_mode
    if stat.S_ISDIR(mode):
        shutil.copytree(src, dst, symlinks=True)
    elif stat.S_ISREG(mode):
        os.close(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        shutil.copy2(src, dst, follow_symlinks=False)
    else:
        raise OSError("not a regular file or folder; not moved across volumes: %s" % src)
    after, copy = measure_tree(src), measure_tree(dst)
    for label, a, b in (("source changed during the copy", before, after),
                        ("copy does not match the source", after, copy)):
        if (a["entries"], a["size"]) != (b["entries"], b["size"]) or a["unreadable"] or b["unreadable"]:
            raise OSError("%s (%d entries / %d bytes vs %d / %d); source left untouched, partial "
                          "copy left at %s" % (label, a["entries"], a["size"], b["entries"], b["size"], dst))
    diff = content_mismatch(src, dst)
    if diff:
        raise OSError("copy does not match the source (%s); source left untouched, partial copy "
                      "left at %s" % (diff, dst))
    try:
        _remove_verified_source(src)
    except OSError as exc:
        raise SourceLeftover("the copy at %s is complete and verified, but the source could not be "
                             "fully removed (%s); leftovers remain at %s"
                             % (dst, safe_text(exc, 120), src))
    return "copied"


# ----------------------------------------------------------------------------- commands
def _quiet(out):
    """Wrap a print function so that it can never raise.

    Why: a move followed by a print that raises (a path the console encoding cannot show, a closed
      pipe) must not be recorded as a failed move or stop the remaining items.
    Input: a callable taking one string. Output: a callable that tries it, retries with non-ASCII
      characters escaped as \\uXXXX when the console cannot encode the text, and otherwise drops
      the line silently. The journal, not the console, is the record.
    """
    def emit(text):
        """Print one line; never raises."""
        try:
            out(text)
        except UnicodeError:
            try:
                out(str(text).encode("ascii", "backslashreplace").decode("ascii"))
            except Exception:
                pass
        except Exception:
            pass
    return emit


def restore_reasons(orig, ctx):
    """Reasons not to put something back at `orig` during undo. Read-only.

    Why: undo writes into a place named by a JSON file. Without this check an edited manifest
      could drop a file into ~/.ssh or into a synced folder.
    Input: orig = absolute original path (it does not exist at this point); ctx from `make_context`.
    Output: list of reasons, empty = allowed. Applies the same location rules as `plan`: the text
      rules on the recorded path and on its parent-resolved spelling, the identity rules on its
      existing parents, and the sync / browser-profile / bare-repository marks of its parents.
    Does NOT check ownership of the parent folder and cannot prove the manifest is authentic: it
      only makes sure a restore lands where a quarantine could have started from.
    """
    parent, name = os.path.split(orig.rstrip("/\\"))
    real = os.path.join(os.path.realpath(parent), name)
    reasons = location_reasons(orig, ctx) + location_reasons(real, ctx)
    reasons += identity_reasons(set(), set(ancestor_ids(orig)) | set(ancestor_ids(real)), ctx.get("ids"))
    marks = ancestor_marks(real)
    if marks["sync"]:
        reasons.append("is inside a synced folder (marker in %s)" % marks["sync"])
    if marks["profile"]:
        reasons.append("is inside a browser profile folder (%s)" % marks["profile"])
    if marks["gitdata"]:
        reasons.append("is inside a git repository's own data (bare repository at %s)" % marks["gitdata"])
    return list(dict.fromkeys(reasons))


def _matches_journal(path, item):
    """True if a tree on disk has the entry count and byte total the manifest recorded.

    Input: existing path, manifest item (size, entries). Output: (bool, text "N entries / M bytes").
    False when the recorded numbers are missing or not integers, when anything inside cannot be
    read, or when the totals differ. Read-only; no time budget (a partial count is not a match).
    """
    m = measure_tree(path)
    seen = "%d entries / %d bytes" % (m["entries"], m["size"])
    want = (item.get("entries"), item.get("size"))
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in want):
        return False, seen
    return (m["entries"], m["size"]) == want and not m["unreadable"], seen


def _print_plan(plan, out):
    """Print the items of a plan with size, entry count, refusals and warnings. Output only."""
    for n, it in enumerate(plan["items"], 1):
        if it["reasons"]:
            out("  %d. REFUSED  %s" % (n, it["abs"]))
            for r in it["reasons"]:
                out("       - %s" % r)
        else:
            out("  %d. %s   %s   %d entries" % (n, it["real"], human_size(it["size"]), it["entries"]))
        for w in it["warnings"]:
            out("       warning: %s" % w)


def cmd_plan(paths, allow_inside=(), out=print, facts_fn=None, environ=None, home=None):
    """`plan`: read-only. Validate the paths, show them, print the plan id.

    Output: exit code 0 (plan id printed) or 2 (something refused; no plan id, nothing can be applied).
    """
    out = _quiet(out)
    ctx, errors = make_context(allow_inside, environ, home)
    if errors:
        for e in errors:
            out("REFUSED  %s" % e)
        return 2
    plan = build_plan(paths, ctx, facts_fn)
    out("PLAN  %d path(s)  (read-only, nothing moved)" % len(plan["items"]))
    _print_plan(plan, out)
    if plan["refused"]:
        out("REFUSED: fix or drop the refused path(s). Nothing was moved.")
        return 2
    out("total: %s" % human_size(sum(it["size"] for it in plan["items"])))
    out("quarantine root: %s" % ctx["qroot"])
    out("plan id: %s" % plan["plan_id"])
    out("to move exactly this: medic_heal.py apply --plan-id %s <the same paths>" % plan["plan_id"])
    return 0


def cmd_apply(paths, want_id, allow_inside=(), out=print, now=None, facts_fn=None, environ=None,
              home=None, rename=rename_noreplace):
    """`apply`: recompute the plan, require the id that `plan` printed, move each path to quarantine.

    Input: typed paths, the plan id, optional injected clock (`now()` -> UTC datetime), facts_fn and
      rename for tests.
    Order: validate all -> compare ids -> create the batch folder -> write the manifest with every
      item "planned" -> move item by item; after each item the manifest is rewritten FIRST and the
      line is printed after, through a printer that cannot raise, so a broken console or a closed
      pipe cannot make the journal disagree with the disk.
    Output: 0 all moved · 2 refused or id mismatch (nothing moved) · 3 some items failed (the rest
      are moved; the manifest says which). An item whose cross-volume copy was verified but whose
      source could not be fully removed is journalled "moved" with an error text and counts as a
      failure (exit 3).
    """
    out = _quiet(out)
    ctx, errors = make_context(allow_inside, environ, home)
    if errors:
        for e in errors:
            out("REFUSED  %s" % e)
        return 2
    plan = build_plan(paths, ctx, facts_fn)
    if plan["refused"]:
        out("REFUSED  nothing moved")
        _print_plan(plan, out)
        return 2
    if plan["plan_id"] != (want_id or "").strip().lower():
        out("REFUSED  plan id mismatch: the paths changed since `plan`, or this is not the id it "
            "printed. Nothing moved.")
        out("  now: %s" % plan["plan_id"])
        out("  run `plan` again, read it, then apply with the new id.")
        return 2
    stamp = (now or (lambda: datetime.datetime.now(datetime.timezone.utc)))()
    batch = make_batch_dir(ctx["qroot"], stamp, plan["plan_id"])
    manifest = new_manifest(plan["plan_id"], plan["items"], batch, stamp)
    mpath = os.path.join(batch, "manifest.json")
    write_manifest(mpath, manifest)  # the journal exists before the first move
    failed = 0
    for item in manifest["items"]:
        how = ""
        try:
            os.mkdir(os.path.dirname(item["dest"]), 0o700)
            how = move_verified(item["orig"], item["dest"], rename=rename)
            item["state"] = "moved"
        except SourceLeftover as exc:  # the data IS in the quarantine; say so, and count a failure
            failed += 1
            item["state"], item["error"] = "moved", safe_text(exc, 300)
        except Exception as exc:  # one bad item must not stop the rest or hide in the journal
            failed += 1
            item["state"], item["error"] = "failed", safe_text(exc, 300)
        write_manifest(mpath, manifest)  # journal first; printing comes after and cannot raise
        if item["error"]:
            out("  %s  %s: %s" % ("MOVED, SOURCE LEFTOVERS" if item["state"] == "moved" else "FAILED",
                                  item["orig"], item["error"]))
        else:
            out("  moved (%s)  %s" % (how, item["orig"]))
    out("manifest: %s" % mpath)
    out("undo with: medic_heal.py undo %s" % mpath)
    return 3 if failed else 0


def cmd_undo(manifest_arg, out=print, now=None, rename=rename_noreplace, allow_inside=(),
             environ=None, home=None):
    """`undo`: move every quarantined item of one batch back to its original path.

    The manifest is data, not an order. Before anything moves it must look like a journal this
    tool wrote: a regular file (not a link) in a batch folder directly under the quarantine root
    ($MEDIC_QUARANTINE_DIR or ~/.medic-quarantine), with a 64-hex plan_id; otherwise exit 2.
    Rules per item (item number N, counted from 1):
      - the quarantined copy is looked for ONLY at <batch>/<NNNN>/<basename of orig>; an entry
        whose `dest` is anything else, or whose copy is a link, is refused;
      - already restored -> skipped;
      - the original path exists again -> reported and left in quarantine (nothing is overwritten;
        the rename itself refuses an existing destination where the system supports it);
      - the original path must pass the same location rules as `plan` (`restore_reasons`); an item
        that was quarantined with --allow-inside needs the same --allow-inside here;
      - state "moved": copy missing while the original is in place with the recorded totals ->
        journalled "restored" (an earlier undo moved it and stopped before the journal write);
        copy missing otherwise -> reported; totals differ from the journal -> restored anyway
        with a printed note (something changed inside the quarantine);
      - state "planned" or "failed": restored only when the original is gone AND the copy has
        exactly the recorded entry count and byte total (a crash between a move and a journal
        write). A copy that does not match is treated as a partial copy and is NOT presented as
        the original. Original in place and matching the journal -> nothing to do (a leftover
        partial copy is named). Original and copy both missing -> reported: the data is not
        where the journal knows.
      A missing parent folder of the original is recreated.
    Output: 0 every item is at its original path · 2 manifest refused · 3 at least one item is not.
    Does NOT authenticate the manifest: someone who can write into the quarantine can still edit
      it; the shape and location checks limit what such an edit can move and where to.
    """
    out = _quiet(out)
    try:
        mpath, manifest = read_manifest(manifest_arg)
    except ValueError as exc:
        out("REFUSED  %s" % exc)
        return 2
    ctx, errors = make_context(allow_inside, environ, home)
    if errors:
        for e in errors:
            out("REFUSED  %s" % e)
        return 2
    batch = os.path.realpath(os.path.dirname(mpath))
    qreal = os.path.realpath(ctx["qroot"])
    in_root = os.path.normcase(os.path.dirname(batch)) == os.path.normcase(qreal)
    if not in_root:
        a, b = id_of(os.path.dirname(batch)), id_of(qreal)
        in_root = bool(a and a == b)
    if not in_root:
        out("REFUSED  this manifest is not in a batch folder directly under the quarantine root %s "
            "(set MEDIC_QUARANTINE_DIR if your quarantine lives elsewhere). Nothing moved." % ctx["qroot"])
        return 2
    if not re.fullmatch(r"[0-9a-f]{64}", str(manifest.get("plan_id") or "")):
        out("REFUSED  this manifest has no plan id: it was not written by medic_heal. Nothing moved.")
        return 2
    problems = restored = 0
    for n, item in enumerate(manifest["items"], 1):
        state, orig, dest = item.get("state"), item.get("orig") or "", item.get("dest") or ""
        if state == "restored":
            continue
        note = ""
        try:
            if not (isinstance(orig, str) and isinstance(dest, str) and os.path.isabs(orig)
                    and os.path.normpath(orig) == orig and os.path.basename(orig)):
                raise OSError("manifest entry has no usable original path; not touched")
            here = os.path.join(batch, "%04d" % n, os.path.basename(orig))
            recorded = os.path.join(os.path.realpath(os.path.dirname(dest)), os.path.basename(dest))
            if os.path.normcase(recorded) != os.path.normcase(here):
                raise OSError("manifest entry does not point at its own slot %s; not touched" % here)
            have_dest, have_orig = os.path.lexists(here), os.path.lexists(orig)
            if not have_dest:
                if state == "moved" and have_orig and _matches_journal(orig, item)[0]:
                    # an earlier undo moved it back and died before the journal write
                    item["state"], item["error"] = "restored", ""
                    note = "was already back at its place; journal corrected"
                    restored += 1
                elif state == "moved":
                    raise OSError("quarantined copy is missing: %s" % here)
                elif not have_orig:
                    raise OSError("neither the original nor a quarantined copy exists; the data is "
                                  "not where this journal knows")
                else:
                    note = "never left its place"
            elif have_orig:
                if state == "moved":
                    raise OSError("original path exists again; left in quarantine at %s" % here)
                same, seen = _matches_journal(orig, item)
                if not same:
                    raise OSError("original path exists but differs from the journal (%s); a copy "
                                  "also sits at %s; compare them by hand" % (seen, here))
                note = "original is in place; a leftover partial copy stays at %s" % here
            else:
                st = os.lstat(here)
                if stat.S_ISLNK(st.st_mode) or is_reparse_point(st):
                    raise OSError("the quarantined copy is a link; not touched: %s" % here)
                why = restore_reasons(orig, ctx)
                if why:
                    raise OSError("will not restore there: the original path %s" % "; ".join(why[:3]))
                same, seen = _matches_journal(here, item)
                if not same and state != "moved":
                    raise OSError("the copy in quarantine (%s) does not match the journal (%s entries "
                                  "/ %s bytes): it may be a partial copy and is not presented as the "
                                  "original; left at %s" % (seen, item.get("entries"), item.get("size"), here))
                if not same:
                    note = "note: quarantined copy is now %s, the journal recorded %s entries / %s " \
                           "bytes" % (seen, item.get("entries"), item.get("size"))
                os.makedirs(os.path.dirname(orig), exist_ok=True)
                try:
                    move_verified(here, orig, rename=rename)
                    item["state"], item["error"] = "restored", ""
                except SourceLeftover as exc:  # the data IS back; leftovers remain in quarantine
                    item["state"], item["error"] = "restored", safe_text(exc, 300)
                    problems += 1
                restored += 1
        except Exception as exc:
            problems += 1
            note, item["error"] = "", safe_text(exc, 300)
        write_manifest(mpath, manifest)  # journal first; printing cannot raise
        if item.get("state") == "restored":
            out("  restored  %s%s" % (orig, ("  (%s)" % (item["error"] or note)) if (item["error"] or note) else ""))
        elif note:
            out("  nothing to do  %s: %s" % (orig, note))
        else:
            out("  NOT RESTORED  %s: %s" % (orig or "?", item.get("error", "")))
    if restored and not problems:
        stamp = (now or (lambda: datetime.datetime.now(datetime.timezone.utc)))()
        manifest["restored_utc"] = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        write_manifest(mpath, manifest)
    out("undo: %d restored, %d not restored (manifest: %s)" % (restored, problems, mpath))
    return 3 if problems else 0


def cmd_list(out=print, environ=None, home=None):
    """`list`: show quarantine batches with date, item count, recorded size and restored state.

    Read-only. A batch folder whose manifest cannot be read is shown as unreadable, not hidden.
    "restored" comes from the journal's item states (see `summarize_manifest`), not from a fresh
    look at the disk. Entries of the quarantine root that are links are not listed or followed.
    Output: exit code 0, or 3 when the quarantine root exists but cannot be read (the reason is
      printed; "0 batches" would be a guess). A root that does not exist yet is an empty quarantine.
    """
    out = _quiet(out)
    qroot = quarantine_root(environ, home)
    names = []
    try:
        for n in sorted(os.listdir(qroot)):
            st = os.lstat(os.path.join(qroot, n))
            if stat.S_ISDIR(st.st_mode) and not is_reparse_point(st):
                names.append(n)
    except FileNotFoundError:
        names = []
    except OSError as exc:
        out("cannot read the quarantine root %s: %s" % (qroot, safe_text(exc, 200)))
        out("check that this account may read that folder, then run `list` again.")
        return 3
    out("quarantine root: %s  (%d batch(es))" % (qroot, len(names)))
    for name in names:
        try:
            _, manifest = read_manifest(os.path.join(qroot, name))
        except ValueError:
            out("  %s  manifest unreadable" % name)
            continue
        s = summarize_manifest(manifest)
        states = ", ".join("%s %d" % (k, v) for k, v in sorted(s["states"].items()))
        out("  %s  %s  %d item(s)  %s  restored: %s  [%s]"
            % (name, s["created_utc"], s["items"], human_size(s["size"]), s["restored"], states))
    return 0


def build_parser():
    """Command-line parser for the four subcommands. No side effects."""
    ap = argparse.ArgumentParser(prog="medic_heal.py", description="Quarantine (move, never delete) "
                                 "explicitly named paths, with undo. No masks, no globs.")
    sub = ap.add_subparsers(dest="cmd")
    for name in ("plan", "apply"):
        sp = sub.add_parser(name)
        if name == "apply":
            sp.add_argument("--plan-id", required=True, help="the id printed by `plan`")
        sp.add_argument("--allow-inside", action="append", default=[], metavar="PREFIX",
                        help="human-given: allow strict sub-paths of PREFIX (~/.claude or ~/.codex only)")
        sp.add_argument("paths", nargs="+", metavar="PATH")
    su = sub.add_parser("undo")
    su.add_argument("--allow-inside", action="append", default=[], metavar="PREFIX",
                    help="human-given: needed to restore an item that was quarantined with it")
    su.add_argument("manifest", metavar="MANIFEST")
    sub.add_parser("list")
    return ap


def main(argv=None):
    """Entry point. Input: argv without the program name. Output: exit code 0 / 2 / 3 / 4.

    A bad command line is a refusal (2). Any unexpected exception is reported in one masked line
    and returns 4; the manifest on disk stays as last written. Output that cannot be written (a
    closed pipe, a console that cannot encode a path) never changes the exit code.
    """
    ap = build_parser()
    try:
        args = ap.parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 2
    try:
        if args.cmd == "plan":
            rc = cmd_plan(args.paths, args.allow_inside)
        elif args.cmd == "apply":
            rc = cmd_apply(args.paths, args.plan_id, args.allow_inside)
        elif args.cmd == "undo":
            rc = cmd_undo(args.manifest, allow_inside=args.allow_inside)
        elif args.cmd == "list":
            rc = cmd_list()
        else:
            ap.print_usage()
            rc = 2
    except Exception as exc:
        _quiet(print)("medic_heal crashed: %s: %s" % (type(exc).__name__, safe_text(exc, 300)))
        rc = 4
    try:
        sys.stdout.flush()
    except Exception:  # closed pipe: point stdout at the null device so the exit stays quiet
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except Exception:
            pass
    return rc


if __name__ == "__main__":
    sys.exit(main())
