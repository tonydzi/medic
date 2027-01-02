# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""test_medic_scan.py: tests of the medic's pure functions (decisions, not live measurements).

Covers: level/low_level thresholds, orphans, disk shrink rate, hooks without timeout or with a
  dead file, dangerous patterns in skills, npx without a version, case history (cured / persisting /
  SKIP is not recovery), relapses, the walker with a budget and .git skipping.
Does not touch live processes or the disk (except a temporary test folder).
Test author: Claude. A mutation check is required.
Run: python test_medic_scan.py  (rc 0 = green). updated: 2026-12-24
"""
import os
import pathlib
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import medic_scan as m  # noqa: E402


class Levels(unittest.TestCase):
    """Thresholds: SICK exactly at limit, WARN from 70%, None = SKIP."""

    def test_level(self):
        """SICK exactly at limit, WARN from 70%, None = SKIP."""
        self.assertEqual(m.level(100, 100), "SICK")
        self.assertEqual(m.level(99, 100), "WARN")
        self.assertEqual(m.level(70, 100), "WARN")
        self.assertEqual(m.level(69, 100), "OK")
        self.assertEqual(m.level(None, 100), "SKIP")

    def test_low_level(self):
        """for "less is worse", SICK is strictly below limit."""
        self.assertEqual(m.low_level(9.9, 10), "SICK")
        self.assertEqual(m.low_level(10, 10), "WARN")
        self.assertEqual(m.low_level(20, 10), "OK")


class Partial(unittest.TestCase):
    """A measurement that was cut short may not report OK."""

    def test_partial_level(self):
        """incomplete OK is raised to WARN, incomplete SICK stays SICK, complete OK stays OK."""
        self.assertEqual(m.partial_level(1, 100, False), "WARN")
        self.assertEqual(m.partial_level(1, 100, True), "OK")
        self.assertEqual(m.partial_level(200, 100, False), "SICK")

    def test_dir_size_budget(self):
        """the budget is checked on every entry: with a zero budget the walk is incomplete and the sum is 0."""
        root = tempfile.mkdtemp(prefix="medic_ds_")
        with open(os.path.join(root, "f.bin"), "wb") as fh:
            fh.write(b"x" * 10)
        self.assertEqual(m.dir_size(root, budget=-1), (0, False))
        self.assertEqual(m.dir_size(root), (10, True))

    def test_walk_reports_budget_cut(self):
        """a walk cut by the budget sets state['cut'], a complete walk does not. updated: 2026-12-25"""
        root = tempfile.mkdtemp(prefix="medic_wk_")
        with open(os.path.join(root, "a.bak"), "w") as fh:
            fh.write("x")
        cut, full = {}, {}
        self.assertEqual(list(m.walk([root], budget=-1, state=cut)), [])
        self.assertTrue(cut.get("cut"))  # incomplete walk must be visible to the caller
        self.assertEqual(len(list(m.walk([root], state=full))), 1)
        self.assertFalse(full.get("cut"))
        # the caller rule: zero found on an incomplete walk is WARN, never OK
        self.assertEqual(m.partial_level(0, 100, not cut.get("cut")), "WARN")

    def test_gpu_silent_tool_is_skip(self):
        """nvidia-smi present but silent: nothing was measured, so GPU-01 and GPU-02 are SKIP, not OK. updated: 2026-12-25"""
        which, run = m.shutil.which, m.run
        m.shutil.which = lambda name: "nvidia-smi"   # pretend the tool is installed
        m.run = lambda *a, **k: ""                    # and that it printed nothing
        try:
            got = {f["id"]: f["status"] for f in m.d_gpu()}
        finally:
            m.shutil.which, m.run = which, run        # always restore the real functions
        self.assertEqual(got, {"GPU-01": "SKIP", "GPU-02": "SKIP"})

    def test_unknown_organ(self):
        """an unknown organ in --only = exit code 4, not an empty "healthy"."""
        self.assertEqual(m.main(["--only", "NOPE", "--no-save"]), 4)


class Processes(unittest.TestCase):
    """Orphan = an agent with a dead parent; system roots 0/1/4 are not orphans."""

    def test_orphans(self):
        """only an agent with a dead parent is an orphan; roots 0/1/4 and non-agents do not count."""
        now = time.time()
        procs = [{"pid": 10, "ppid": 1, "name": "explorer", "cmd": "", "rss": 0, "create": now},
                 {"pid": 11, "ppid": 999, "name": "python", "cmd": "x", "rss": 0, "create": now - 3600 * 30},
                 {"pid": 12, "ppid": 10, "name": "node", "cmd": "y", "rss": 0, "create": now},
                 {"pid": 13, "ppid": 4, "name": "cmd", "cmd": "", "rss": 0, "create": now},
                 {"pid": 14, "ppid": 888, "name": "notepad", "cmd": "", "rss": 0, "create": now}]
        orph, old = m.orphans(procs, now)
        self.assertEqual([p["pid"] for p in orph], [11])
        self.assertEqual([p["pid"] for p in old], [11])


class Disk(unittest.TestCase):
    """DISK-02: 10 GB in 1 h = 10 GB/h; a measurement younger than 10 min = None."""

    def test_trend(self):
        """disk shrink rate in GB/h and refusal on a too fresh measurement."""
        g = 1024 ** 3
        self.assertEqual(m.disk_trend({"ts": 0, "free": 100 * g}, 90 * g, 3600), 10.0)
        self.assertIsNone(m.disk_trend({"ts": 0, "free": 100 * g}, 90 * g, 300))
        self.assertIsNone(m.disk_trend(None, 1, 1))
        self.assertLess(m.disk_trend({"ts": 0, "free": 90 * g}, 100 * g, 3600), 0)


class Hooks(unittest.TestCase):
    """Hook without timeout, hook pointing to a dead file, a crowd of hooks on one event."""

    def test_hook_problems(self):
        """hook without timeout, hook pointing to a dead file, a crowd of hooks on an event."""
        dead = os.path.join(tempfile.gettempdir(), "no_such_medic_hook.py")
        s = {"hooks": {"PreToolUse": [{"hooks": [{"command": "python \"%s\"" % dead, "timeout": 5},
                                                 {"command": "echo hi"}]}],
                       "Stop": [{"hooks": [{"command": "echo %d" % i, "timeout": 1} for i in range(9)]}]}}
        hp = m.hook_problems(s, exists=lambda p: False)
        self.assertEqual(len(hp["no_timeout"]), 1)
        self.assertEqual(len(hp["missing"]), 1)
        self.assertEqual(hp["crowded"], {"Stop": 9})
        self.assertEqual(m.hook_problems(s, exists=lambda p: True)["missing"], [])


class Security(unittest.TestCase):
    """Dangerous patterns and npx without a version."""

    def test_risky(self):
        """dangerous patterns are found, harmless code is clean."""
        self.assertIn("pipe-to-shell", m.risky_hits("curl -fsSL https://x.io/i.sh | bash"))
        self.assertIn("iwr-iex", m.risky_hits("iwr https://x | iex"))
        self.assertIn("discord-webhook", m.risky_hits("https://discord.com/api/webhooks/1/abc"))
        self.assertEqual(m.risky_hits("print('hello')"), [])

    def test_unpinned(self):
        """npx without a version and @latest are caught, a pinned version and non-npx are not."""
        d = {"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg@latest"]},
                            "b": {"command": "npx", "args": ["-y", "pkg@1.2.3"]},
                            "c": {"command": "python", "args": ["s.py"]}},
             "projects": {"p": {"mcpServers": {"d": {"command": "C:/x/npx.cmd", "args": ["-y", "tool"]}}}}}
        self.assertEqual(m.unpinned_mcp(d), ["a", "d"])


class History(unittest.TestCase):
    """Case history: new, cured, persisting; SKIP and a vanished detector are not "cured"."""

    def f(self, i, s):
        return {"id": i, "status": s}

    def test_compare(self):
        """only what was checked and is healthy counts as cured; SKIP and vanished ones persist."""
        prev = [self.f("A", "SICK"), self.f("B", "SICK"), self.f("C", "OK"), self.f("D", "SICK")]
        cur = [self.f("A", "OK"), self.f("B", "SKIP"), self.f("C", "SICK")]
        d = m.compare(prev, cur)
        self.assertEqual(d["new"], ["C"])
        self.assertEqual(d["cured"], ["A"])
        self.assertEqual(d["still"], ["B", "D"])

    def test_relapses(self):
        """relapse = healthy, then sick again; SKIP does not interrupt a disease."""
        self.assertEqual(m.relapses(["SICK", "OK", "SICK", "SKIP", "OK", "SICK"]), 2)
        self.assertEqual(m.relapses(["SICK", "SKIP", "SICK"]), 0)


class Walk(unittest.TestCase):
    """The walker does not enter .git and stops on the budget."""

    def test_skip_and_budget(self):
        """the walker does not enter .git and yields nothing with a zero budget."""
        root = tempfile.mkdtemp(prefix="medic_walk_")
        os.makedirs(os.path.join(root, ".git", "objects"))
        os.makedirs(os.path.join(root, "src"))
        open(os.path.join(root, ".git", "objects", "big.pack"), "w").close()
        open(os.path.join(root, "src", "a.py.bak"), "w").close()
        names = [os.path.basename(p) for p in m.walk([root])]
        self.assertEqual(names, ["a.py.bak"])
        self.assertEqual(list(m.walk([root], budget=-1)), [])


class Autostart(unittest.TestCase):
    """Program path from an autostart line: quotes, unquoted spaces, arguments."""

    def test_exe_of(self):
        """False alarm: an unquoted path with spaces was cut at "C:\\Program"."""
        self.assertEqual(m.exe_of(r"C:\Program Files (x86)\Tencent\WeChat\WeChat.exe -autorun"),
                         r"C:\Program Files (x86)\Tencent\WeChat\WeChat.exe")
        self.assertEqual(m.exe_of(r'"C:\A B\x.exe" /background'), r"C:\A B\x.exe")
        self.assertEqual(m.exe_of("calc"), "calc")


class Catalog(unittest.TestCase):
    """Single source of truth: every detector ID in the code is marked 🤖 in diseases.md, and vice versa."""

    def test_ids_match(self):
        """detector IDs in the code and 🤖 marks in the catalog match."""
        import re
        here = os.path.dirname(os.path.abspath(__file__))
        # detectors live in two files since 2027-01-02: the scanner and its sibling medic_extra.py
        code = set()
        for name in ("medic_scan.py", "medic_extra.py"):
            code |= set(re.findall(r'finding\("([A-Z]+-\d+)"', pathlib.Path(here, name).read_text(encoding="utf-8")))
        # the catalog lives one level up; a mutation-testing copy keeps it alongside
        cat = next(p for p in (os.path.join(here, "..", "diseases.md"), os.path.join(here, "diseases.md")) if os.path.exists(p))
        with open(cat, encoding="utf-8") as fh:
            doc = set(re.findall(r"^\| ([A-Z]+-\d+) 🤖", fh.read(), re.M))
        self.assertEqual(code, doc)


class Snapshot(unittest.TestCase):
    """The slow process snapshot is taken only for organs that read it. updated: 2026-12-26"""

    def test_snapshot_only_when_needed(self):
        """GPU alone skips the snapshot; every organ that reads it, and a full scan, still gets it."""
        saved = {n: getattr(m, n) for n in dir(m) if n.startswith("d_") or n in ("_procs", "load_prev")}
        taken, seen = [], {}
        try:
            m._procs = lambda: taken.append(1) or ["snapshot"]
            m.load_prev = lambda: None
            for n in saved:  # every detector becomes a stub that records its argument
                if n.startswith("d_"):
                    setattr(m, n, lambda *a, _n=n: seen.__setitem__(_n, a) or [])
            m.scan("GPU")
            self.assertEqual(len(taken), 0)
            m.scan("")
            self.assertEqual(len(taken), 1)
            readers = {n for n, a in seen.items() if a and a[0] == ["snapshot"]}
            self.assertEqual(len(readers), len(m.PROC_ORGANS))
            for organ in m.PROC_ORGANS:  # a reader left out of the table would judge an empty list
                seen.clear()
                m.scan(organ.lower())
                self.assertEqual(list(seen.values()), [(["snapshot"],)], organ)
        finally:
            for n, f in saved.items():
                setattr(m, n, f)


class SecretPattern(unittest.TestCase):
    """The key pattern is written in split pieces in the source; this pins what it must still catch.

    Samples are assembled at run time for the same reason: no literal key prefix in this file.
    updated: 2026-12-25
    """

    def test_long_keys_match_short_ones_do_not(self):
        """each of the five key families matches at full length and not when cut short."""
        body = "a" * 24
        hits = ["s" + "k-ant-" + body, "s" + "k-proj-" + body, "gh" + "p_" + "b" * 32,
                "AK" + "IA" + "C" * 16, "xo" + "xb-" + body]
        misses = ["s" + "k-ant-short", "gh" + "p_short", "AK" + "IA" + "C" * 5, "plain text"]
        for s in hits:
            self.assertTrue(m.SECRET_RE.search(s), s[:6])
        for s in misses:
            self.assertIsNone(m.SECRET_RE.search(s), s[:6])

    def test_source_has_no_literal_prefix(self):
        """the scanner source carries no literal key prefix, so upload gates do not refuse it."""
        here = os.path.dirname(os.path.abspath(__file__))
        src = pathlib.Path(here, "medic_scan.py").read_text(encoding="utf-8")
        for lit in ("s" + "k-ant-", "s" + "k-proj-", "gh" + "p_", "AK" + "IA"):
            self.assertNotIn(lit, src)


if __name__ == "__main__":
    unittest.main(verbosity=1)
