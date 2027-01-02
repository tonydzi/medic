# SPDX-License-Identifier: MIT
"""Exercise medic's read-only detectors with synthetic inputs and temporary files.

Run with `python3 scripts/test_medic_extra.py`.
Updated: 2027-01-02. Test author: OpenAI Codex.
"""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import medic_extra as extra
import medic_scan as scan


NOW = 20_000


class OrphanTests(unittest.TestCase):
    """Check parent relationships and how confidently they can be classified."""

    def test_posix_pid_one_requires_no_terminal(self):
        """Only an agent-family process adopted by PID 1 without a tty is a candidate."""
        rows = [
            dict(pid=20, ppid=1, name="python3.11", cmd="python mcp_server.py", terminal=None),
            dict(pid=21, ppid=1, name="python", cmd="python mcp_server.py", terminal="pts/2"),
            dict(pid=22, ppid=777, name="node", cmd="node mcp.js", terminal=None),
            dict(pid=23, ppid=1, name="syslogd", cmd="syslogd", terminal=None),
        ]
        result = extra.classify_orphans(rows, is_win=False, now=NOW)
        self.assertEqual([row["pid"] for row in result], [20])

    def test_agent_marker_distinguishes_likely_from_unknown(self):
        """The same parent evidence is weaker when the command has no agent marker."""
        rows = [
            dict(pid=30, ppid=1, name="node", cmd="node .codex/server.js", terminal=None),
            dict(pid=31, ppid=1, name="node", cmd="node ordinary-service.js", terminal=None),
        ]
        result = extra.classify_orphans(rows, is_win=False, now=NOW)
        self.assertEqual({row["pid"]: row["tier"] for row in result}, {30: "likely", 31: "unknown"})

    def test_young_process_is_not_judged(self):
        """An otherwise identical new process gets time to finish starting."""
        candidate = dict(ppid=1, name="node", cmd="node mcp.js", terminal=None)
        rows = [dict(candidate, pid=40, create_time=NOW - 5),
                dict(candidate, pid=41, create_time=NOW - 120)]
        result = extra.classify_orphans(rows, is_win=False, now=NOW)
        self.assertEqual([row["pid"] for row in result], [41])

    def test_windows_missing_parent(self):
        """A missing Windows parent is detected while an older live parent clears its child."""
        rows = [
            dict(pid=50, ppid=0, name="explorer.exe", create_time=NOW - 500),
            dict(pid=51, ppid=50, name="python.exe", cmd="python mcp.py", create_time=NOW - 300),
            dict(pid=52, ppid=999, name="python.exe", cmd="python mcp.py", create_time=NOW - 300),
        ]
        result = extra.classify_orphans(rows, is_win=True, now=NOW)
        self.assertEqual([(row["pid"], row["tier"]) for row in result], [(52, "likely")])

    def test_windows_reused_parent_pid(self):
        """A live PID cannot be the original parent of a child born before it."""
        child = dict(ppid=60, name="node.exe", cmd="node mcp.js")
        rows = [
            dict(pid=60, ppid=0, name="explorer.exe", create_time=NOW - 300),
            dict(child, pid=61, create_time=NOW - 500),
            dict(child, pid=62, create_time=NOW - 200),
        ]
        result = extra.classify_orphans(rows, is_win=True, now=NOW)
        self.assertEqual([(row["pid"], row["tier"]) for row in result], [(61, "likely")])


class ProcessParsingTests(unittest.TestCase):
    """Check the process data the detectors receive."""

    def test_parse_etime(self):
        """Elapsed time handles minutes, hours, and days and rejects unparseable text."""
        for value, seconds in [(" 04:05 ", 245), ("02:03:04", 7_384),
                               ("3-02:01:00", 266_460), ("unknown", None)]:
            with self.subTest(value=value):
                self.assertEqual(extra.parse_etime(value), seconds)

    def test_parse_ps(self):
        """The two ps tables preserve executable names, tty state, RSS bytes, and elapsed time."""
        main = ("  70  1 Z+ ??    03:04  12 /opt/Example Worker\n"
                "  71 70 S  pts/3 00:11   2 /opt/node\n"
                "invalid row\n")
        rows = extra.parse_ps(main, "71 /opt/node server.js --quiet\n", now=NOW)
        self.assertEqual([row["pid"] for row in rows], [70, 71])
        zombie, live = rows
        self.assertEqual(zombie["ppid"], 1)
        self.assertEqual(zombie["status"], "zombie")
        self.assertIsNone(zombie["terminal"])
        self.assertEqual(zombie["rss"], 12 * 1024)
        self.assertEqual(zombie["name"], "example worker")
        self.assertEqual(zombie["cmd"], "/opt/Example Worker")
        self.assertEqual(zombie["create_time"], NOW - 184)
        self.assertEqual(live["terminal"], "pts/3")
        self.assertEqual(live["cmd"], "/opt/node server.js --quiet")

    def test_count_zombies(self):
        """Zombie and defunct statuses count, and unmeasured status differs from zero."""
        rows = [{"status": "zombie"}, {"status": "DEFUNCT"}, {"status": "sleeping"}, {}]
        self.assertEqual(extra.count_zombies(rows), 2)
        self.assertEqual(extra.count_zombies([{"status": "sleeping"}]), 0)
        self.assertIsNone(extra.count_zombies([{"pid": 70}]))

    def test_tmux_detached_sessions(self):
        """Only detached tmux session names come back from mixed command output."""
        output = ("work: 1 windows (created Sat Jan  2 10:00:00 2027) (attached)\n"
                  "scratch: 2 windows (created Sat Jan  2 10:20:00 2027)\n"
                  "tools: 1 window (created Sat Jan  2 10:30:00 2027)\n"
                  "failed to connect to server\n")
        self.assertEqual(extra.parse_tmux_ls(output), ["scratch", "tools"])

    def test_screen_detached_sessions(self):
        """Attached and dead screen sessions stay out of the detached list."""
        output = ("There are screens on:\n"
                  "\t321.tools\t(01/02/27 10:00:00)\t(Detached)\n"
                  "\t322.work\t(01/02/27 10:15:00)\t(Attached)\n"
                  "\t323.gone\t(Dead ???)\n"
                  "3 Sockets in /tmp/screen.\n")
        self.assertEqual(extra.parse_screen_ls(output), ["321.tools"])


class DetectorTests(unittest.TestCase):
    """Exercise the detector decisions without running external commands."""

    def test_normalise_mcp_cmd_groups_launch_parameters_but_keeps_versions(self):
        """Ephemeral launch arguments do not split a server, while package versions do."""
        first = ("npx mcp-tools@1.2.3  --socket /tmp/launch-a --address localhost:43120 "
                 "--pid 4521 --id 12345678-1111-2222-3333-123456789abc --run abcdef12345678")
        second = ("npx  mcp-tools@1.2.3 --socket /tmp/launch-b --address localhost:43121 "
                  "--pid 4522 --id abcdef12-2222-3333-4444-123456789abc --run cdefab12345678")
        key = extra.normalise_mcp_cmd(first)
        self.assertEqual(key, extra.normalise_mcp_cmd(second))
        self.assertNotEqual(key, extra.normalise_mcp_cmd(second.replace("@1.2.3", "@1.2.4")))

    def test_normalise_mcp_cmd_handles_single_digit_launch_numbers(self):
        """Standalone launch numbers are equivalent even when shorter than two digits."""
        self.assertEqual(extra.normalise_mcp_cmd("node mcp.js --port 7"),
                         extra.normalise_mcp_cmd("node mcp.js --port 39001"))

    def test_duplicate_mcp_counts_independent_copies(self):
        """A re-executed child is one launch with its parent, while a second launch is a copy."""
        first = "npx mcp-tools@1.2.3 --socket /tmp/launch-a"
        second = "npx mcp-tools@1.2.3 --socket /tmp/launch-b"
        rows = [
            dict(pid=80, ppid=10, cmd=first),
            dict(pid=81, ppid=80, cmd=first),
            dict(pid=82, ppid=11, cmd=second),
            dict(pid=83, ppid=12, cmd="npx mcp-other"),
            dict(pid=84, ppid=10, cmd="node ordinary.js"),
        ]
        result = extra.duplicate_mcp(rows)
        self.assertEqual(result["max_copies"], 2)
        self.assertEqual(result["duplicated"], 1)
        self.assertEqual(result["total"], 3)
        self.assertIn(result["sample"], (first, second))

    def test_debug_ports_ignores_zero_and_browser_helpers(self):
        """Only fixed ports of the browser and other non-helper processes are reported."""
        rows = [
            {"cmd": "chrome --remote-debugging-port=9333"},
            {"cmd": "chrome --remote-debugging-port=9333 --type=renderer"},
            {"cmd": "chromium --remote-debugging-port=0"},
            {"cmd": "electron --type=module --remote-debugging-port 9222"},
            {"cmd": "firefox --safe-mode"},
        ]
        self.assertEqual(extra.debug_ports(rows), [9222, 9333])

    def test_wide_listeners(self):
        """Count wildcard server binds once per process and port and ignore local binds."""
        processes = [dict(pid=90, name="Python3.11"), dict(pid=91, name="node.exe"),
                     dict(pid=92, name="sshd")]
        connections = [
            dict(pid=90, ip="0.0.0.0", port=9000),
            dict(pid=90, ip="::", port=9000),
            dict(pid=90, ip="127.0.0.1", port=8001),
            dict(pid=91, ip="::", port=8000),
            dict(pid=92, ip="0.0.0.0", port=22),
        ]
        self.assertEqual(extra.wide_listeners(connections, processes),
                         [dict(pid=91, name="node", port=8000),
                          dict(pid=90, name="python", port=9000)])

    def test_posix_profile_paths_and_background_launches(self):
        """A profile reports dead paths and launches, ignoring existing paths and comments."""
        profile = ('export PATH="$HOME/bin:$HOME/retired tools:$PATH"\n'
                   '  # export PATH="$HOME/commented:$PATH"\n'
                   '  # nohup ignored &\n'
                   'echo ready && echo again # ignored &\n'
                   'nohup worker > worker.log 2>&1 &\n'
                   'worker --quiet & disown\n')
        existing = {"/fixture/home/bin"}
        result = extra.profile_problems(profile, lambda path: path in existing, home="/fixture/home")
        self.assertEqual(result["dead_paths"], ["/fixture/home/retired tools"])
        self.assertEqual(result["background"], ["nohup", "background &"])

    def test_posix_profile_does_not_count_quoted_nohup(self):
        """Mentioning nohup in a printed string does not start a program."""
        profile = 'printf "%s\\n" "Use nohup to run your worker"\nworker --quiet &\n'
        result = extra.profile_problems(profile, lambda path: True, home="/fixture/home")
        self.assertEqual(result["background"], ["background &"])

    def test_powershell_profile_paths_and_background_launches(self):
        """PowerShell expands USERPROFILE, preserves drive letters, and recognizes launches."""
        profile = (r'$env:PATH = "$env:PATH;C:\Tools\Existing;$env:USERPROFILE\gone"' '\n'
                   r'# $env:PATH += ";C:\Ignored"' '\n'
                   r'& "C:\Tools\Existing\check.exe" # foreground call operator' '\n'
                   r'Start-Process "worker.exe"' '\n')
        existing = {r"C:\Tools\Existing"}
        result = extra.profile_problems(profile, lambda path: path in existing,
                                        home=r"C:\Fixture Home", is_powershell=True)
        self.assertEqual(result["dead_paths"], [r"C:\Fixture Home\gone"])
        self.assertEqual(result["background"], ["Start-Process"])

    def test_docker_df(self):
        """Docker reclaimable bytes are summed in decimal GB and malformed totals stay unknown."""
        output = ('Warning: sample daemon notice\n'
                  '{"Type":"Images","Reclaimable":"1.2GB (52%)"}\n'
                  '{"Type":"Volumes","Reclaimable":"300MB (100%)"}\n'
                  '{"Type":"Containers","Reclaimable":"0B (0%)"}\n')
        self.assertEqual(extra.parse_docker_df(output), 1.5)
        self.assertIsNone(extra.parse_docker_df(output + '{"Reclaimable":"1,5GB (100%)"}\n'))
        self.assertIsNone(extra.parse_docker_df("Warning: no output\n"))

    def test_store_python_warns_when_only_python_is_a_stub(self):
        """A working python3 does not hide a Store stub reached by the name python."""
        regular = ("python3", r"C:\Tools\Python\python3.exe")
        stub = ("python", r"C:\Fixture\AppData\Local\Microsoft\WindowsApps\python.exe")
        result = extra.f_store_python(is_win=True, resolved=[regular, stub])
        self.assertEqual(result["status"], "WARN")
        self.assertEqual(result["value"], 1)
        self.assertEqual(extra.f_store_python(is_win=True, resolved=[regular])["status"], "OK")

    def test_store_python_requires_a_windowsapps_path_component(self):
        """A regular installation whose folder merely contains the name WindowsApps is OK."""
        resolved = [("python", r"C:\Tools\WindowsAppsBackup\python.exe")]
        self.assertEqual(extra.f_store_python(is_win=True, resolved=resolved)["status"], "OK")


class OutputAndSizeTests(unittest.TestCase):
    """Check safe display strings and measure real data confined to temporary trees."""

    def test_short_password_flag_is_masked_in_duplicate_mcp_evidence(self):
        """Duplicate MCP evidence hides the attached password, and masking handles all three -p forms."""
        command = "node mcp.js -pFixture42"
        rows = [dict(pid=140, cmd=command), dict(pid=141, cmd=command)]
        with self.subTest(output="duplicate MCP evidence"):
            finding = extra.f_duplicate_mcp(rows)
            self.assertEqual(finding["value"], 2)
            self.assertIn("node mcp.js", finding["evidence"])
            self.assertNotIn("Fixture42", finding["evidence"])

        for flag in ("-pFixture42", "-p Fixture42", "-p=Fixture42"):
            with self.subTest(flag=flag):
                masked = extra.mask_secrets(f"node mcp.js {flag}")
                self.assertIn("node mcp.js", masked)
                self.assertNotIn("Fixture42", masked)

    def test_mask_secrets_removes_authorization_bearer_values(self):
        """Bearer values disappear from both a plain header and a command's quoted header."""
        token = "fix" + "ture.bearer-527"  # split so secret scanners do not flag a test fixture
        for header in (f"Authorization: Bearer {token}", f'-H "authorization: bearer {token}"'):
            with self.subTest(header=header):
                masked = extra.mask_secrets(f"curl {header} https://example.invalid/status")
                self.assertNotIn(token, masked)
                self.assertIn("***", masked)
                self.assertIn("https://example.invalid/status", masked)

    def test_safe_cmd_masks_before_display_limit(self):
        """The printable command abbreviates home and never emits a complete or clipped token."""
        token = "fix" + "ture.bearer-527"  # split so secret scanners do not flag a test fixture
        command = f'/fixture/home/bin/client -H "Authorization: Bearer {token}" --verbose'
        masked = extra.safe_cmd(command, home="/fixture/home", width=100)
        self.assertTrue(masked.startswith("~/bin/client "))
        self.assertNotIn(token, masked)
        self.assertIn("***", masked)
        width = 43
        clipped = extra.safe_cmd(command, home="/fixture/home", width=width)
        self.assertEqual(len(clipped), width)
        self.assertEqual(clipped, masked[:width])
        self.assertNotIn("fixt", clipped)

    def test_dir_size_counts_nested_file_bytes(self):
        """The folder walk sums real file bytes without counting directory entries as bytes."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "nested").mkdir()
            (root / "one.bin").write_bytes(b"abc")
            (root / "nested" / "two.bin").write_bytes(b"\x00\xff\x01\x02\x03")
            total, complete, _, unreadable = extra.dir_size(root, budget=30)
            self.assertEqual((total, complete, unreadable), (8, True, 0))

    def test_dir_size_does_not_follow_a_symlink_root(self):
        """A symlink furnished as the walk root must not count bytes from its target."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            (target / "payload").write_bytes(b"target data")
            link = root / "link"
            try:
                link.symlink_to(target, target_is_directory=True)
            except (NotImplementedError, OSError) as exc:
                self.skipTest(f"directory symlinks are unavailable: {exc}")
            total, _, _, _ = extra.dir_size(link, budget=30)
            self.assertEqual(total, 0)


class ScanIntegrationTests(unittest.TestCase):
    """Check how the scanner consumes the new process information."""

    def test_posix_orphans_accept_only_likely_rows_with_explicit_terminal(self):
        """Legacy rows without tty data cannot prove reparenting, but a legacy orphan still counts."""
        agent = dict(ppid=1, name="node", cmd="node mcp.js", rss=2048, create=NOW - 300)
        rows = [
            dict(agent, pid=100, terminal=None),
            dict(agent, pid=101),
            dict(agent, pid=102, terminal="pts/4"),
            dict(agent, pid=103, terminal=None, cmd="node ordinary-service.js"),
            dict(agent, pid=104, ppid=999),
        ]
        orphans, _ = scan.orphans(rows, now=NOW, is_win=False)
        self.assertCountEqual([row["pid"] for row in orphans], [100, 104])

    def test_windows_orphans_include_reused_parent_without_double_counting(self):
        """Windows adds likely reused-parent children and counts a missing-parent child once."""
        agent = dict(name="python", cmd="python mcp.py", rss=2048, create=NOW - 300)
        rows = [
            dict(pid=110, ppid=0, name="explorer", cmd="", rss=0, create=NOW - 200),
            dict(agent, pid=111, ppid=110),
            dict(agent, pid=112, ppid=110, cmd="python ordinary.py"),
            dict(agent, pid=113, ppid=110, create=NOW - 120),
            dict(agent, pid=114, ppid=999),
        ]
        orphans, _ = scan.orphans(rows, now=NOW, is_win=True)
        self.assertCountEqual([row["pid"] for row in orphans], [111, 114])

    def test_windows_orphans_do_not_reclassify_system_parent_pid(self):
        """A sparse snapshot without the Windows System process still excludes its children."""
        rows = [dict(pid=120, ppid=4, name="python", cmd="python mcp.py", rss=0, create=NOW - 300)]
        orphans, _ = scan.orphans(rows, now=NOW, is_win=True)
        self.assertEqual([row["pid"] for row in orphans], [])

    def test_ps_fallback_supplies_process_rows_to_orphan_detection(self):
        """Without psutil, a synthetic ps snapshot reaches the scanner with RSS and tty data."""
        main = "130 1 S ?? 02:00 32 /usr/bin/python3\n131 1 S pts/1 02:00 4 /usr/bin/node\n"
        commands = "130 /usr/bin/python3 mcp.py\n131 /usr/bin/node mcp.js\n"

        def ps_output(argv, **kwargs):
            """Return the synthetic process table requested from ps."""
            if any("ppid=" in argument for argument in argv):
                return 0, main, ""
            return 0, commands, ""

        with mock.patch.object(scan, "psutil", None), mock.patch.object(extra, "IS_WIN", False), \
                mock.patch.object(extra, "run_cmd", side_effect=ps_output), \
                mock.patch.object(extra.time, "time", return_value=NOW):
            rows = scan._procs()

        self.assertEqual([row["pid"] for row in rows], [130, 131])
        self.assertEqual(rows[0]["rss"], 32 * 1024)
        self.assertEqual(rows[0]["cmd"], "/usr/bin/python3 mcp.py")
        self.assertEqual(rows[0]["create"], NOW - 120)
        self.assertIsNone(rows[0]["terminal"])
        self.assertEqual(rows[1]["terminal"], "pts/1")
        orphans, _ = scan.orphans(rows, now=NOW, is_win=False)
        self.assertEqual([row["pid"] for row in orphans], [130])

    def test_ps_fallback_returns_empty_when_process_table_fails(self):
        """A command table alone cannot supply a process snapshot when ps's main table fails."""
        def ps_output(argv, **kwargs):
            """Fail the process table request while allowing the command table request."""
            if any("ppid=" in argument for argument in argv):
                return 1, "", "ps failed"
            return 0, "130 /usr/bin/python3 mcp.py\n", ""

        with mock.patch.object(scan, "psutil", None), mock.patch.object(extra, "IS_WIN", False), \
                mock.patch.object(extra, "run_cmd", side_effect=ps_output):
            self.assertEqual(scan._procs(), [])

    def test_ram_only_scan_reports_extra_detector_crash(self):
        """A crashing extra detector remains visible as a RAM SKIP in a filtered scan."""
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(scan, "_procs", return_value=[]), \
                mock.patch.object(scan, "load_prev", return_value=None), \
                mock.patch.object(scan, "_sysroot", return_value=temporary), \
                mock.patch.object(scan, "d_ram", return_value=[]), \
                mock.patch.object(scan.medic_extra, "d_extra", side_effect=RuntimeError) as detect:
            findings = scan.scan(only="RAM")["findings"]

        detect.assert_called_once()
        evidence = [
            item["evidence"] for item in findings
            if item["id"].startswith("RAM-") and item["status"] == "SKIP"
        ]
        self.assertTrue(any("crash" in reason.lower() for reason in evidence), findings)


class ExtraCliTests(unittest.TestCase):
    """Exercise the standalone extra-detector entry point."""

    def test_help_prints_usage_without_json_findings(self):
        """The --help command exits successfully with usage text and no JSON findings."""
        script = Path(extra.__file__).resolve()
        with tempfile.TemporaryDirectory() as temporary:
            env = dict(os.environ, HOME=temporary, USERPROFILE=temporary, PATH=temporary,
                       TMPDIR=temporary, TEMP=temporary, TMP=temporary, ZDOTDIR=temporary)
            result = subprocess.run(
                [sys.executable, "-E", "-S", str(script), "--help"],
                cwd=temporary, env=env, capture_output=True, text=True, timeout=10,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"(?im)^usage:")
        self.assertNotRegex(result.stdout, r"(?m)^\s*[\[{]")


if __name__ == "__main__":
    unittest.main()
