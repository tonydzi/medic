# SPDX-License-Identifier: MIT
# Test authored by foreign model: glm (family=zhipu; code_author=anthropic; generated=2026-12-24)
"""
test_hung.py -- stdlib-only unittest suite for hung.py (Windows diagnostic).

Passport: self-contained hermetic tests, no network, no real log/file writes
outside a TemporaryDirectory, no timing assertions, no constant snapshots.
Run: python test_hung.py  -> exit 0 on success, 1 on failure.
"""
import ctypes as C
import ctypes.wintypes as W
import io
import os
import sys
import unittest

if os.name != "nt":  # these tools use Windows-only ctypes APIs; updated: 2026-12-25
    raise unittest.SkipTest("Windows-only tool: skipped on macOS and Linux")
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

import hung


def _fake_user32(answered=True, is_window=1, last_error=0, visible=1,
                 pid=1234, tid=42, cls='MockCls', owner_after_ping=None,
                 first_owner_error=None, second_owner_error=None, caption=''):
    """Build a fake user32 with controllable behaviour for probe tests."""
    u = MagicMock()
    owner_before_ping = (pid, tid)
    owners = iter((
        (owner_before_ping, first_owner_error),
        (owner_after_ping or owner_before_ping, second_owner_error),
    ))

    def smt(hwnd, msg, wparam, lparam, flags, timeout, res):
        """SendMessageTimeoutW stand-in."""
        C.set_last_error(0)
        if answered:
            return 1
        C.set_last_error(last_error)
        return 0

    def get_window_text(hwnd, buf, size):
        """Write the caption into the caller's Unicode buffer."""
        buf.value = caption[:size - 1]
        return len(buf.value)

    u.SendMessageTimeoutW = MagicMock(side_effect=smt)
    u.IsWindow = MagicMock(return_value=is_window)
    u.IsWindowVisible = MagicMock(return_value=visible)
    u.GetWindowTextW = MagicMock(side_effect=get_window_text)

    def gwt(hwnd, out_pid):
        """GetWindowThreadProcessId stand-in that writes pid on success."""
        owner, owner_error = next(owners)
        if owner_error is not None:
            C.set_last_error(owner_error)
            return 0
        current_pid, current_tid = owner
        out_pid._obj.value = current_pid
        return current_tid

    def get_class_name(hwnd, buf, size):
        # Write the class name into the caller's Unicode buffer.
        buf.value = cls[:size - 1]
        return len(buf.value)

    u.GetWindowThreadProcessId = gwt
    u.GetClassNameW = get_class_name
    return u


class TestProbe(unittest.TestCase):
    """Tests for make_probe behaviour on a fake user32."""

    def test_probe_answered_returns_none(self):
        """A window that answers WM_NULL must be reported healthy (None)."""
        u = _fake_user32(answered=True)
        probe = hung.make_probe(u)
        self.assertIsNone(probe(99))

    def test_probe_window_vanished_returns_gone(self):
        """A window that closed during the ping must yield status 'gone'."""
        u = _fake_user32(answered=False, is_window=0, last_error=1460)
        probe = hung.make_probe(u)
        info = probe(99)
        self.assertIsNotNone(info)
        self.assertEqual(info[-1], 'gone')

    def test_probe_owner_pid_changed_returns_gone(self):
        """A different owner PID on the second lookup must yield status 'gone'."""
        u = _fake_user32(answered=False, last_error=1460, pid=1234, tid=42,
                         owner_after_ping=(5678, 42))
        probe = hung.make_probe(u)
        info = probe(99)
        self.assertIsNotNone(info)
        self.assertEqual(info[-1], 'gone')

    def test_probe_owner_tid_changed_returns_gone(self):
        """A different owner TID on the second lookup must yield status 'gone'."""
        u = _fake_user32(answered=False, last_error=1460, pid=1234, tid=42,
                         owner_after_ping=(1234, 43))
        probe = hung.make_probe(u)
        info = probe(99)
        self.assertIsNotNone(info)
        self.assertEqual(info[-1], 'gone')

    def test_first_owner_lookup_failure_keeps_live_window_row(self):
        """A failed first read keeps the owner from the second read and the class."""
        u = _fake_user32(answered=False, is_window=1, last_error=1460,
                         first_owner_error=5, owner_after_ping=(77, 7))
        rows = hung.find_unresponsive([(99, 'top')], hung.make_probe(u), lambda p: 'x.exe')
        self.assertEqual(rows, [
            (77, 'x.exe', 7, 'top', hex(99), 'MockCls', True,
             'error 5 reading the owner; run again'),
        ])

    def test_second_owner_lookup_failure_keeps_live_window_row(self):
        """A live window with an unreadable owner keeps its class and caption."""
        u = _fake_user32(answered=False, is_window=1, last_error=1460,
                         second_owner_error=6, caption='My title')
        rows = hung.find_unresponsive([(99, 'top')], hung.make_probe(u), lambda p: 'x.exe')
        self.assertEqual(rows, [
            (1234, 'x.exe', 42, 'top', hex(99), 'MockCls "My title"', True,
             'error 6 reading the owner; run again'),
        ])

    def test_both_owner_lookup_failures_report_first_error(self):
        """A live window with two failed owner reads reports the first error."""
        u = _fake_user32(answered=False, is_window=1, last_error=1460,
                         first_owner_error=5, second_owner_error=6)
        info = hung.make_probe(u)(99)
        self.assertEqual(info, (0, 0, 'MockCls', True, 'error 5 reading the owner; run again'))

    def test_owner_lookup_failure_for_closed_window_returns_gone(self):
        """A closed window with an unreadable owner yields status 'gone'."""
        for first_error, second_error in ((5, None), (None, 6), (5, 6)):
            with self.subTest(first_error=first_error, second_error=second_error):
                u = _fake_user32(answered=False, is_window=0, last_error=1460,
                                 first_owner_error=first_error, second_owner_error=second_error,
                                 owner_after_ping=(77, 7), caption='My title')
                info = hung.make_probe(u)(99)
                self.assertIsNotNone(info)
                self.assertEqual(info[-1], 'gone')

    def test_probe_owner_changes_during_caption_lookup(self):
        """Handle reuse during caption lookup yields 'gone' and drops the new caption."""
        current_pid = 1234
        new_caption = 'Replacement window'

        def get_window_owner(hwnd, out_pid):
            """Report the current owner PID with a fixed TID."""
            out_pid._obj.value = current_pid
            return 42

        def get_window_text(hwnd, buf, size):
            """Switch owners while reading the replacement window's caption."""
            nonlocal current_pid
            current_pid = 5678
            buf.value = new_caption
            return len(buf.value)

        u = _fake_user32(answered=False, last_error=1460)
        u.GetWindowThreadProcessId = get_window_owner
        u.GetWindowTextW.side_effect = get_window_text
        rows = hung.find_unresponsive([(99, 'top')], hung.make_probe(u), lambda p: 'x.exe')
        u.GetWindowTextW.assert_called_once()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row[-1], 'gone')
        self.assertNotIn(new_caption, row[5])

    def test_probe_timeout(self):
        """A silent window with last_error 1460 must yield status 'timeout'."""
        u = _fake_user32(answered=False, is_window=1, last_error=1460)
        probe = hung.make_probe(u)
        info = probe(99)
        u.SendMessageTimeoutW.assert_called_once()
        args = u.SendMessageTimeoutW.call_args.args
        self.assertEqual(args[1], 0)
        self.assertEqual(args[4], 0)
        self.assertEqual(args[5], hung.PING_TIMEOUT_MS)
        u.GetWindowTextW.assert_called_once()
        self.assertIsNotNone(info)
        pid, tid, cls, visible, status = info
        self.assertEqual(status, 'timeout')
        self.assertEqual(pid, 1234)
        self.assertEqual(tid, 42)
        self.assertEqual(cls, 'MockCls')
        self.assertTrue(visible)

    def test_probe_row_preserves_false_visibility(self):
        """An invisible window keeps False in its timeout row."""
        u = _fake_user32(answered=False, last_error=1460, visible=0)
        rows = hung.find_unresponsive([(99, 'top')], hung.make_probe(u), lambda p: 'x.exe')
        self.assertEqual(rows, [
            (1234, 'x.exe', 42, 'top', hex(99), 'MockCls', False, 'timeout'),
        ])
        self.assertIs(rows[0][6], False)

    def test_probe_appends_window_title(self):
        """A nonempty window title is quoted and appended to the class name."""
        def get_window_text(hwnd, buf, size):
            """Write the title into the caller's Unicode buffer."""
            buf.value = 'My title'
            return 8

        u = _fake_user32(answered=False, is_window=1, last_error=1460)
        u.GetWindowTextW.side_effect = get_window_text
        info = hung.make_probe(u)(99)
        self.assertIsNotNone(info)
        _, _, cls, _, status = info
        self.assertEqual(cls, 'MockCls "My title"')
        self.assertEqual(status, 'timeout')

    def test_probe_caption_failure_preserves_status(self):
        """A failed caption lookup reports its error and preserves the ping status."""
        def get_window_text(hwnd, buf, size):
            """Simulate GetWindowTextW failing with an invalid window handle."""
            hung.C.set_last_error(1400)
            return 0

        u = _fake_user32(answered=False, last_error=1460)
        u.GetWindowTextW.side_effect = get_window_text
        info = hung.make_probe(u)(99)
        u.GetWindowTextW.assert_called_once()
        self.assertIsNotNone(info)
        _, _, cls, _, status = info
        self.assertEqual(cls, 'MockCls caption ? (error 1400)')
        self.assertEqual(status, 'timeout')

    def test_probe_empty_caption_ignores_stale_last_error(self):
        """An empty caption keeps the class name despite a stale last error."""
        u = _fake_user32(answered=False, last_error=1460)
        get_class_name = u.GetClassNameW

        def get_class_name_with_stale_error(hwnd, buf, size):
            """Return the class name and leave an old error before the caption lookup."""
            length = get_class_name(hwnd, buf, size)
            hung.C.set_last_error(5)
            return length

        u.GetClassNameW = get_class_name_with_stale_error
        probe = hung.make_probe(u)
        hung.C.set_last_error(5)
        info = probe(99)
        u.GetWindowTextW.assert_called_once()
        self.assertIsNotNone(info)
        _, _, cls, _, status = info
        self.assertEqual(cls, 'MockCls')
        self.assertEqual(status, 'timeout')

    def test_probe_class_name_failure_preserves_status(self):
        """A failed class lookup reports its error and preserves the ping status."""
        def get_class_name(hwnd, buf, size):
            """Simulate GetClassNameW failing with access denied."""
            hung.C.set_last_error(5)
            return 0

        u = _fake_user32(answered=False, is_window=1, last_error=1460)
        u.GetClassNameW = get_class_name
        info = hung.make_probe(u)(99)
        self.assertIsNotNone(info)
        _, _, cls, _, status = info
        self.assertEqual(cls, '? (error 5)')
        self.assertEqual(status, 'timeout')

    def test_probe_unknown_without_last_error(self):
        """A failed ping with last_error 0 must yield status 'unknown'."""
        # A zero last error leaves the cause of the failed ping unknown.
        u = _fake_user32(answered=False, is_window=1, last_error=0)
        probe = hung.make_probe(u)
        info = probe(99)
        self.assertIsNotNone(info)
        self.assertEqual(info[-1], 'unknown')

    def test_probe_refused_error(self):
        """A ping refused with Win32 error 5 must yield status 'error 5'."""
        u = _fake_user32(answered=False, is_window=1, last_error=5)
        probe = hung.make_probe(u)
        info = probe(99)
        self.assertIsNotNone(info)
        self.assertEqual(info[-1], 'error 5')


class TestListWindows(unittest.TestCase):
    """Tests for list_windows with a patched WINFUNCTYPE."""

    def _identity_proto(self, *a, **kw):
        """WINFUNCTYPE replacement that returns an identity decorator."""
        return lambda f: f

    def test_list_windows_ok(self):
        """EnumWindows callback collection plus message-only walk must work."""
        output = io.StringIO()
        with (
            patch.object(hung.C, 'WINFUNCTYPE', side_effect=self._identity_proto),
            redirect_stdout(output),
        ):
            u = _fake_user32()
            u.EnumWindows = MagicMock(side_effect=lambda cb, extra: cb(11, 0) or 1)
            u.FindWindowExW = MagicMock(side_effect=[7, None])
            got = hung.list_windows(u)
        self.assertEqual(got, ([(11, 'top'), (7, 'msg')], ''))
        self.assertEqual(u.FindWindowExW.call_count, 2)
        first_call, second_call = u.FindWindowExW.call_args_list
        for call in (first_call, second_call):
            self.assertEqual(call.args[0].value, W.HWND(-3).value)
        self.assertIsNone(first_call.args[1])
        self.assertEqual(second_call.args[1], 7)
        self.assertEqual(output.getvalue(), '')

    def test_list_windows_enum_failure_raises(self):
        """EnumWindows returning 0 must raise OSError, not a false 'no windows'."""
        with patch.object(hung.C, 'WINFUNCTYPE', side_effect=self._identity_proto):
            u = _fake_user32()
            u.EnumWindows = MagicMock(return_value=0)
            u.FindWindowExW = MagicMock(return_value=None)
            with self.assertRaises(OSError):
                hung.list_windows(u)

    def test_list_windows_only_top(self):
        """No message-only windows -> only top-level entries, no crash."""
        with patch.object(hung.C, 'WINFUNCTYPE', side_effect=self._identity_proto):
            u = _fake_user32()
            u.EnumWindows = MagicMock(side_effect=lambda cb, extra: cb(11, 0))
            # A null handle ends the message-only window walk.
            u.FindWindowExW = MagicMock(return_value=None)
            got = hung.list_windows(u)
        self.assertEqual(got, ([(11, 'top')], ''))

    def test_list_windows_stops_at_max_windows(self):
        """The walk stops at MAX_WINDOWS and returns a gap."""
        u = _fake_user32()
        u.EnumWindows = MagicMock(return_value=1)
        u.FindWindowExW = MagicMock(side_effect=[7, 8, 9, 10, 11, None])
        output = io.StringIO()
        with (
            patch.object(hung.C, 'WINFUNCTYPE', side_effect=self._identity_proto),
            patch.object(hung, 'MAX_WINDOWS', 3),
            redirect_stdout(output),
        ):
            windows, gap = hung.list_windows(u)
        self.assertEqual(windows, [(7, 'msg'), (8, 'msg'), (9, 'msg')])
        self.assertEqual(u.FindWindowExW.call_count, 3)
        self.assertIn('stopped at 3', gap)
        self.assertEqual(output.getvalue(), '')

    def test_list_windows_walk_error_keeps_found_windows(self):
        """A walk error yields a gap and preserves handles already collected."""
        def find_window(parent, previous, class_name, title):
            """Return one handle, then simulate a window closing mid-walk."""
            if previous is None:
                return 7
            hung.C.set_last_error(1400)
            return None

        u = _fake_user32()
        u.EnumWindows = MagicMock(return_value=1)
        u.FindWindowExW = MagicMock(side_effect=find_window)
        output = io.StringIO()
        with (
            patch.object(hung.C, 'WINFUNCTYPE', side_effect=self._identity_proto),
            redirect_stdout(output),
        ):
            windows, gap = hung.list_windows(u)
        self.assertEqual(windows, [(7, 'msg')])
        self.assertIn('error 1400', gap)
        self.assertEqual(output.getvalue(), '')


class TestFindUnresponsive(unittest.TestCase):
    """Tests for find_unresponsive filtering and row shape."""

    def test_rows_and_filtering(self):
        """Healthy windows are dropped; hung ones produce sorted full rows."""
        def probe(hwnd):
            """Fake probe: only hwnd 5 is unresponsive."""
            if hwnd == 5:
                return (100, 200, 'Cls5', True, 'timeout')
            return None

        rows = hung.find_unresponsive([(2, 'top'), (5, 'msg')], probe, lambda p: 'x.exe')
        self.assertEqual(rows, [(100, 'x.exe', 200, 'msg', hex(5), 'Cls5', True, 'timeout')])

    def test_name_error_keeps_every_row(self):
        """A failed name lookup keeps its row with a '?' prefix and the reason."""
        def probe(hwnd):
            """Give each window a distinct process ID."""
            return (hwnd + 100, 200, 'Cls', True, 'timeout')

        def name_of(pid):
            """Raise for one process and name the others."""
            if pid == 102:
                raise OSError('process name unavailable')
            return 'x.exe'

        windows = [(1, 'top'), (2, 'msg'), (3, 'top')]
        rows = hung.find_unresponsive(windows, probe, name_of)
        self.assertEqual(len(rows), 3)
        failed_name = rows[1][1]
        self.assertTrue(failed_name.startswith('?'))
        self.assertIn('process name unavailable', failed_name)
        self.assertEqual(rows, [
            (101, 'x.exe', 200, 'top', hex(1), 'Cls', True, 'timeout'),
            (102, failed_name, 200, 'msg', hex(2), 'Cls', True, 'timeout'),
            (103, 'x.exe', 200, 'top', hex(3), 'Cls', True, 'timeout'),
        ])

    def test_probe_error_keeps_other_rows(self):
        """A failed probe still produces an error row alongside the other rows."""
        def probe(hwnd):
            """Raise for one window and return a timeout for the others."""
            if hwnd == 2:
                raise OSError('probe failed')
            return (hwnd + 100, 200, 'Cls', True, 'timeout')

        windows = [(1, 'top'), (2, 'msg'), (3, 'top')]
        rows = hung.find_unresponsive(windows, probe, lambda p: 'x.exe')
        self.assertEqual(len(rows), 3)
        by_handle = {row[4]: row for row in rows}
        self.assertEqual(by_handle[hex(1)],
                         (101, 'x.exe', 200, 'top', hex(1), 'Cls', True, 'timeout'))
        self.assertEqual(by_handle[hex(3)],
                         (103, 'x.exe', 200, 'top', hex(3), 'Cls', True, 'timeout'))
        self.assertTrue(by_handle[hex(2)][-1].startswith('error '))

    def test_all_healthy_empty(self):
        """All-None probes must give an empty list, not an error."""
        rows = hung.find_unresponsive([(1, 'top')], lambda h: None, lambda p: '?')
        self.assertEqual(rows, [])

    def test_empty_input(self):
        """Empty window list must return [] without touching the pool oddly."""
        self.assertEqual(hung.find_unresponsive([], lambda h: None, lambda p: '?'), [])


class TestMain(unittest.TestCase):
    """Tests for the diagnostic's summary line and return code."""

    def test_list_windows_error_reports_failure_and_skips_probing(self):
        """A failed enumeration prints retry advice and returns 1 without probing."""
        output = io.StringIO()
        errors = io.StringIO()
        with (
            patch.object(hung, 'load_user32', return_value=_fake_user32()),
            patch.object(hung, 'list_windows', side_effect=OSError('access denied')),
            patch.object(hung, 'find_unresponsive') as find_unresponsive,
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            result = hung.main()
        self.assertEqual(result, 1)
        self.assertIn('Windows refused to list the windows', output.getvalue())
        self.assertIn('run again', output.getvalue())
        self.assertNotIn('Traceback', output.getvalue())
        self.assertNotIn('Traceback', errors.getvalue())
        find_unresponsive.assert_not_called()

    def test_empty_window_list_reports_zero_counts(self):
        """A complete empty window list prints zero counts and returns 0."""
        output = io.StringIO()
        with (
            patch.object(hung, 'load_user32', return_value=_fake_user32()),
            patch.object(hung, 'list_windows', return_value=([], '')),
            redirect_stdout(output),
        ):
            result = hung.main()
        self.assertEqual(result, 0)
        self.assertEqual(
            output.getvalue().splitlines()[0],
            'windows 0 no answer 0 could not check 0 closed meanwhile 0',
        )

    def test_live_window_with_unreadable_owner_counts_as_could_not_check(self):
        """A live window with an unreadable owner is printed and counted as a failed check."""
        cases = (
            (5, None, 77, 7, 5),
            (None, 6, 1234, 42, 6),
            (5, 6, 0, 0, 5),
        )
        for first_error, second_error, pid, tid, expected_error in cases:
            with self.subTest(first_error=first_error, second_error=second_error):
                u = _fake_user32(answered=False, is_window=1, last_error=1460,
                                 first_owner_error=first_error, second_owner_error=second_error,
                                 owner_after_ping=(77, 7), caption='My title')
                output = io.StringIO()
                with (
                    patch.object(hung, 'load_user32', return_value=u),
                    patch.object(hung, 'list_windows', return_value=([(99, 'top')], '')),
                    patch.object(hung, 'process_name', return_value='x.exe'),
                    redirect_stdout(output),
                ):
                    result = hung.main()
                self.assertEqual(result, 0)
                lines = output.getvalue().splitlines()
                self.assertEqual(
                    lines[0], 'windows 1 no answer 0 could not check 1 closed meanwhile 0',
                )
                self.assertIn(repr(
                    (pid, 'x.exe', tid, 'top', hex(99), 'MockCls "My title"', True,
                     f'error {expected_error} reading the owner; run again')
                ), lines)

    def test_summary_counts_timeouts_failed_checks_and_closed_windows(self):
        """Count timeouts, failed checks, and closed windows separately."""
        windows = [(1, 'top'), (2, 'top'), (3, 'msg'), (4, 'msg'), (5, 'top')]
        results = {
            1: (101, 201, 'Cls1', True, 'timeout'),
            2: (102, 202, 'Cls2', True, 'unknown'),
            3: (103, 203, 'Cls3', False, 'error 5'),
            4: None,
            5: (105, 205, '', False, 'gone'),
        }
        output = io.StringIO()
        with (
            patch.object(hung, 'load_user32', return_value=_fake_user32()),
            patch.object(hung, 'list_windows', return_value=(windows, '')),
            patch.object(hung, 'make_probe', return_value=results.__getitem__),
            patch.object(hung, 'process_name', return_value='x.exe'),
            redirect_stdout(output),
        ):
            result = hung.main()
        self.assertEqual(result, 0)
        lines = output.getvalue().splitlines()
        self.assertEqual(lines[0], 'windows 5 no answer 1 could not check 2 closed meanwhile 1')
        self.assertEqual(
            lines[1],
            'scope: top-level windows of desktop apps and message-only windows of THIS session and desktop; '
            'child windows are not checked; run it where the hung window is',
        )
        self.assertNotIn("'gone'", output.getvalue())
        self.assertTrue(any(line.startswith("NOTE: 'timeout'") for line in lines))
        self.assertNotIn('WARNING: incomplete list', output.getvalue())

    def test_no_timeout_note_for_failed_checks(self):
        """A failed check without a timeout does not print the timeout note."""
        windows = [(1, 'top')]
        results = {1: (101, 201, 'Cls1', True, 'unknown')}
        output = io.StringIO()
        with (
            patch.object(hung, 'load_user32', return_value=_fake_user32()),
            patch.object(hung, 'list_windows', return_value=(windows, '')),
            patch.object(hung, 'make_probe', return_value=results.__getitem__),
            patch.object(hung, 'process_name', return_value='x.exe'),
            redirect_stdout(output),
        ):
            result = hung.main()
        self.assertEqual(result, 0)
        lines = output.getvalue().splitlines()
        self.assertFalse(any(line.startswith("NOTE: 'timeout'") for line in lines))

    def test_incomplete_list_warns_and_returns_three(self):
        """An incomplete list prints a warning with the gap and returns 3."""
        gap = 'walk stopped with error 1400'
        # Include a timeout so the warning must come after its note.
        results = {1: (101, 201, 'Cls1', True, 'timeout')}
        output = io.StringIO()
        with (
            patch.object(hung, 'load_user32', return_value=_fake_user32()),
            patch.object(hung, 'list_windows', return_value=([(1, 'top')], gap)),
            patch.object(hung, 'make_probe', return_value=results.__getitem__),
            patch.object(hung, 'process_name', return_value='x.exe'),
            redirect_stdout(output),
        ):
            result = hung.main()
        self.assertEqual(result, 3)
        lines = output.getvalue().splitlines()
        self.assertTrue(any(line.startswith("NOTE: 'timeout'") for line in lines))
        self.assertTrue(lines[-1].startswith('WARNING: incomplete list'))
        self.assertIn(gap, lines[-1])


class TestProcessName(unittest.TestCase):
    """Tests for process_name against real and fake kernel32 calls."""

    def test_own_pid(self):
        """Our own process name must match the Python executable basename."""
        name = hung.process_name(os.getpid())
        self.assertEqual(name.casefold(), os.path.basename(sys.executable).casefold())

    def test_dead_pid(self):
        """The result for pid 0 must start with '?' (guard against crashes)."""
        self.assertTrue(hung.process_name(0).startswith('?'))

    def test_open_process_failure_returns_unknown_name(self):
        """A failed OpenProcess call reports error 5 without querying or closing."""
        def open_process(access, inherit_handle, pid):
            """Simulate OpenProcess failing with access denied."""
            hung.C.set_last_error(5)
            return 0

        kernel32 = MagicMock()
        kernel32.OpenProcess.side_effect = open_process
        with patch.object(hung.C, 'WinDLL', return_value=kernel32):
            self.assertEqual(hung.process_name(1234), '? (error 5)')
        kernel32.OpenProcess.assert_called_once()
        kernel32.QueryFullProcessImageNameW.assert_not_called()
        kernel32.CloseHandle.assert_not_called()

    def test_query_failure_returns_unknown_name_and_closes_handle(self):
        """A failed image query reports error 31 and closes the open handle once."""
        def query_image_name(handle, flags, path, size):
            """Simulate the image query failing with error 31."""
            hung.C.set_last_error(31)
            return 0

        kernel32 = MagicMock()
        handle = 42
        kernel32.OpenProcess.return_value = handle
        kernel32.QueryFullProcessImageNameW.side_effect = query_image_name
        with patch.object(hung.C, 'WinDLL', return_value=kernel32):
            self.assertEqual(hung.process_name(1234), '? (error 31)')
        kernel32.QueryFullProcessImageNameW.assert_called_once()
        kernel32.CloseHandle.assert_called_once_with(handle)


if __name__ == '__main__':
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
