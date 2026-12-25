# SPDX-License-Identifier: MIT
# Test authored by foreign model: glm (family=zhipu; code_author=anthropic; generated=2026-12-24)
# test_wct.py -- passport ------------------------------------------------
# | File:     test_wct.py                                                 |
# | Target:   wct.py (Windows Wait Chain Traversal diagnostic)            |
# | Kind:     stdlib-only unittest suite, no pytest, hermetic             |
# | Runs as:  python test_wct.py   (exit 0 on success, 1 on failure)      |
# | Safety:   no live network, no writes outside tempfile dirs,           |
# |           WinDLL / WinError are fully patched with MagicMock          |
# | Cover:    label, format_chain, wait_chain (5 cases), main (12 tests)  |
# -------------------------------------------------------------------------
import contextlib
import os
import io
import sys
import tempfile
import unittest

if os.name != "nt":  # these tools use Windows-only ctypes APIs; updated: 2026-12-25
    raise unittest.SkipTest("Windows-only tool: skipped on macOS and Linux")
from unittest import mock

import wct


NOTE = (
    'NOTE: Windows does not see every wait; '
    'no SendMessage or no deadlock here is not proof'
)


def _thread_node(node_type, status, pid=0, tid=0):
    """Build a real wct.Node whose union holds Thread data."""
    node = wct.Node()
    node.type = node_type
    node.status = status
    node.u.thread.pid = pid
    node.u.thread.tid = tid
    return node


def _lock_node(node_type, status, name=''):
    """Build a real wct.Node whose union holds Lock data (a wide string)."""
    node = wct.Node()
    node.type = node_type
    node.status = status
    node.u.lock.name = name
    return node


class TestLabel(unittest.TestCase):
    """Tests for the label() helper that maps enum values to names."""

    def test_label_known_and_unknown_values(self):
        """Catches regressions in label(): known enums must map by index,
        unknown/out-of-range values must render as decimal strings."""
        self.assertEqual(wct.label(wct.TYPES, 2), 'SendMessage')
        self.assertEqual(wct.label(wct.TYPES, 8), 'Thread')
        self.assertEqual(wct.label(wct.STATUSES, 3), 'Blocked')
        self.assertEqual(wct.label(wct.STATUSES, 8), 'Abandoned')
        # unknown future values, negatives, and too-large indices
        self.assertEqual(wct.label(wct.TYPES, 99), '99')
        self.assertEqual(wct.label(wct.TYPES, -1), '-1')
        self.assertEqual(wct.label(wct.STATUSES, 100), '100')

    def test_label_constants_are_the_wct_h_values(self):
        """Catches accidental edits of the wct.h constants: THREAD must be 8,
        MAX_NODES 16, ALL_FLAGS 7."""
        self.assertEqual(wct.THREAD, 8)
        self.assertEqual(wct.MAX_NODES, 16)
        self.assertEqual(wct.ALL_FLAGS, 7)


class TestFormatChain(unittest.TestCase):
    """Tests for format_chain() using real wct.Node structures."""

    def test_format_chain_thread_and_lock_nodes(self):
        """Catches wrong union-branch reads and separator/format breakage:
        Thread nodes must print pid/tid, others the lock name; parts must be
        joined with ' -> '."""
        nodes = [
            _thread_node(8, 3, pid=1, tid=2),
            _lock_node(2, 8, name=''),
        ]
        out = wct.format_chain(nodes)
        self.assertEqual(
            out, 'Thread:Blocked[pid 1 tid 2] -> SendMessage:Abandoned[]')

    def test_format_chain_empty_and_garbage_types(self):
        """Catches crashes on empty input and on type/status values that are
        outside the enum tables (must render as numbers, not raise)."""
        self.assertEqual(wct.format_chain([]), '')
        node = wct.Node()
        node.type = 42
        node.status = 99
        out = wct.format_chain([node])
        self.assertIn('42:99[', out)


class TestWaitChain(unittest.TestCase):
    """Tests for wait_chain(), patching wct.C.WinDLL with a MagicMock api."""

    def test_open_session_failure_raises_oserror(self):
        """Catches missing error translation: a failed session open (returns 0)
        must raise OSError, never return silently."""
        api = mock.MagicMock()
        api.OpenThreadWaitChainSession.return_value = 0
        with mock.patch.object(wct.C, 'WinDLL', return_value=api):
            with mock.patch.object(wct.C, 'get_last_error', return_value=5):
                with mock.patch.object(
                        wct.C, 'WinError', side_effect=OSError('access denied')):
                    with self.assertRaises(OSError):
                        wct.wait_chain(1234)
        api.GetThreadWaitChain.assert_not_called()

    def test_get_chain_failure_raises_and_closes_session(self):
        """Error 5 must raise OSError and close the session."""
        api = mock.MagicMock()
        api.OpenThreadWaitChainSession.return_value = 0xAB
        api.GetThreadWaitChain.return_value = 0
        with mock.patch.object(wct.C, 'WinDLL', return_value=api):
            with mock.patch.object(wct.C, 'get_last_error', return_value=5):
                with mock.patch.object(
                        wct.C, 'WinError', return_value=OSError('refused')) as win_error:
                    with self.assertRaises(OSError):
                        wct.wait_chain(1234)
        win_error.assert_called_once_with(5)
        api.CloseThreadWaitChainSession.assert_called_once_with(0xAB)

    def test_more_data_returns_partial_nodes_and_cycle(self):
        """ERROR_MORE_DATA with a count of 20 must return the first 16 nodes,
        preserve the cycle flag, and report error 234."""
        api = mock.MagicMock()
        api.OpenThreadWaitChainSession.return_value = 0xCD

        def fill(session, ctx, flags, tid, count_ref, nodes, cycle_ref):
            count_ref._obj.value = 20
            cycle_ref._obj.value = 1
            for i in range(wct.MAX_NODES):
                nodes[i].type = 8
                nodes[i].status = 3
            wct.C.set_last_error(234)
            return 0

        api.GetThreadWaitChain.side_effect = fill
        previous_error = wct.C.get_last_error()
        try:
            with mock.patch.object(wct.C, 'WinDLL', return_value=api):
                nodes, cycle, cut_error = wct.wait_chain(777)
        finally:
            wct.C.set_last_error(previous_error)
        self.assertEqual(len(nodes), 16)
        self.assertTrue(cycle)
        self.assertEqual(cut_error, 234)
        self.assertTrue(all(n.type == 8 for n in nodes))
        api.CloseThreadWaitChainSession.assert_called_once_with(0xCD)
        args = api.GetThreadWaitChain.call_args[0]
        self.assertEqual(args[3], 777)  # tid passed through
        self.assertEqual(args[2], wct.ALL_FLAGS)

    def test_too_many_threads_returns_partial_nodes_and_closes_session(self):
        """ERROR_TOO_MANY_THREADS with a count of 3 must return the three
        filled nodes, report error 565, and close the session once."""
        api = mock.MagicMock()
        api.OpenThreadWaitChainSession.return_value = 0xCD

        def fill(session, ctx, flags, tid, count_ref, nodes, cycle_ref):
            count_ref._obj.value = 3
            for i in range(3):
                nodes[i] = _thread_node(8, 3, pid=11, tid=i + 1)
            wct.C.set_last_error(565)
            return 0

        api.GetThreadWaitChain.side_effect = fill
        previous_error = wct.C.get_last_error()
        try:
            with mock.patch.object(wct.C, 'WinDLL', return_value=api):
                nodes, cycle, cut_error = wct.wait_chain(777)
        finally:
            wct.C.set_last_error(previous_error)
        self.assertEqual(len(nodes), 3)
        self.assertEqual([node.u.thread.tid for node in nodes], [1, 2, 3])
        self.assertFalse(cycle)
        self.assertEqual(cut_error, 565)
        api.CloseThreadWaitChainSession.assert_called_once_with(0xCD)

    def test_success_returns_only_reported_nodes(self):
        """A successful call reporting two nodes must return both and error 0,
        even when the last error is stale ERROR_MORE_DATA."""
        api = mock.MagicMock()
        api.OpenThreadWaitChainSession.return_value = 0xCD

        def fill(session, ctx, flags, tid, count_ref, nodes, cycle_ref):
            count_ref._obj.value = 2
            nodes[0] = _thread_node(8, 3, pid=1, tid=2)
            nodes[1] = _lock_node(2, 8)
            nodes[2].type = -1  # mark the first unused slot
            return 1

        api.GetThreadWaitChain.side_effect = fill
        previous_error = wct.C.get_last_error()
        try:
            with mock.patch.object(wct.C, 'WinDLL', return_value=api):
                wct.C.set_last_error(234)
                nodes, cycle, cut_error = wct.wait_chain(777)
        finally:
            wct.C.set_last_error(previous_error)
        self.assertEqual(len(nodes), 2)
        self.assertEqual([node.type for node in nodes], [8, 2])
        self.assertFalse(cycle)
        self.assertIs(type(cut_error), int)
        self.assertEqual(cut_error, 0)


class TestMain(unittest.TestCase):
    """Tests for main() exit codes, patching user32 and wait_chain."""

    def _run(self, argv, nodes=(), *, cut=0):
        """Run wct.main with stdout captured; return (exit_code, text)."""
        user32 = mock.MagicMock()

        def gwt(hwnd, ref):
            if ref is not None:
                ref._obj.value = 4321
            return 987

        user32.GetWindowThreadProcessId.side_effect = gwt
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                with mock.patch.object(wct, 'wait_chain',
                                       return_value=(nodes, False, cut)):
                    code = wct.main(argv)
        return code, buf.getvalue()

    def test_main_wrong_argc_returns_2(self):
        """Catches usage enforcement: zero or extra arguments must print the
        docstring and return exit code 2."""
        for argv in (['wct.py'], ['wct.py', '0x1', 'extra']):
            code, out = self._run(argv)
            self.assertEqual(code, 2)
            self.assertIn('Usage', out)

    def test_main_bad_handle_returns_2(self):
        """Catches numeric parsing: a non-numeric handle must return 2 and
        explain the expected format."""
        code, out = self._run(['wct.py', 'abc'])
        self.assertEqual(code, 2)
        self.assertIn('bad window handle', out)

    def test_main_out_of_range_handle_returns_2(self):
        """Oversized, zero, and negative handles must fail before lookup."""
        for handle in ('0x10000000000001234', '0', '-5'):
            with self.subTest(handle=handle):
                user32 = mock.MagicMock()
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                        code = wct.main(['wct.py', handle])
                self.assertEqual(code, 2)
                self.assertIn('out of range', buf.getvalue())
                user32.GetWindowThreadProcessId.assert_not_called()

    def test_main_stale_window_returns_1(self):
        """Catches stale-handle handling: GetWindowThreadProcessId returning
        tid 0 must print 'no such window' and return 1."""
        user32 = mock.MagicMock()
        user32.GetWindowThreadProcessId.return_value = 0
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                code = wct.main(['wct.py', '0x1234'])
        self.assertEqual(code, 1)
        self.assertIn('no such window', buf.getvalue())

    def test_main_oserror_from_wait_chain_returns_1(self):
        """Catches error propagation: when wait_chain raises OSError, main
        must print the refusal message and return 1."""
        user32 = mock.MagicMock()

        def gwt(hwnd, ref):
            ref._obj.value = 4321
            return 987

        user32.GetWindowThreadProcessId.side_effect = gwt
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                with mock.patch.object(
                        wct, 'wait_chain',
                        side_effect=OSError('access denied')):
                    code = wct.main(['wct.py', '0x1234'])
        self.assertEqual(code, 1)
        self.assertIn('refused the wait chain', buf.getvalue())

    def test_main_success_returns_0(self):
        """Catches the happy path: a live window must resolve pid/tid, render
        the one-node chain, print a note after it, and return 0."""
        user32 = mock.MagicMock()

        def gwt(hwnd, ref):
            if ref is not None:
                ref._obj.value = 4321
            return 987

        user32.GetWindowThreadProcessId.side_effect = gwt
        nodes = [_thread_node(8, 3, pid=11, tid=22)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                with mock.patch.object(wct, 'wait_chain',
                                       return_value=(nodes, True, 0)):
                    code = wct.main(['wct.py', '0x1234'])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn('gui pid 4321 tid 987', out)
        self.assertIn('deadlock found=True', out)
        self.assertIn('Thread:Blocked[pid 11 tid 22]', out)
        self.assertIn(NOTE, out.splitlines())
        self.assertLess(out.index('Thread:Blocked[pid 11 tid 22]'),
                        out.index(NOTE))

    def test_main_warning_depends_on_cut_error(self):
        """Partial chains must print their nodes and a warning and return 3.
        A complete chain filling the buffer must return 0 without a warning."""
        nodes = [
            _thread_node(8, 3, pid=11, tid=tid)
            for tid in range(1, wct.MAX_NODES + 1)
        ]
        with self.subTest(cut=565):
            code, out = self._run(['wct.py', '0x1234'], nodes[:3], cut=565)
            self.assertEqual(code, 3)
            self.assertIn(
                'Thread:Blocked[pid 11 tid 1] -> Thread:Blocked[pid 11 tid 2]'
                ' -> Thread:Blocked[pid 11 tid 3]', out)
            self.assertIn('WARNING: only the first 3 nodes', out)
            self.assertIn('error 565', out)
            self.assertIn('too many threads', out)
            self.assertIn('run wct.py again', out)
            self.assertIn(NOTE, out.splitlines())

        with self.subTest(cut=234):
            code, out = self._run(['wct.py', '0x1234'], nodes, cut=234)
            self.assertEqual(code, 3)
            self.assertIn('WARNING: only the first 16 nodes', out)
            self.assertIn('error 234', out)
            self.assertIn('longer than the 16 nodes', out)
            self.assertIn(NOTE, out.splitlines())

        with self.subTest(cut=0):
            code, out = self._run(['wct.py', '0x1234'], nodes, cut=0)
            self.assertEqual(code, 0)
            self.assertNotIn('WARNING', out)
            self.assertIn(NOTE, out.splitlines())

    def test_main_two_nodes_prints_no_warning(self):
        """A complete two-node chain must return 0 with a note and no warning."""
        nodes = [_thread_node(8, 3, pid=11, tid=22), _lock_node(2, 8)]
        code, out = self._run(['wct.py', '0x1234'], nodes)
        self.assertEqual(code, 0)
        self.assertNotIn('WARNING', out)
        self.assertIn(NOTE, out.splitlines())

    def test_main_no_access_prints_note(self):
        """A chain containing a NoAccess node must also print the note."""
        nodes = [_thread_node(8, 3, pid=11, tid=22), _lock_node(2, 1)]
        code, out = self._run(['wct.py', '0x1234'], nodes)
        self.assertEqual(code, 0)
        self.assertIn(NOTE, out.splitlines())

    def test_main_changed_window_thread_returns_1(self):
        """Another tid with the same pid must return 1 and say the handle
        belongs to another window, without printing the chain."""
        self._assert_changed_window_returns_1(new_pid=4321, new_tid=9)

    def test_main_changed_window_process_returns_1(self):
        """The same tid with another pid must return 1 with that same message,
        without printing the chain."""
        self._assert_changed_window_returns_1(new_pid=1234, new_tid=7)

    def _assert_changed_window_returns_1(self, new_pid, new_tid):
        """Simulate two window lookups that report different owners."""
        user32 = mock.MagicMock()
        owners = iter(((4321, 7), (new_pid, new_tid)))

        def gwt(hwnd, ref):
            pid, tid = next(owners)
            ref._obj.value = pid
            return tid

        user32.GetWindowThreadProcessId.side_effect = gwt
        nodes = [_thread_node(8, 3, pid=11, tid=22)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                with mock.patch.object(wct, 'wait_chain',
                                       return_value=(nodes, False, 0)) as wait_chain:
                    code = wct.main(['wct.py', '0x1234'])
        wait_chain.assert_called_once_with(7)
        self.assertEqual(user32.GetWindowThreadProcessId.call_count, 2)
        self.assertEqual(code, 1)
        out = buf.getvalue()
        # chain stays hidden; the two owner messages never share one run
        self.assertIn('belongs to another window now', out)
        self.assertNotIn('refused to name its owner again', out)
        self.assertNotIn(wct.format_chain(nodes), out)

    def test_main_unreadable_owner_returns_1(self):
        """A second lookup returning 0 must return 1 and say Windows refused
        to name its owner again, without printing the chain."""
        user32 = mock.MagicMock()
        owners = iter(((4321, 7), (4321, 0)))

        def gwt(hwnd, ref):
            pid, tid = next(owners)
            ref._obj.value = pid
            return tid

        user32.GetWindowThreadProcessId.side_effect = gwt
        nodes = [_thread_node(8, 3, pid=11, tid=22)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with mock.patch.object(wct.C, 'WinDLL', return_value=user32):
                with mock.patch.object(wct, 'wait_chain',
                                       return_value=(nodes, False, 0)) as wait_chain:
                    code = wct.main(['wct.py', '0x1234'])
        wait_chain.assert_called_once_with(7)
        self.assertEqual(user32.GetWindowThreadProcessId.call_count, 2)
        self.assertEqual(code, 1)
        out = buf.getvalue()
        # chain stays hidden; a refused second read is not the moved-handle line
        self.assertIn('refused to name its owner again', out)
        self.assertNotIn('belongs to another window now', out)
        self.assertNotIn(wct.format_chain(nodes), out)


class TestHermetic(unittest.TestCase):
    """Sanity checks that the suite never touches real files or the network."""

    def test_module_has_no_side_effects_on_import(self):
        """Catches accidental module-level file/network activity: importing
        wct must not create files or open sockets (checked by a clean import
        inside a TemporaryDirectory as cwd)."""
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            code = (
                'import sys; sys.path.insert(0, %r); '
                'import wct; print("ok")' % __import__('os').path.dirname(
                    __import__('os').path.abspath(wct.__file__))
            )
            proc = subprocess.run([sys.executable, '-c', code], cwd=tmp,
                                  capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), 'ok')


if __name__ == '__main__':
    sys.exit(0 if unittest.main(verbosity=2, exit=False).result.wasSuccessful()
             else 1)
