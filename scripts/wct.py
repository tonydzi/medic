# SPDX-License-Identifier: MIT
"""Read-only diagnostic: show what the GUI thread of a window is waiting for.

Usage: python wct.py <hwnd>
Uses the Windows Wait Chain Traversal API (GetThreadWaitChain).
updated: 2026-12-24
"""
import ctypes as C
import ctypes.wintypes as W
import sys

# WCT_OBJECT_TYPE and WCT_OBJECT_STATUS from wct.h; both enums start at 1
TYPES = ['?', 'CritSec', 'SendMessage', 'Mutex', 'Alpc', 'Com', 'ThreadWait',
         'ProcWait', 'Thread', 'ComActivation', 'Unknown', 'SocketIo', 'SmbIo']
STATUSES = ['?', 'NoAccess', 'Running', 'Blocked', 'PidOnly', 'PidOnlyRpcss',
            'Owned', 'NotOwned', 'Abandoned', 'Unknown', 'Error']
THREAD = 8         # only this node type carries pid and tid
MAX_NODES = 16     # WCT_MAX_NODE_COUNT
ALL_FLAGS = 7      # WCT_OUT_OF_PROC | _COM | _CS flags from wct.h
# failure codes that still return a valid beginning of the chain
PARTIAL = {234: 'the chain is longer than the 16 nodes Windows returns',
           565: 'too many threads for Windows to finish the search'}


class Lock(C.Structure):
    """LockObject branch of WAITCHAIN_NODE_INFO."""
    _fields_ = [('name', C.c_wchar * 128), ('timeout', C.c_longlong), ('alertable', W.BOOL)]


class Thread(C.Structure):
    """ThreadObject branch of WAITCHAIN_NODE_INFO."""
    _fields_ = [('pid', W.DWORD), ('tid', W.DWORD), ('wait', W.DWORD), ('switches', W.DWORD)]


class Body(C.Union):
    """The union; the node type decides which branch is valid."""
    _fields_ = [('lock', Lock), ('thread', Thread)]


class Node(C.Structure):
    """WAITCHAIN_NODE_INFO."""
    _fields_ = [('type', C.c_int), ('status', C.c_int), ('u', Body)]


def label(table, value):
    """Name an enum value; unknown future values stay visible as numbers."""
    return table[value] if 0 <= value < len(table) else str(value)


def format_chain(nodes):
    """Render nodes as 'Thread:Blocked[pid 1 tid 2] -> SendMessage:Abandoned[]'."""
    parts = []
    for node in nodes:
        # reading the wrong union branch would print garbage
        if node.type == THREAD:
            detail = f'pid {node.u.thread.pid} tid {node.u.thread.tid}'
        else:
            detail = node.u.lock.name
        parts.append(f'{label(TYPES, node.type)}:{label(STATUSES, node.status)}[{detail}]')
    return ' -> '.join(parts)


def wait_chain(tid):
    """Return (nodes, is_deadlock, cut_error) for a thread; raises OSError if Windows refuses.

    cut_error: 0 for a complete chain, else the PARTIAL code that explains why only its
    beginning was returned.
    """
    api = C.WinDLL('advapi32', use_last_error=True)
    api.OpenThreadWaitChainSession.argtypes = [W.DWORD, C.c_void_p]
    api.OpenThreadWaitChainSession.restype = C.c_void_p
    api.CloseThreadWaitChainSession.argtypes = [C.c_void_p]
    api.CloseThreadWaitChainSession.restype = None
    api.GetThreadWaitChain.argtypes = [C.c_void_p, C.c_void_p, W.DWORD, W.DWORD,
                                       C.c_void_p, C.c_void_p, C.c_void_p]
    session = api.OpenThreadWaitChainSession(0, None)
    if not session:
        raise C.WinError(C.get_last_error())
    try:
        nodes, count, cycle = (Node * MAX_NODES)(), W.DWORD(MAX_NODES), W.BOOL()
        ok = api.GetThreadWaitChain(session, None, ALL_FLAGS, tid,
                                      C.byref(count), nodes, C.byref(cycle))
        error = C.get_last_error()
        if not ok and error not in PARTIAL:
            raise C.WinError(error)
        # count is the full length of the chain and may exceed the buffer
        return list(nodes[:min(count.value, MAX_NODES)]), bool(cycle.value), 0 if ok else error
    finally:
        api.CloseThreadWaitChainSession(session)


def main(argv):
    """Resolve the window's thread and print its wait chain; return an exit code."""
    if len(argv) != 2:
        print(__doc__)
        return 2
    user32 = C.WinDLL('user32')
    user32.GetWindowThreadProcessId.argtypes = [W.HWND, C.c_void_p]
    user32.GetWindowThreadProcessId.restype = W.DWORD
    pid = W.DWORD()
    try:
        hwnd = int(argv[1], 0)
    except ValueError:
        print(f'bad window handle {argv[1]!r}; expected a number, e.g. 0x1234')
        return 2
    # ctypes silently drops extra bits, which could turn a typo into someone else's window
    if not 0 < hwnd < 1 << (8 * C.sizeof(W.HWND)):
        print(f'bad window handle {argv[1]!r}; out of range')
        return 2
    tid = user32.GetWindowThreadProcessId(hwnd, C.byref(pid))
    # tid 0 means the handle is stale or was mistyped
    if not tid:
        print('no such window, or Windows refused to name its owner; take a fresh handle from hung.py')
        return 1
    try:
        nodes, cycle, cut = wait_chain(tid)
    except OSError as error:
        print(f'Windows refused the wait chain: {error}; try a fresh handle or an admin terminal')
        return 1
    # the handle may have passed to another window while we were asking
    now = W.DWORD()
    tid_now = user32.GetWindowThreadProcessId(hwnd, C.byref(now))
    if not tid_now:
        print('the window closed, or Windows refused to name its owner again; take a fresh handle from hung.py')
        return 1
    if (tid_now, now.value) != (tid, pid.value):
        print('the handle belongs to another window now; take a fresh handle from hung.py')
        return 1
    print(f'gui pid {pid.value} tid {tid} deadlock found={cycle}: {format_chain(nodes)}')
    if cut:
        print(f'WARNING: only the first {len(nodes)} nodes are shown, error {cut} ({PARTIAL[cut]}); '
              'run wct.py again, and check the last node shown')
    # printed always: WCT does not see every kind of wait (COM owners, protected processes)
    print('NOTE: Windows does not see every wait; no SendMessage or no deadlock here is not proof')
    return 3 if cut else 0  # 3 = incomplete, the same as in hung.py


if __name__ == '__main__':
    sys.exit(main(sys.argv))
