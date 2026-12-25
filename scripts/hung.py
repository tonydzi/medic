# SPDX-License-Identifier: MIT
"""Read-only diagnostic: list Windows windows that do not answer a WM_NULL ping.

Usage: python hung.py
Why: a program that calls SendMessage on a hung window of ANOTHER process hangs too.
Suspended UWP apps (SearchHost, WWAHost...) also do not answer; that is normal.
updated: 2026-12-24
"""
import ctypes as C
import ctypes.wintypes as W
import ntpath
import sys
from concurrent.futures import ThreadPoolExecutor

HWND_MESSAGE = -3      # parent of message-only windows, which EnumWindows skips
PING_TIMEOUT_MS = 2000  # a busy but healthy window normally answers sooner
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_TIMEOUT = 1460
MAX_WINDOWS = 20000    # stops the walk if the window list changes under us


def process_name(pid):
    """Return the executable name of a live pid, or '?' if it exited or is protected.

    Asks the kernel directly: `tasklist` hung for 20+ s on a loaded machine (2026-12-24).
    """
    k = C.WinDLL('kernel32', use_last_error=True)
    k.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    k.OpenProcess.restype = W.HANDLE
    k.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.c_void_p]
    k.CloseHandle.argtypes = [W.HANDLE]
    handle = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return f'? (error {C.get_last_error()})'
    try:
        size = W.DWORD(1024)
        path = C.create_unicode_buffer(size.value)
        ok = k.QueryFullProcessImageNameW(handle, 0, path, C.byref(size))
        # an exited process can keep a handle but has no image path any more
        if ok and path.value:
            return ntpath.basename(path.value)
        return f'? (error {C.get_last_error()})'
    finally:
        k.CloseHandle(handle)


def find_unresponsive(windows, probe, name_of):
    """Probe (hwnd, kind) pairs; return sorted rows for windows that did not answer.

    probe(hwnd) returns None for a healthy window, otherwise
    (pid, tid, class name with caption, visible, status). visible is the window style, not
    proof that a person can see it. name_of(pid) gives a name or '?': a console window can report the pid of a client that has already exited.
    """
    def check(item):
        """Probe one window and build its output row."""
        hwnd, kind = item
        # one bad window must not lose the results of all the others
        try:
            info = probe(hwnd)
        except OSError as error:
            return (0, '?', 0, kind, hex(hwnd), '', False, f'error {error}')
        if info is None:
            return None
        pid, tid, cls, visible, status = info
        try:
            name = name_of(pid)
        except OSError as error:
            name = f'? ({error})'
        return (pid, name, tid, kind, hex(hwnd), cls, visible, status)

    # threads: each silent window costs the full timeout, so probe in parallel
    with ThreadPoolExecutor(64) as pool:
        return sorted(r for r in pool.map(check, windows) if r)


def load_user32():
    """Load user32 with explicit signatures so 64-bit handles are not truncated."""
    u = C.WinDLL('user32', use_last_error=True)
    u.SendMessageTimeoutW.argtypes = [W.HWND, W.UINT, C.c_void_p, C.c_void_p,
                                      W.UINT, W.UINT, C.c_void_p]
    u.SendMessageTimeoutW.restype = C.c_ssize_t
    u.FindWindowExW.argtypes = [W.HWND, W.HWND, W.LPCWSTR, W.LPCWSTR]
    u.FindWindowExW.restype = W.HWND
    u.GetWindowThreadProcessId.argtypes = [W.HWND, C.c_void_p]
    u.GetWindowThreadProcessId.restype = W.DWORD
    u.GetClassNameW.argtypes = [W.HWND, W.LPWSTR, C.c_int]
    u.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, C.c_int]
    u.IsWindow.argtypes = u.IsWindowVisible.argtypes = [W.HWND]
    return u


def list_windows(u):
    """Return (windows, gap).

    windows: (hwnd, 'top') for top-level and (hwnd, 'msg') for message-only windows.
    gap: '' for a complete list, otherwise the reason why some windows are missing.
    """
    found, gap = [], ''
    proto = C.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)

    def on_window(hwnd, _):
        """Collect one window; True tells Windows to continue."""
        found.append((hwnd, 'top'))
        return True

    # a silent failure here would print a false "no hung windows"
    if not u.EnumWindows(proto(on_window), 0):
        raise C.WinError(C.get_last_error())
    hwnd = None
    # message-only windows are walked as a linked list
    while len(found) < MAX_WINDOWS:
        C.set_last_error(0)
        hwnd = u.FindWindowExW(W.HWND(HWND_MESSAGE), hwnd, None, None)
        if not hwnd:
            # NULL means "end of list" only without an error; a window closed
            # mid-walk gives NULL plus an error, and the rest is never seen
            error = C.get_last_error()
            if error:
                gap = f'walk stopped with error {error}; run again'
            break
        found.append((hwnd, 'msg'))
    else:
        gap = f'stopped at {MAX_WINDOWS} windows'
    return found, gap


def make_probe(u):
    """Build the live probe used by find_unresponsive."""
    def owner(hwnd):
        """Return (pid, tid, error); tid 0 means Windows did not name the owner."""
        pid = W.DWORD()
        C.set_last_error(0)
        tid = u.GetWindowThreadProcessId(hwnd, C.byref(pid))
        return pid.value, tid, C.get_last_error()

    def probe(hwnd):
        """Ping one window; None if it answered.

        status: 'timeout' = silent window, 'unknown' = the ping failed and Windows gave
        no reason, 'error N' = Windows refused the ping, 'gone' = closed during the ping.
        """
        result = C.c_size_t()
        pid, tid, first_error = owner(hwnd)
        C.set_last_error(0)
        if u.SendMessageTimeoutW(hwnd, 0, None, None, 0, PING_TIMEOUT_MS, C.byref(result)):
            return None
        error = C.get_last_error()  # read before other calls overwrite it
        cls = C.create_unicode_buffer(256)
        C.set_last_error(0)
        # an empty class would look like a fact, so show the refusal instead
        name = cls.value if u.GetClassNameW(hwnd, cls, 256) else f'? (error {C.get_last_error()})'
        # the caption lets a person recognise the window; Windows keeps a copy of it,
        # so reading it does not wait for the silent window
        title = C.create_unicode_buffer(256)
        C.set_last_error(0)
        if u.GetWindowTextW(hwnd, title, 256):
            name = f'{name} "{title.value}"'
        elif C.get_last_error():
            # 0 without an error is just an empty caption; with an error it is a refusal
            name = f'{name} caption ? (error {C.get_last_error()})'
        # only 1460 proves a timeout; 0 is a failure without a reason
        status = {ERROR_TIMEOUT: 'timeout', 0: 'unknown'}.get(error, f'error {error}')
        visible = bool(u.IsWindowVisible(hwnd))
        # last step on purpose: a window closed meanwhile is not hung, and Windows can give
        # its handle to a new window, whose class and caption must not get the old pid
        pid_now, tid_now, last_error = owner(hwnd)
        if not u.IsWindow(hwnd):
            return pid, tid, '', False, 'gone'
        # owners can be compared only after two successful reads; a live window with a
        # failed read must stay visible as "could not check"
        if not tid or not tid_now:
            # keep whichever owner Windows did name
            return (pid_now or pid, tid_now or tid, name, visible,
                    f'error {last_error if tid else first_error} reading the owner; run again')
        if (tid_now, pid_now) != (tid, pid):
            return pid, tid, '', False, 'gone'
        return pid, tid, name, visible, status
    return probe


def main():
    """Print the silent windows; return 0, 3 if the list is incomplete, 1 if Windows refused it."""
    u = load_user32()
    try:
        windows, gap = list_windows(u)
    except OSError as error:
        print(f'Windows refused to list the windows: {error}; '
              'run again from a terminal on the logged-in desktop')
        return 1
    rows = find_unresponsive(windows, make_probe(u), process_name)
    gone = sum(row[-1] == 'gone' for row in rows)
    rows = [row for row in rows if row[-1] != 'gone']  # nothing left to inspect
    silent = sum(row[-1] == 'timeout' for row in rows)
    print('windows', len(windows), 'no answer', silent, 'could not check', len(rows) - silent,
          'closed meanwhile', gone)
    print('scope: top-level windows of desktop apps and message-only windows of THIS session and desktop; '
          'child windows are not checked; run it where the hung window is')
    for row in rows:
        print(row)
    if silent:
        print("NOTE: 'timeout' can also be a busy window or a suspended UWP app; run again before closing anything")
    if gap:
        print('WARNING: incomplete list,', gap)
    return 3 if gap else 0


if __name__ == '__main__':
    sys.exit(main())
