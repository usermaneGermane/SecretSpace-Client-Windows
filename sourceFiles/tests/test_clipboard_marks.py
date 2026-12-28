"""
A copied secret carries the marks that keep it out of Windows' clipboard
history and cloud clipboard (SEC-95).

Every test runs in a child process that has moved to another window station
than the desktop's: that has a clipboard of its own, so the one of the PC is
neither read nor changed.
"""

import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows' clipboard")

ALONE = r'''
import ctypes, sys, time
from ctypes import wintypes
sys.path.insert(0, sys.argv[1])
user = ctypes.WinDLL("user32", use_last_error=True)
for f in (user.CreateWindowStationW, user.CreateDesktopW, user.GetClipboardData):
    f.restype = wintypes.HANDLE
user.CreateDesktopW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p,
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
for f in (user.SetProcessWindowStation, user.SetThreadDesktop):
    f.argtypes = [wintypes.HANDLE]
station = user.CreateWindowStationW(None, 0, 0x37F, None)
assert station and user.SetProcessWindowStation(station)
desktop = user.CreateDesktopW("d", None, None, 0, 0x1FF, None)
assert desktop and user.SetThreadDesktop(desktop)
# Not the desktop's own (WinSta0): the PC's clipboard is out of reach.
name = ctypes.create_unicode_buffer(256)
user.GetProcessWindowStation.restype = wintypes.HANDLE
assert user.GetUserObjectInformationW(wintypes.HANDLE(
    user.GetProcessWindowStation()), 2, name, 512, None)
assert name.value.startswith("Service-"), name.value
import pyperclip
pyperclip.copy("")                      # what an earlier test left there
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.GlobalLock.restype = ctypes.c_void_p
kernel.GlobalLock.argtypes = kernel.GlobalUnlock.argtypes = [wintypes.HANDLE]

def number(name):
    """The DWORD under a format's name, None if it is not there."""
    kind = user.RegisterClipboardFormatW(name)
    assert user.OpenClipboard(None)
    try:
        memory = user.GetClipboardData(kind)
        if not memory:
            return None
        value = ctypes.cast(kernel.GlobalLock(memory),
                            ctypes.POINTER(wintypes.DWORD))[0]
        kernel.GlobalUnlock(memory)
        return value
    finally:
        user.CloseClipboard()

NAMES = ("ExcludeClipboardContentFromMonitorProcessing",
         "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard")
def marks():
    return [number(n) for n in NAMES]
SECRET = "pässwörd \U0001f511 1"
'''


def alone(code):
    source = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run([sys.executable, "-X", "utf8", "-c", ALONE + code,
                           source], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_a_secret_is_marked_and_other_text_is_not():
    alone('''
import clipboard
before = user.GetClipboardSequenceNumber()
clipboard.copy_secret(SECRET)
assert clipboard.paste() == SECRET
assert marks() == [0, 0, 0], marks()
clipboard.copy("a username")
assert clipboard.paste() == "a username" and marks() == [None] * 3
''')


def test_the_app_marks_what_it_copies_and_still_clears_it():
    alone('''
import gui
class Root:
    def after(self, ms, work): self.ms, self.work = ms, work
    def after_cancel(self, job): pass
class App:
    _copy = gui.PasswordManagerGUI._copy
    _clear_clipboard = gui.PasswordManagerGUI._clear_clipboard
    _clip_job = _clip_text = None
    root = Root()
    def toast(self, *a): pass
import clipboard
app = App()
app._copy(SECRET, "copied", sensitive=True)
assert clipboard.paste() == SECRET and marks() == [0, 0, 0]
assert app.root.ms == 30000
app.root.work()
assert clipboard.paste() == ""
app._copy(SECRET, "copied", sensitive=True)
clipboard.copy("something else")
app.root.work()
assert clipboard.paste() == "something else"        # not ours: left alone
app._copy("name", "copied")
assert marks() == [None] * 3
''')


def test_the_command_line_marks_it_and_clears_it():
    alone('''
import cli_clipboard, clipboard
seen = []
cli_clipboard.time = type("T", (), {"sleep": staticmethod(
    lambda s: seen.append((clipboard.paste() == SECRET, marks())))})
cli_clipboard.hold(SECRET, 30)
assert seen == [(True, [0, 0, 0])], seen
assert clipboard.paste() == ""
''')


def test_without_its_marks_nothing_is_copied():
    alone('''
import clipboard
clipboard.copy("before")
give = clipboard._give
def fails(user, kind, data):
    if kind == user.RegisterClipboardFormatW(NAMES[1]):
        raise OSError("no")
    give(user, kind, data)
clipboard._give = fails
try:
    clipboard.copy_secret(SECRET)
except OSError:
    pass
else:
    raise SystemExit("no error")
assert clipboard.paste() == ""
''')
