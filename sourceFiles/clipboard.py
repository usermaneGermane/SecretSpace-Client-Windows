"""
The clipboard, on Windows. (The app for Linux has its own file of this name.)

Ordinary text goes through pyperclip. A secret is put there with the marks
Windows and clipboard managers look for, in the same session, so there is no
moment without them: Windows then keeps it out of the clipboard history
(Win+V) and does not send it to the user's other devices.
"""

import ctypes
import time
from ctypes import wintypes

import pyperclip

#: The marks (Microsoft: "Clipboard Formats", Cloud Clipboard and Clipboard
#: History formats). The first counts by being there; the others are a DWORD,
#: 0 for no. The last is an older sign that clipboard managers respect.
MARKS = (("ExcludeClipboardContentFromMonitorProcessing", 0),
         ("CanIncludeInClipboardHistory", 0),
         ("CanUploadToCloudClipboard", 0),
         ("Clipboard Viewer Ignore", 0))
_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 2
#: Another program may have the clipboard open for a moment.
_TRIES, _TRY_SECONDS = 50, 0.01


def _user32():
    user = ctypes.WinDLL("user32", use_last_error=True)
    user.OpenClipboard.argtypes = [wintypes.HWND]
    user.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user.SetClipboardData.restype = wintypes.HANDLE
    user.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user.RegisterClipboardFormatW.restype = wintypes.UINT
    user.DestroyWindow.argtypes = [wintypes.HWND]
    user.CreateWindowExW.restype = wintypes.HWND
    user.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
        wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    return user


def _give(user, kind, data: bytes):
    """Hand ``data`` to the open clipboard; it owns the memory then."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel.GlobalLock.restype = wintypes.LPVOID
    kernel.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel.GlobalFree.argtypes = [wintypes.HGLOBAL]
    memory = kernel.GlobalAlloc(_GMEM_MOVEABLE, len(data))
    if not memory:
        raise ctypes.WinError(ctypes.get_last_error())
    place = kernel.GlobalLock(memory)
    if place:
        ctypes.memmove(place, data, len(data))
        kernel.GlobalUnlock(memory)
    if not place or not kind or not user.SetClipboardData(kind, memory):
        error = ctypes.WinError(ctypes.get_last_error())
        kernel.GlobalFree(memory)
        raise error


def copy_secret(text: str) -> None:
    """Put ``text`` on the clipboard, marked as not for keeping. OSError if
    it cannot: then nothing is there, never the text without its marks."""
    user = _user32()
    kinds = [(user.RegisterClipboardFormatW(name), value)
             for name, value in MARKS]
    # The clipboard needs a window as its owner; this one is never shown.
    window = user.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, None, None,
                                  None, None)
    if not window:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        for left in reversed(range(_TRIES)):
            if user.OpenClipboard(window):
                break
            if not left:
                raise ctypes.WinError(ctypes.get_last_error())
            time.sleep(_TRY_SECONDS)
        try:
            if not user.EmptyClipboard():
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                for kind, value in kinds:
                    _give(user, kind, value.to_bytes(4, "little"))
                _give(user, _CF_UNICODETEXT, (text + "\0").encode("utf-16-le"))
            except OSError:
                user.EmptyClipboard()
                raise
        finally:
            user.CloseClipboard()
    finally:
        user.DestroyWindow(window)


def copy(text: str) -> None:
    """Put ``text``, not a secret, on the clipboard."""
    pyperclip.copy(text)


def paste():
    """What the clipboard holds as text."""
    return pyperclip.paste()
