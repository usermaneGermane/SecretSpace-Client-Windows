"""The doors into the running app and the command line's session: who can
open them, and that a caller who says nothing holds nobody up."""

import json
import os
import threading
import time
from multiprocessing.connection import Client

import pytest

import accounts
import cli_agent
import local_door
from test_account_sync import PW, cheap_argon2                  # noqa: F401

windows = pytest.mark.skipif(os.name != "nt", reason="named pipes")


@pytest.fixture
def door(tmp_path):
    session = str(tmp_path / "x.session")
    door = local_door.Door(session, lambda r: {"got": r}, "test")
    door.session = session
    yield door
    door.close()


def ask(door, wait=10):
    return local_door.ask(door.session, {"a": 1}, wait, "closed")


def connect_and_say_nothing(address):
    """Connected, the handshake not even begun."""
    if os.name == "nt":
        for _ in range(100):
            try:
                return open(address, "r+b", buffering=0)
            except OSError:             # all taken: the next one is coming
                time.sleep(0.02)
    import socket
    s = socket.socket(socket.AF_UNIX)
    s.connect(address)
    return s


def test_silent_callers_hold_nobody_up(door):
    silent = [connect_and_say_nothing(door.address) for _ in range(4)]
    started = time.monotonic()
    assert ask(door) == {"got": {"a": 1}}
    assert time.monotonic() - started < local_door.ASK_SECONDS - 1
    for s in silent:
        s.close()


def test_a_silent_caller_is_given_up_on(tmp_path, monkeypatch):
    monkeypatch.setattr(local_door, "ASK_SECONDS", 0.3)
    monkeypatch.setattr(local_door.proven, "__defaults__", (0.3,))
    session = str(tmp_path / "y.session")
    door = local_door.Door(session, lambda r: {}, "test")
    before = threading.active_count()
    silent = connect_and_say_nothing(door.address)
    deadline = time.monotonic() + 5
    time.sleep(0.6)
    while threading.active_count() > before and time.monotonic() < deadline:
        time.sleep(0.05)
    assert threading.active_count() <= before
    silent.close()
    door.close()


def test_a_stranger_gets_nothing(door):
    asked = []
    door._answer = asked.append
    with pytest.raises(Exception):
        with Client(door.address, authkey=b"\0" * 32) as c:
            c.send_bytes(b"{}")
            c.recv_bytes()
    # One that skips the handshake and just asks.
    with Client(door.address) as c:
        c.send_bytes(b'{"a": 1}')
        said = []
        try:
            while c.poll(2):
                said.append(c.recv_bytes())
        except (EOFError, OSError):
            pass
    assert not asked and not any(b"got" in s for s in said)


def test_a_silent_caller_does_not_hold_up_the_command_line(tmp_path):
    account = accounts.prepare_account("alice", PW).save()
    cli_agent.start(account, 1)
    try:
        with open(cli_agent.session_path("alice"), encoding="utf-8") as f:
            address = json.load(f)["address"]
        silent = connect_and_say_nothing(address)
        assert cli_agent.opened("alice") is not None
        silent.close()
        if os.name == "nt":
            assert _entries(address) == [_only_this_user()]
    finally:
        assert cli_agent.stop("alice")


# --- Windows: the pipe's own permissions --------------------------------------
def _only_this_user():
    # Windows writes the built-in Administrator (as on GitHub) as "LA".
    sid = local_door.user_sid()
    return ("A", "FA", "LA" if sid.endswith("-500") else sid)


def _entries(address):
    """[(type, rights, who)] of the pipe's permissions."""
    import ctypes
    import re
    from ctypes import wintypes
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    pipe = open(address, "r+b", buffering=0)
    try:
        import msvcrt
        descriptor, text = ctypes.c_void_p(), ctypes.c_wchar_p()
        # SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION
        assert advapi.GetSecurityInfo(
            wintypes.HANDLE(msvcrt.get_osfhandle(pipe.fileno())), 6, 4, None,
            None, None, None, ctypes.byref(descriptor)) == 0
        assert advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, 4, ctypes.byref(text), None)
        sddl = text.value
    finally:
        pipe.close()
    assert sddl.startswith("D:P"), sddl
    return [(kind, rights, who) for kind, rights, who in
            re.findall(r"\((\w+);\w*;(\w+);;;([\w-]+)\)", sddl)]


@windows
def test_only_this_windows_user_has_rights_on_the_pipe(door):
    assert _entries(door.address) == [_only_this_user()]
    assert ask(door)                        # the second instance as well
    assert _entries(door.address) == [_only_this_user()]


@windows
def test_another_user_cannot_even_connect(door):
    """As someone who is not this user (this program's rights with the user
    and the administrators taken out): opening the pipe is refused."""
    import ctypes
    from ctypes import wintypes
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]
    away = (SidAndAttributes * 2)()
    for i, sid in enumerate((local_door.user_sid(), "S-1-5-32-544")):
        found = ctypes.c_void_p()
        assert advapi.ConvertStringSidToSidW(sid, ctypes.byref(found))
        away[i].sid = found.value
    token, other = wintypes.HANDLE(), wintypes.HANDLE()
    # DUPLICATE | IMPERSONATE | QUERY
    assert advapi.OpenProcessToken(wintypes.HANDLE(kernel.GetCurrentProcess()),
                                   2 | 4 | 8, ctypes.byref(token))
    assert advapi.CreateRestrictedToken(token, 0, 2, away, 0, None, 0, None,
                                        ctypes.byref(other))
    assert advapi.ImpersonateLoggedOnUser(other)
    try:
        # To read only: what Windows gives everyone on an ordinary pipe.
        handle = kernel.CreateFileW(door.address, 0x80000000, 0, None, 3, 0,
                                    None)
        error = ctypes.get_last_error()
    finally:
        assert advapi.RevertToSelf()
        kernel.CloseHandle(token)
        kernel.CloseHandle(other)
    assert handle == wintypes.HANDLE(-1).value and error == 5
