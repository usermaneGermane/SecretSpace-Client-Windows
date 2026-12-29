"""
A door into the running app for programs of this user: a local pipe (a
named pipe on Windows, a socket in a private folder elsewhere) with a random
name and a random key, written to a session file only this user can read.

Used by the AI agents' door (ai_access) and the browsers' (browser_access).
One question, one answer, both JSON; whoever does not know the key is not
answered at all, and does not hold up the others. Nobody but this user can
open it: on Windows the pipe's own permissions say so, elsewhere the
folder's. No wall against programs that already run as the same user: they
can read the session file too.
"""

import json
import os
import secrets
import shutil
import tempfile
import threading
import time
from multiprocessing import AuthenticationError
from multiprocessing.connection import (Client, Listener, answer_challenge,
                                        deliver_challenge)

import vault

#: How long a program may take to say what it wants.
ASK_SECONDS = 5
#: How long closing waits for its own knock to get in.
KNOCK_SECONDS = 3
MESSAGE_BYTES = 64 * 1024
NOT_UNDERSTOOD = "The question was not understood."


class Refused(Exception):
    """Told to the asking program as it is."""


# ---------------------------------------------------------------------------
# The listening end, also of the command line's session (cli_agent)
# ---------------------------------------------------------------------------
if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    from multiprocessing.connection import BUFSIZE, PipeListener

    import _winapi

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD),
                    ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    #: No program on another computer (CreateNamedPipe).
    _PIPE_REJECT_REMOTE_CLIENTS = 8

    def user_sid() -> str:
        """The Windows user this program runs as: S-1-5-21-..."""
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        advapi.OpenProcessToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)]
        advapi.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        token = wintypes.HANDLE()
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8,
                                       ctypes.byref(token)):   # TOKEN_QUERY
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            room, size = ctypes.create_string_buffer(512), wintypes.DWORD()
            if not advapi.GetTokenInformation(token, 1, room, len(room),
                                              ctypes.byref(size)):  # TokenUser
                raise ctypes.WinError(ctypes.get_last_error())
            sid = ctypes.cast(room, ctypes.POINTER(ctypes.c_void_p))[0]
            text = ctypes.c_void_p()
            if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return ctypes.wstring_at(text.value)
            finally:
                kernel.LocalFree(text)
        finally:
            kernel.CloseHandle(token)

    class _OwnPipeListener(PipeListener):
        """A named pipe only this Windows user can open. Python's own gives
        it the default permissions: everyone may read, and so connect."""

        def __init__(self, address):
            advapi = ctypes.WinDLL("advapi32", use_last_error=True)
            convert = \
                advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
            convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                ctypes.POINTER(ctypes.c_void_p),
                                ctypes.c_void_p]
            found = ctypes.c_void_p()
            # Protected, and one entry: all for this user, nothing for others.
            if not convert(f"D:P(A;;GA;;;{user_sid()})", 1,
                           ctypes.byref(found), None):
                raise ctypes.WinError(ctypes.get_last_error())
            # Kept as long as the program runs (a few bytes a door).
            self._security = _SecurityAttributes(
                ctypes.sizeof(_SecurityAttributes), found, False)
            super().__init__(address)

        def _new_handle(self, first=False):
            flags = _winapi.PIPE_ACCESS_DUPLEX | _winapi.FILE_FLAG_OVERLAPPED
            if first:
                flags |= _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE
            return _winapi.CreateNamedPipe(
                self._address, flags,
                _winapi.PIPE_TYPE_MESSAGE | _winapi.PIPE_READMODE_MESSAGE
                | _winapi.PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS,
                _winapi.PIPE_UNLIMITED_INSTANCES, BUFSIZE, BUFSIZE,
                _winapi.NMPWAIT_WAIT_FOREVER,
                ctypes.addressof(self._security))


def listen(address: str):
    """
    A listener at ``address`` (a named pipe on Windows, else a socket in a
    folder only this user can enter). Its accept() does not ask for the key:
    call :func:`proven` with what it gives, on a thread of its own.
    """
    if os.name == "nt":
        return _OwnPipeListener(address)
    return Listener(address, "AF_UNIX")


class _InTime:
    """A connection for the handshake, whose reads end at a deadline."""

    def __init__(self, connection, seconds):
        self._connection = connection
        self._until = time.monotonic() + seconds
        self.send_bytes = connection.send_bytes

    def recv_bytes(self, maxlength=None):
        if not self._connection.poll(max(0, self._until - time.monotonic())):
            raise EOFError("nothing was said")
        return self._connection.recv_bytes(maxlength)


def proven(connection, key: bytes, seconds: float = ASK_SECONDS) -> bool:
    """Does the caller know the key? Both sides prove it, as Client and
    Listener do between them; one that says nothing is given up on."""
    try:
        patient = _InTime(connection, seconds)
        deliver_challenge(patient, key)
        answer_challenge(patient, key)
        return True
    except (OSError, EOFError, AuthenticationError, ValueError):
        return False


class Door:
    """The app's end of the pipe, open until ``close()``."""

    def __init__(self, session_path: str, answer, prefix: str,
                 refused=Refused, message_bytes=MESSAGE_BYTES,
                 closed_text="SecretSpace was locked."):
        """``answer(request)`` runs on a worker thread; returns a dict or
        raises ``refused``."""
        self._answer = answer
        self._refused = refused
        self._bytes = message_bytes
        self._closed_text = closed_text
        self._path = session_path
        self._key = secrets.token_bytes(32)
        self._folder = None
        self._open = True
        if os.name == "nt":
            self.address = r"\\.\pipe\SecretSpace-" + prefix + "-" + \
                secrets.token_hex(16)
        else:
            self._folder = tempfile.mkdtemp(
                prefix="secretspace-" + prefix + "-",
                dir=os.environ.get("XDG_RUNTIME_DIR") or None)
            self.address = os.path.join(self._folder, "s")
        self._listener = listen(self.address)
        vault._write_file_atomic(self._path, json.dumps(
            {"address": self.address, "key": self._key.hex()}).encode())
        threading.Thread(target=self._listen, daemon=True).start()

    @property
    def is_open(self) -> bool:
        return self._open

    def close(self) -> None:
        if not self._open:
            return
        self._open = False
        try:
            with open(self._path, encoding="utf-8") as f:
                ours = json.load(f).get("address") == self.address
            if ours:
                os.remove(self._path)
        except (OSError, ValueError, AttributeError):
            pass
        # Closing a listener does not wake an accept() that waits: knock.
        def knock():
            try:
                connection = _connect(self.address, self._key, KNOCK_SECONDS)
                if connection is not None:
                    connection.close()
            except Exception:
                pass
            try:
                self._listener.close()
            except Exception:
                pass
            if self._folder:
                shutil.rmtree(self._folder, ignore_errors=True)
        threading.Thread(target=knock, daemon=True).start()

    def _listen(self):
        while self._open:
            try:
                connection = self._listener.accept()
            except (OSError, EOFError, ValueError):
                time.sleep(0.05)
                continue
            if not self._open:
                connection.close()
                return
            threading.Thread(target=self._handle, args=(connection,),
                             daemon=True).start()

    def _handle(self, connection):
        try:
            if not proven(connection, self._key) or \
                    not connection.poll(ASK_SECONDS):
                return
            try:
                request = json.loads(connection.recv_bytes(self._bytes))
                if not isinstance(request, dict):
                    raise ValueError
                reply = self._answer(request)
            except self._refused as e:
                reply = {"refused": str(e)}
            except (ValueError, UnicodeDecodeError, RecursionError):
                reply = {"refused": NOT_UNDERSTOOD}
            if not self._open:
                reply = {"refused": self._closed_text}
            connection.send_bytes(json.dumps(reply).encode("utf-8"))
        except (OSError, EOFError):
            pass                        # hung up
        finally:
            connection.close()


def _connect(address: str, key: bytes, wait: float):
    """``Client(address, authkey=key)`` that gives up after ``wait`` seconds.

    Its handshake has no timeout of its own: a pipe that takes the connection
    but never answers (a listener between its last accept() and its close())
    would hold the caller forever. So it runs on a daemon thread; ``None``
    when that is not done in time (a connection made later is closed),
    otherwise the connection or what ``Client`` raised."""
    lock = threading.Lock()
    box = {}

    def work():
        try:
            connection = Client(address, authkey=key)
        except Exception as e:
            with lock:
                box["error"] = e
            return
        with lock:
            if not box.get("gave_up"):
                box["connection"] = connection
                return
        connection.close()

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(wait)
    with lock:
        if "connection" in box:
            return box["connection"]
        if "error" in box:
            raise box["error"]
        box["gave_up"] = True
    return None


def ask(session_path: str, request: dict, wait: float, closed_text: str,
        refused=Refused) -> dict:
    """Ask the open app. ``refused`` when it says no or is not there."""
    try:
        with open(session_path, encoding="utf-8") as f:
            found = json.load(f)
        connection = _connect(str(found["address"]),
                              bytes.fromhex(found["key"]), wait)
        if connection is None:
            raise refused("SecretSpace did not answer.")
        with connection as c:
            c.send_bytes(json.dumps(request).encode("utf-8"))
            if not c.poll(wait):
                raise refused("SecretSpace did not answer.")
            reply = json.loads(c.recv_bytes())
    except (OSError, EOFError, ValueError, KeyError, TypeError,
            AuthenticationError):
        raise refused(closed_text) from None
    if not isinstance(reply, dict):
        raise refused(closed_text)
    if "refused" in reply:
        raise refused(reply["refused"])
    return reply
