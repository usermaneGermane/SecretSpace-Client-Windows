"""
A door into the running app for programs of this user: a local pipe (a
named pipe on Windows, a socket in a private folder elsewhere) with a random
name and a random key, written to a session file only this user can read.

Used by the AI agents' door (ai_access) and the browsers' (browser_access).
One question, one answer, both JSON; whoever does not know the key is not
answered at all. No wall against programs that already run as the same user:
they can read the session file too.
"""

import json
import os
import secrets
import shutil
import tempfile
import threading
import time
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener

import vault

#: How long a program may take to say what it wants.
ASK_SECONDS = 5
#: How long closing waits for its own knock to get in.
KNOCK_SECONDS = 3
MESSAGE_BYTES = 64 * 1024
NOT_UNDERSTOOD = "The question was not understood."


class Refused(Exception):
    """Told to the asking program as it is."""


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
            self._listener = Listener(self.address, "AF_PIPE", authkey=self._key)
        else:
            self._folder = tempfile.mkdtemp(
                prefix="secretspace-" + prefix + "-",
                dir=os.environ.get("XDG_RUNTIME_DIR") or None)
            self.address = os.path.join(self._folder, "s")
            self._listener = Listener(self.address, "AF_UNIX",
                                      authkey=self._key)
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
            except (OSError, EOFError, AuthenticationError, ValueError):
                time.sleep(0.05)
                continue
            if not self._open:
                connection.close()
                return
            threading.Thread(target=self._handle, args=(connection,),
                             daemon=True).start()

    def _handle(self, connection):
        try:
            if not connection.poll(ASK_SECONDS):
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
