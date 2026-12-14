"""
The browsers' helper: the native messaging host of browser autofill
(browser_access). A browser starts it -- as secretspace-cli, which sees how
it was started -- and talks to it on stdin and stdout: each message is 4
bytes of length (little-endian) and that much JSON.

It has no secrets of its own and opens no vault: it hands each message to the
running app over the browser door (local_door) and the answer back. The
messages that matter are sealed between the extension and the app, so it
cannot read them either. No app: a clear answer the extension shows.

Chrome, Edge and Brave start it with the extension's origin
(chrome-extension://<id>/) as the first argument, on Windows also
--parent-window=<n>; Firefox with the path of the host manifest and the
add-on's id.
"""

import json
import struct
import sys

import browser_access
import local_door

#: The browser sends at most this much (it allows more; we need no more).
MAX_IN = 64 * 1024
#: A browser takes at most 1 MB from a host.
MAX_OUT = 1024 * 1024


class FrameError(Exception):
    """The stream is not native messaging."""


def launched_by_browser(argv) -> bool:
    """Was this program started by a browser, as its native messaging host?"""
    return caller_of(argv) is not None


def caller_of(argv):
    """The extension that started it, as the browser says, or None."""
    for arg in argv or ():
        if not isinstance(arg, str):
            continue
        if arg.startswith("chrome-extension://"):
            return arg.rstrip("/")[:120]
        if arg == browser_access.GECKO_ID:
            return "moz-extension:" + arg
    return None


def read_message(stream):
    """The next message, or None at the end of the stream."""
    head = _read_exactly(stream, 4)
    if not head:
        return None
    if len(head) < 4:
        raise FrameError("a cut-off length")
    size = struct.unpack("<I", head)[0]
    if size > MAX_IN:
        raise FrameError("a message too long")
    body = _read_exactly(stream, size)
    if len(body) < size:
        raise FrameError("a cut-off message")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise FrameError("not JSON") from None


def _read_exactly(stream, size) -> bytes:
    data = b""
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def write_message(stream, message) -> None:
    body = json.dumps(message).encode("utf-8")
    if len(body) > MAX_OUT:
        body = json.dumps({"error": "too_long",
                           "message": "The answer is too long."}).encode()
    stream.write(struct.pack("<I", len(body)) + body)
    stream.flush()


def relay(message, caller, ask=None) -> dict:
    """The app's answer to one message, or why there is none."""
    if not isinstance(message, dict):
        return {"error": "refused", "message": local_door.NOT_UNDERSTOOD}
    ask = ask or local_door.ask
    try:
        return ask(browser_access.session_path(),
                   {"caller": caller, "msg": message},
                   browser_access.UNLOCK_SECONDS
                   + browser_access.DECIDE_SECONDS * 5 + 30,
                   browser_access.CLOSED)
    except local_door.Refused as e:
        text = str(e)
        return {"error": "closed" if text == browser_access.CLOSED
                else "refused", "message": text}


def main(argv=None, stdin=None, stdout=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    caller = caller_of(argv)
    while True:
        try:
            message = read_message(stdin)
        except FrameError:
            return 1
        if message is None:
            return 0
        write_message(stdout, relay(message, caller))
