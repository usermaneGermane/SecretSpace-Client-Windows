"""
Talking to the sync server.

Deliberately built on the standard library (http.client, urllib) rather
than requests:
the app ships as a compiled bundle (Nuitka), and every dependency added here is
another package the build has to find and another way for the exe to fail on
a machine that cannot be debugged remotely. There is nothing here requests
would do better.

Two things live here:

- :class:`SyncClient`, the transport under every sync: one kept connection,
  the server's own certificate, errors worded for the user. The accounts of
  SecretSpace 3 and later go over it (account_sync.AccountServer, /v2/), and
  use a few of the helpers here (base_matches, same_server);
- the sync of SecretSpace 2.x: one vault file per user, settings inside the
  vault, one token shared by everyone (/vault/<user>, :class:`SyncSession`).
  The app opens accounts only, so nothing starts it any more, and a server
  from 5.1.9 on answers it with 410.

What crosses the network is encrypted before it leaves (AES-256-GCM); the
master password, the Secret Key and the vault keys are never sent. For an
account the server gets a Login Key made from the master password AND the
128-bit Secret Key, so what a compromised server holds cannot be attacked by
guessing the password. A 2.x vault had no Secret Key: a copy of one is open
to an offline attack on its master password.
"""

import io
import json
import re
import select
import ssl
import hashlib
import threading
import time
import http.client
import urllib.error
import urllib.parse
import urllib.request

import vault
import version
from crypto_utils import encrypt, decrypt
from sync import merge_vaults, resolve, merged_vault

#: 2.x: sync settings live inside the vault, under this key. The vault is
#: encrypted and the token is a credential, so config.json -- which is plain
#: JSON next to the vault -- is the wrong home for it. Syncing only happens
#: while the vault is unlocked anyway, so the lifetimes match.
SETTINGS_KEY = "sync"

DEFAULT_TIMEOUT = 20

#: The most this app reads of one reply, so that no server can fill its
#: memory. A vault: what a server takes for one (8 MiB) with base64 and JSON
#: around it. Everything else is far smaller.
MAX_REPLY = 4 * 1024 * 1024
MAX_VAULT_REPLY = 8 * 1024 * 1024 * 4 // 3 + 64 * 1024


class SyncError(Exception):
    """Anything that stopped a sync, phrased for the status bar."""


class Conflict409(SyncError):
    """The server moved on mid-sync. The caller should merge again."""


class ServerUnreachable(SyncError):
    """Nothing answered at the configured address -- the network, not the
    server, is the problem."""


class SignAgain(SyncError):
    """A signed request has to be made anew: its one-time number is too old
    or was used, or it went over a connection that shows another certificate
    than the one it was signed for."""


class PasswordMismatch(SyncError):
    """
    The server's copy is encrypted under a different master password.

    That is not corruption: a password change on one PC leaves every other
    copy under the old one until they catch up. Which way to catch up is the
    whole question, and ``adopt`` answers it:

    ``adopt=True``   the server is NEWER -- the password was changed on
                     another PC. This PC should switch to that password.
    ``adopt=False``  the server is OLDER -- the password was changed here and
                     the server has not seen it yet. This PC keeps its
                     password and re-uploads under it.

    Either way the user has to supply the server's password once. ``wrong``
    is set when they already tried one and it did not open the copy.
    """

    def __init__(self, adopt: bool, wrong: bool = False):
        self.adopt = adopt
        self.wrong = wrong
        if adopt:
            message = ("The master password was changed on another PC. "
                       "Enter that new password to keep syncing.")
        else:
            message = ("The server still has this vault under your previous "
                       "master password. Enter it once to update the server.")
        super().__init__(message)


def reply_limit(method: str, path: str) -> int:
    """How many bytes the reply to this call may have."""
    vault_itself = method == "GET" and re.fullmatch(
        r"/v2/vaults/[^/]+|/vault/[^/]+", path.split("?")[0])
    return MAX_VAULT_REPLY if vault_itself else MAX_REPLY


def read_reply(response, limit: int) -> bytes:
    """
    The body of ``response``, read piece by piece and never past ``limit``:
    what the reply says about its own length is not believed. One that ends
    before its stated length raises IncompleteRead, as read() does.
    """
    said = getattr(response, "length", None)
    parts, size = [], 0
    while said is None or said <= limit:
        part = response.read(min(64 * 1024, limit + 1 - size))
        if not part:
            missing = getattr(response, "length", None)
            if missing:
                raise http.client.IncompleteRead(b"".join(parts), missing)
            return b"".join(parts)
        parts.append(part)
        size += len(part)
        if size > limit:
            break
    raise SyncError("The server's answer is far larger than it can be. It was "
                    "not read, and nothing was changed.")


REDIRECTED = ("The server sent this app on to another address. SecretSpace "
              "does not follow, so that your login goes to no other server. "
              "If the server has moved, enter its new address in Settings → "
              "Sync.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would send the login along to wherever a reply points."""

    def redirect_request(self, *_args, **_kwargs):
        return None


# ==============================
# Settings (stored inside the vault)
# ==============================
def get_settings(vault_data) -> dict:
    raw = (vault_data or {}).get(SETTINGS_KEY)
    return dict(raw) if isinstance(raw, dict) else {}


def set_settings(vault_data: dict, url: str, token: str, ca_file: str = "") -> dict:
    """
    Store the connection settings, keeping anything else sync has recorded.

    Replacing the whole dict would reset key_generation to 0 every time the
    address was edited, and the next password change would then look older
    than the server's copy -- this PC would be told to adopt a password that
    is really its own previous one.
    """
    settings = get_settings(vault_data)
    settings.update({"url": url.rstrip("/"), "token": token,
                     "ca_file": ca_file})
    vault_data[SETTINGS_KEY] = settings
    return settings


def key_generation(vault_data) -> int:
    """How many times this vault's master password has been changed, as far
    as sync knows. Travels inside the encrypted vault."""
    try:
        return max(0, int(get_settings(vault_data).get("key_generation", 0)))
    except (TypeError, ValueError):
        return 0


def set_key_generation(vault_data: dict, generation: int) -> None:
    settings = get_settings(vault_data)
    settings["key_generation"] = max(0, int(generation))
    vault_data[SETTINGS_KEY] = settings


def note_password_change(vault_data: dict) -> int:
    """
    Record a master-password change for sync. Call it before saving the
    re-encrypted vault, so the new number is inside what gets written.

    The counter is how the other PC tells "the server is ahead of me" from
    "I am ahead of the server" when neither password opens the other's copy.
    Nothing secret is in it; the server stores it in the clear.
    """
    generation = key_generation(vault_data) + 1
    set_key_generation(vault_data, generation)
    return generation


def server_identity(url: str):
    """
    What makes two addresses the same server: the host, the port and the
    path -- not the scheme. One port is one listening program, so
    http://10.0.0.3:8787 and https://10.0.0.3:8787 are the same server
    before and after HTTPS was turned on. Without a port each scheme has
    its own default (80, 443), which are two different ports.
    """
    parts = urllib.parse.urlsplit((url or "").strip())
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    return ((parts.hostname or "").lower(), port, parts.path.rstrip("/"))


def same_server(a: str, b: str) -> bool:
    """Are these two addresses the same server? (see server_identity)"""
    if not a or not b:
        return False
    return server_identity(a) == server_identity(b)


_same_server = same_server


def origin_of(url: str) -> str:
    """An address as a signature names it (6.0): scheme://host:port, small
    letters, always with the port, IPv6 in [ ], a name with other letters in
    its xn-- form, and nothing after it."""
    parts = urllib.parse.urlsplit((url or "").strip())
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
    try:
        port = parts.port
        if ":" in host:
            host = f"[{host}]"
        elif not host.isascii():
            host = host.encode("idna").decode("ascii").lower()
    except ValueError:                  # UnicodeError is one
        host = ""
    if not host or scheme not in ("http", "https"):
        raise SyncError("The server's address is not valid. It looks like "
                        "https://name:port or https://10.0.0.5:port.")
    if port is None:
        port = 443 if scheme == "https" else 80
    return f"{scheme}://{host}:{port}"


def certificate_of(sock) -> str:
    """The SHA-256 (hex) of the certificate the other end of this very
    connection showed; "-" on one without TLS."""
    if not isinstance(sock, ssl.SSLSocket):
        return "-"
    shown = sock.getpeercert(True)
    if not shown:
        raise SyncError("The server showed no certificate. Nothing was sent.")
    return hashlib.sha256(shown).hexdigest()


def base_origin_for(url: str, revision: int) -> dict:
    """What save_base records: the server and revision a base was agreed at."""
    return {"url": (url or "").rstrip("/"), "revision": int(revision)}


def base_matches(base, url: str, revision: int) -> bool:
    """
    Whether ``base`` describes the copy now on the server at ``url``.

    The merge reads every difference from the base as a change made on one
    side. Against another server -- or this one restored from an older
    backup -- those differences are only two copies that drifted apart, and
    trusting the base would quietly delete entries the other server never
    had and revert edits it never saw. So the base is trusted only when it
    was agreed with this same address and the server has not gone back to an
    earlier revision than the one recorded.

    A base from before origins were recorded has none and is trusted, as it
    always was -- refusing it would turn the first sync after the update into a
    review of every entry.
    """
    origin = vault.base_origin(base)
    if not origin:
        return True
    if origin.get("url") and not _same_server(origin["url"], url):
        return False
    try:
        return int(revision) >= int(origin.get("revision", 0))
    except (TypeError, ValueError):
        return True


def is_configured(vault_data) -> bool:
    settings = get_settings(vault_data)
    return bool(settings.get("url") and settings.get("token"))


#: The switch in Settings -> Sync. Off unless the user turns it on (owner,
#: 2026-11-06): pressing Sync is deliberate, and a conflict dialog nobody
#: asked for is worse than a button.
ON_UNLOCK_KEY = "on_unlock"


def sync_on_unlock(vault_data) -> bool:
    """Whether this vault syncs by itself right after it is unlocked."""
    return (is_configured(vault_data)
            and get_settings(vault_data).get(ON_UNLOCK_KEY) is True)


def set_sync_on_unlock(vault_data: dict, on: bool) -> None:
    """
    Kept with the other sync settings, so it is per vault and per PC: a
    merge keeps this PC's own settings (``sync.merged_vault``), and a vault
    restored onto a new PC starts with it off.
    """
    settings = get_settings(vault_data)
    settings[ON_UNLOCK_KEY] = bool(on)
    vault_data[SETTINGS_KEY] = settings


# ==============================
# Transport
# ==============================
#: What this app is, told to the server with every request (9c).
CLIENT_HEADER = "X-SecretSpace-Client"


def older(have: str, needed) -> bool:
    """Is version ``have`` below ``needed``? False for anything that is not a
    plain version: a server's odd answer must not lock anyone out."""
    plain = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})")
    a, b = plain.match(have), plain.fullmatch(needed) \
        if isinstance(needed, str) else None
    return bool(a and b) and tuple(map(int, a.groups())) < \
        tuple(map(int, b.groups()))


#: Errors of a connection the server (or the network) closed while it sat
#: unused between two requests: worth one more try on a fresh connection.
_STALE = (http.client.RemoteDisconnected, http.client.BadStatusLine,
          http.client.IncompleteRead, ConnectionResetError,
          ConnectionAbortedError, BrokenPipeError)

#: Requests other than GET that may be sent again after a kept connection
#: broke before any of the answer arrived: a login (its one-time number is
#: good once, so at worst it is refused and made anew), a logout, and a vault
#: upload --
#: guarded by If-Match, so an upload that did arrive the first time is
#: refused (409) the second time and the sync merges again, never stored
#: twice. Anything else is never sent twice: its error is shown, as it
#: always was.
_RETRY_SAFE = re.compile(r"(POST /v2/log(in|out)|PUT /v2/vaults/[0-9a-f]+"
                         r"|PUT /vault/[^/?]+)")

#: A kept connection unused for longer than this is not trusted with the
#: next request: it is closed and a new one opened (a 5.1.7 server ends an
#: idle connection after 30 s).
REUSE_IDLE_SECONDS = 20


class SyncClient:
    """
    The server's address and the calls to it.

    From 5.1.4 (performance batch 3) one connection carries every request of
    a sync: one TCP connection and one TLS handshake instead of one each per
    request. The TLS context is the same object as before -- the pinned
    certificate file (or the system's) and the hostname check -- and it
    checks every new connection, the first and any that replaces one. A
    server that closes after each answer (HTTP/1.0, before 5.1.7) gets a new
    connection per request, as before. ``close`` ends the connection.
    """

    def __init__(self, url: str, token: str, ca_file: str = "",
                 timeout: int = DEFAULT_TIMEOUT):
        if not url:
            raise SyncError("No server address configured.")
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.context = None

        if self.url.startswith("https://"):
            if ca_file:
                # A private server usually has a self-signed certificate.
                # Pinning it beats turning verification off: the VPN
                # authenticates the network path, not the service on it.
                self.context = ssl.create_default_context(cafile=ca_file)
            else:
                self.context = ssl.create_default_context()

        self._conn = None
        # The certificate of the last connection made through urllib.
        self._shown = None
        self._last_used = 0.0
        self._lock = threading.Lock()
        #: How many connections this client opened (for tests and timing).
        self.connections_opened = 0
        parts = urllib.parse.urlsplit(self.url)
        self._scheme = parts.scheme.lower()
        self._prefix = parts.path.rstrip("/")
        # A system or environment proxy, or anything but http(s): sent the
        # way it always was, through urllib (which honours the proxy).
        self._direct = self._scheme in ("http", "https") and bool(parts.hostname) \
            and not self._proxied(self._scheme, parts.netloc)

    @staticmethod
    def _proxied(scheme: str, netloc: str) -> bool:
        try:
            proxies = urllib.request.getproxies()
            return bool(proxies.get(scheme)) and \
                not urllib.request.proxy_bypass(netloc)
        except Exception:
            return True                 # cannot tell: the old way

    def _headers(self, body) -> dict:
        headers = {"Authorization": f"Bearer {self.token}",
                   CLIENT_HEADER: f"{version.PLATFORM}/{version.__version__}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        return headers

    def _request(self, method: str, path: str, body=None, headers=None) -> dict:
        """
        ``body`` may be a function that makes it from the certificate
        (certificate_of) of the connection the request goes over: called
        once that connection is there, and again for another one.
        """
        if not self._direct:
            return self._request_urllib(method, path, body, headers)
        if callable(body):
            def data(certificate):
                return json.dumps(body(certificate)).encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8") if body is not None else None
        sent = self._headers(body)
        sent.update(headers or {})
        with self._lock:
            status, reason, reply_headers, raw = self._exchange(
                method, self._prefix + path, data, sent,
                reply_limit(method, path))
        if 300 <= status < 400:
            raise SyncError(REDIRECTED)     # no SecretSpace server sends one
        if status >= 400:
            error = urllib.error.HTTPError(f"{self.url}{path}", status, reason,
                                           reply_headers, io.BytesIO(raw))
            raise self._http_error(error) from None
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as e:
            raise SyncError(f"Unexpected reply from the server: {e}") from e

    # -- the kept connection ---------------------------------------------------
    def _new_connection(self):
        parts = urllib.parse.urlsplit(self.url)
        if self._scheme == "https":
            conn = http.client.HTTPSConnection(parts.hostname, parts.port,
                                               timeout=self.timeout,
                                               context=self.context)
        else:
            conn = http.client.HTTPConnection(parts.hostname, parts.port,
                                              timeout=self.timeout)
        # Connected in _open only, never by http.client on its own: what is
        # sent may be signed for the connection _open gave.
        conn.auto_open = 0
        return conn

    @staticmethod
    def _dropped(sock) -> bool:
        """Has the other end closed this idle connection? It is readable
        with nothing asked: an end of file, or junk -- either way unusable.
        Over TLS what arrives may also be the server's session tickets
        (TLS 1.3), which leave the connection fine: those are read here."""
        try:
            if not select.select([sock], [], [], 0)[0]:
                return False
        except (OSError, ValueError):
            return True
        if not isinstance(sock, ssl.SSLSocket):
            return True
        timeout = sock.gettimeout()
        try:
            sock.setblocking(False)
            sock.recv(1)                # data or the end: not for reuse
            return True
        except ssl.SSLWantReadError:
            return False                # only TLS's own records: still good
        except (OSError, ValueError):
            return True
        finally:
            try:
                sock.settimeout(timeout)
            except OSError:
                pass

    def _open(self):
        """The connection to send on, and whether it carried a request
        before. A new one is connected here, so that failing to reach the
        server reads as it always did."""
        conn = self._conn
        if conn is not None and conn.sock is not None and (
                time.monotonic() - self._last_used > REUSE_IDLE_SECONDS
                or self._dropped(conn.sock)):
            conn.close()
        if conn is None:
            conn = self._conn = self._new_connection()
        if conn.sock is not None:
            return conn, True
        try:
            conn.connect()
        except ssl.SSLError as e:
            conn.close()
            raise SyncError(
                f"The server's certificate was rejected ({e}). If it "
                f"is self-signed, point the CA file setting at it.") from e
        except OSError as e:
            conn.close()
            raise ServerUnreachable(
                f"Could not reach {self.url} ({e}). Check the address, "
                f"and that this PC is on the server's network or VPN.") from e
        self.connections_opened += 1
        return conn, False

    def _exchange(self, method, path, data, headers, limit=MAX_REPLY):
        """(status, reason, headers, body) of one request. A kept connection
        that turns out to be closed is replaced once, for a request that is
        safe to send again (_RETRY_SAFE); a new connection never is."""
        retry_ok = method == "GET" or bool(
            _RETRY_SAFE.fullmatch(f"{method} {path.split('?')[0]}"))
        for attempt in (1, 2):
            conn, reused = self._open()
            sent = answered = False
            body = data(certificate_of(conn.sock)) if callable(data) else data
            try:
                conn.request(method, path, body=body, headers=headers)
                sent = True
                response = conn.getresponse()
                answered = True
                raw = read_reply(response, limit)
            except SyncError:
                conn.close()                # the rest of it is not wanted
                raise
            except _STALE as e:
                conn.close()
                if reused and attempt == 1 and (
                        method == "GET" or (retry_ok and not answered)):
                    continue
                raise self._broken(e, sent) from e
            except (OSError, http.client.HTTPException, ValueError) as e:
                conn.close()
                raise self._broken(e, sent) from e
            self._last_used = time.monotonic()
            if response.will_close:
                conn.close()
            return response.status, response.reason, response.headers, raw
        raise AssertionError("unreachable")

    def _broken(self, e, sent) -> SyncError:
        """What a failed request says: as urllib had it, a failure while
        sending is the network's (or the certificate's), one while reading
        the answer is an unexpected reply."""
        if not sent and isinstance(e, OSError):
            if isinstance(e, ssl.SSLError):
                return SyncError(
                    f"The server's certificate was rejected ({e}). If it "
                    f"is self-signed, point the CA file setting at it.")
            return ServerUnreachable(
                f"Could not reach {self.url} ({e}). Check the address, "
                f"and that this PC is on the server's network or VPN.")
        return SyncError(f"Unexpected reply from the server: {e}")

    def close(self) -> None:
        """End the kept connection (the next request opens a new one)."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # -- the old way: one urllib connection per request ------------------------
    def _request_urllib(self, method: str, path: str, body=None,
                        headers=None) -> dict:
        signed_for = None
        if callable(body):
            # urllib wants the body before it connects: it is made for the
            # certificate of the connection before, and the new one must show
            # the same one before anything is sent (_https_handler).
            signed_for = self._shown if self._scheme == "https" else "-"
            if signed_for is None:
                raise SyncError("The server's certificate is not known yet.")
            body = body(signed_for)
        request = urllib.request.Request(
            f"{self.url}{path}", method=method,
            data=json.dumps(body).encode("utf-8") if body is not None else None)
        for key, value in self._headers(body).items():
            request.add_header(key, value)
        for key, value in (headers or {}).items():
            request.add_header(key, value)

        try:
            opener = urllib.request.build_opener(
                _NoRedirect, self._https_handler(signed_for))
            with opener.open(request, timeout=self.timeout) as response:
                return json.loads(read_reply(
                    response, reply_limit(method, path)).decode("utf-8"))
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                raise SyncError(REDIRECTED) from None
            raise self._http_error(e) from e
        except urllib.error.URLError as e:
            reason = getattr(e, "reason", e)
            if isinstance(reason, ssl.SSLError):
                raise SyncError(
                    f"The server's certificate was rejected ({reason}). If it "
                    f"is self-signed, point the CA file setting at it.") from e
            raise ServerUnreachable(
                f"Could not reach {self.url} ({reason}). Check the address, "
                f"and that this PC is on the server's network or VPN.") from e
        except (ValueError, OSError, http.client.HTTPException) as e:
            raise SyncError(f"Unexpected reply from the server: {e}") from e

    def _https_handler(self, signed_for):
        """urllib's HTTPS, which notes the certificate of each connection.
        ``signed_for``: the one a signed request names. A connection that
        shows another one is closed with nothing sent."""
        client = self

        class Connection(http.client.HTTPSConnection):
            def connect(self):
                super().connect()
                client._shown = certificate_of(self.sock)
                if signed_for not in (None, client._shown):
                    raise SignAgain("The server shows another certificate on "
                                    "every connection, so nothing was sent.")

        class Handler(urllib.request.HTTPSHandler):
            def https_open(self, request):
                return self.do_open(Connection, request, context=client.context)
        return Handler(context=self.context)

    @staticmethod
    def _http_error(e) -> SyncError:
        try:
            message = json.loads(e.read(MAX_REPLY).decode("utf-8")).get("error", "")
        except Exception:
            message = ""
        if e.code == 401:
            return SyncError("The server rejected the sync token.")
        if e.code == 409:
            return Conflict409(message or "The vault changed on the server.")
        if e.code == 428:
            return Conflict409("The server needs a fresh merge.")
        return SyncError(message or f"Server error {e.code}.")

    # -- endpoints --------------------------------------------------------
    def health(self) -> dict:
        return self._request("GET", "/health")

    def meta(self, username: str) -> dict:
        return self._request("GET", f"/vault/{username}/meta")

    def fetch(self, username: str) -> dict:
        """
        The stored copy with its metadata: ``blob`` (bytes, or None when
        nothing is stored yet), ``revision`` and ``key_generation``. A server
        from before password-change support reports no generation; that reads
        as 0, which is right for a vault whose password never changed.
        """
        payload = self._request("GET", f"/vault/{username}")
        blob = payload.get("blob")
        try:
            generation = max(0, int(payload.get("key_generation", 0)))
        except (TypeError, ValueError):
            generation = 0
        return {"blob": blob.encode("ascii") if blob else None,
                "revision": int(payload.get("revision", 0)),
                "key_generation": generation}

    def pull(self, username: str):
        """Return (blob or None, revision). None means nothing stored yet."""
        stored = self.fetch(username)
        return stored["blob"], stored["revision"]

    def push(self, username: str, blob: bytes, revision: int,
             key_generation=None, drop_history: bool = False) -> dict:
        """Store a new revision, refusing if the server has moved past
        ``revision``. ``drop_history`` asks the server to discard earlier
        revisions -- used after a password change."""
        headers = {"If-Match": str(revision)}
        if key_generation is not None:
            headers["X-SecretSpace-Key-Generation"] = str(int(key_generation))
        if drop_history:
            headers["X-SecretSpace-Drop-History"] = "1"
        return self._request(
            "PUT", f"/vault/{username}", body={"blob": blob.decode("ascii")},
            headers=headers)


def client_for(vault_data, timeout: int = DEFAULT_TIMEOUT) -> SyncClient:
    settings = get_settings(vault_data)
    if not settings.get("url"):
        raise SyncError("Sync is not set up yet. Add the server address in "
                        "Settings.")
    return SyncClient(settings["url"], settings.get("token", ""),
                      settings.get("ca_file", ""), timeout)


# ==============================
# One sync, in two halves
# ==============================
class SyncSession:
    """
    A sync split either side of the user.

    :meth:`prepare` pulls and merges, then stops. If it found conflicts the
    GUI puts them to the user; :meth:`commit` folds the answers in, saves and
    pushes. They are separate because a modal dialog can sit open for minutes,
    and holding a half-applied merge across that would be the one thing worse
    than a conflict.
    """

    def __init__(self, client: SyncClient, username: str, master_password: str):
        self.client = client
        self.username = username
        self.master_password = master_password
        self.revision = 0
        self.result = None
        self._fingerprint = None
        # Set by prepare() when the base was agreed with another server (or
        # an earlier state of this one) and so was left out of the merge.
        self.base_ignored = False
        # Set by prepare() when the server's copy is under another password.
        self.adopt_password = None       # server is newer: switch to this
        self.upgrade = False             # server is older: re-upload ours
        self.target_generation = 0
        # Set by commit() once this PC's vault really has switched password.
        # The caller must then use self.master_password from here on.
        self.password_changed = False

    @staticmethod
    def fingerprint(vault_data) -> str:
        """A cheap content hash of a vault's accounts, to detect local edits."""
        accounts = (vault_data or {}).get("accounts", [])
        return hashlib.sha256(
            json.dumps(accounts, sort_keys=True).encode("utf-8")).hexdigest()

    def has_work(self) -> bool:
        """
        Whether commit() needs to run after prepare().

        Not the same as ``result.changed``. After a password change the
        entries often match exactly, yet this PC still has to switch password
        or the server's copy still has to be re-encrypted -- skipping the
        commit there would leave sync failing on every attempt.

        The same goes for a base left out because it came from another
        server: even with nothing to merge, the commit has to record this
        server as the new base, or every later sync would merge without one.
        """
        return (self.result is not None and self.result.changed) \
            or self.upgrade or self.adopt_password is not None \
            or self.base_ignored

    @staticmethod
    def _open(blob: bytes, password: str):
        """The decrypted copy, or None if ``password`` does not open it."""
        try:
            return decrypt(password, blob)
        except ValueError:
            return None

    def prepare(self, local_vault: dict, server_password=None):
        """
        Pull the server's copy and merge it against ours. No writes yet.

        If the copy will not open with this PC's password, the master password
        was changed on one side and not yet the other. Without
        ``server_password`` that raises PasswordMismatch, saying which side is
        ahead; the caller asks the user for the server's password and calls
        again with it.
        """
        stored = self.client.fetch(self.username)
        self.revision = stored["revision"]
        self._fingerprint = self.fingerprint(local_vault)
        self.adopt_password = None
        self.upgrade = False

        local_generation = key_generation(local_vault)
        server_generation = stored["key_generation"]
        self.target_generation = max(local_generation, server_generation)

        blob = stored["blob"]
        if blob is None:
            remote = {"accounts": []}       # first push for this user
        else:
            remote = self._open(blob, self.master_password)
            if remote is None:
                # Ties go to the server: if both PCs changed the password
                # before either synced, the one that reached the server first
                # already won, and this PC follows it rather than
                # overwriting a vault the other PC is now locked to.
                adopt = server_generation >= local_generation
                if server_password is None:
                    raise PasswordMismatch(adopt)
                remote = self._open(blob, server_password)
                if remote is None:
                    raise PasswordMismatch(adopt, wrong=True)
                if adopt:
                    self.adopt_password = server_password
                    self.target_generation = server_generation
                else:
                    self.upgrade = True
                    self.target_generation = local_generation
            try:
                remote = vault.validate_vault(remote)
            except ValueError as e:
                raise SyncError(f"The vault on the server is damaged: {e}") from e

        # The base is under this PC's current password: carried across by
        # vault.change_master_password when the change happened here, and
        # untouched on a PC that is only now catching up.
        #
        # No vault on the server at all means a fresh start -- a new server,
        # a lost disk, a vault removed by hand -- not "every entry was deleted
        # elsewhere". With the base, each entry would look untouched here and
        # gone there, and the merge would delete them all from this PC. A
        # real deletion on another PC always arrives inside an uploaded vault,
        # never as an empty server, so ignoring the base here loses nothing:
        # this PC's vault is simply uploaded again.
        #
        # A base agreed with another server is ignored for the same reason:
        # see base_matches. Without it nothing is deleted or reverted -- the
        # differences come up as additions and conflicts instead.
        self.base_ignored = False
        if blob is None:
            base = None
        else:
            base = vault.load_base(self.master_password, self.username)
            if base is not None and not base_matches(
                    base, self.client.url, self.revision):
                base = None
                self.base_ignored = True
        self.result = merge_vaults(base, local_vault, remote)
        return self.result

    def _push(self, password: str, merged: dict, drop_history: bool) -> None:
        blob = encrypt(password, merged)
        meta = self.client.push(self.username, blob, self.revision,
                                key_generation=self.target_generation,
                                drop_history=drop_history)
        self.revision = int(meta.get("revision", self.revision + 1))

    def commit(self, local_vault: dict, choices=None,
               drop_history: bool = False) -> dict:
        """
        Apply the merge, save it locally, push it, and record the new base.

        Local save happens before the push on purpose. If the network dies
        between the two, this PC still holds the merged vault and the next
        sync pushes it; the reverse order could leave the merge only on the
        server while this PC still believed it had never happened.

        The one exception is adopting another PC's new password, where the
        push goes first: until the server has the merge, this PC must stay
        exactly as it was, under the password the app still believes it has.
        A failed push then leaves nothing half-changed, and the next sync
        simply asks again.

        ``drop_history`` asks the server to discard earlier revisions. It is
        meant for the upload after a password change here, when those
        revisions are still readable with the old password.
        """
        if self.result is None:
            raise SyncError("Nothing prepared to commit.")

        # The merged list was computed from the vault as prepare() saw it, so
        # committing a vault that has changed since would quietly drop those
        # edits. The GUI holds a modal dialog across the gap and cannot hit
        # this, which is exactly why it has to fail loudly rather than be
        # left to trust.
        if self.fingerprint(local_vault) != self._fingerprint:
            raise SyncError("The vault changed while the sync was open. "
                            "Press Sync again to merge the newer version.")

        merged = merged_vault(local_vault, resolve(self.result, choices),
                              self.result.extra)
        set_key_generation(merged, self.target_generation)
        vault.validate_vault(merged)

        # When the merge only brought changes down, the server already holds
        # what we just saved, and pushing an identical blob would burn a
        # revision and could lose a race with the other PC for no gain. The
        # exception is a copy still under this PC's previous password: its
        # content may match, but it has to be replaced.
        must_push = self.result.needs_push or self.upgrade

        if self.adopt_password:
            password = self.adopt_password
            if must_push:
                self._push(password, merged, drop_history)
            # rekey=True: .bak is rewritten under the adopted password too,
            # so the old one stops opening anything on this PC.
            vault.save_vault(password, merged, self.username, rekey=True)
            self.master_password = password
            self.password_changed = True
        else:
            password = self.master_password
            vault.save_vault(password, merged, self.username)
            if must_push:
                self._push(password, merged, drop_history)

        # Only now do both sides agree, so only now is this the base. Written
        # last: a base recorded before a failed push would claim agreement
        # that never happened, and the next merge would trust it.
        vault.save_base(password, merged, self.username,
                        origin=base_origin_for(self.client.url, self.revision))
        return merged


def download_vault(client: SyncClient, username: str, master_password: str):
    """
    Pull a vault from the server without merging -- the first-run path on a
    new PC, where there is nothing local to merge against.

    Returns (decrypted vault, revision), or (None, 0) if the server holds
    nothing for this user. The caller writes it out and records it as the
    base, with base_origin_for(client.url, revision).
    """
    blob, revision = client.pull(username)
    if blob is None:
        return None, 0
    try:
        return vault.validate_vault(decrypt(master_password, blob)), revision
    except ValueError as e:
        raise SyncError("That master password does not open the vault stored "
                        "on the server.") from e


def fetch_vault(client: SyncClient, username: str, master_password: str):
    """download_vault without the revision."""
    return download_vault(client, username, master_password)[0]
