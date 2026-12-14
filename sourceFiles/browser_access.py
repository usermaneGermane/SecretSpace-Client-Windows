"""
Browser autofill, step 1: fill (DESIGN-BROWSER.md).

The SecretSpace extension in Chrome, Edge, Brave or Firefox talks only to
this app, on this PC:

    page -- content script -- extension -- native messaging (stdio)
         -- secretspace-cli as the browsers' helper (browser_host.py)
         -- the browser door (local_door: random pipe, key, session file)
         -- the running app: Gate, below

The helper has no secrets and no vault: it hands messages on. Everything
after the pairing is sealed between the extension and the app (X25519,
HKDF-SHA256, AES-GCM) with a counter and a time against replay, so the
helper and the pipe see no password either.

What a browser can ask:

``hello``     the app's public key and whether it is locked (plain);
``pair``      a browser profile's public key: the app shows "<browser> wants
              to fill from SecretSpace - code NNNN", the extension shows the
              same code; only Allow pairs it (plain);
``status``    paired and unlocked? (sealed)
``list``      names and usernames of the entries for the page's site, no
              secrets (sealed);
``fill``      ONE entry's username and password, for that site (sealed);
``fill_otp``  ONE entry's current 2FA code: the app asks the master password
              EVERY time, Windows Hello does not count (sealed).

The site is the address the browser gives for the frame (never the page's
content) and is matched as site_match says. Archived and removed entries are
never offered. A locked app asks to be unlocked first.

Step 2 (save and update) adds its questions to ``Gate.ASKS``: ``save`` and
``update`` will be answered by ``Gate._save`` / ``Gate._update`` with a
window of the app that confirms; nothing is stored without it.

Like the rest of the app, this is no wall against programs that already run
as the same user.
"""

import base64
import hashlib
import json
import os
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import account_crypto
import accounts
import local_door
import site_match
import vault

#: The native messaging host's name, and who may start it.
HOST_NAME = "io.github.usermanegermane.secretspace"
CHROMIUM_IDS = ("jkeciohlhokpbbenpjfkdliecelbapfm",)
GECKO_ID = "secretspace@usermanegermane.github.io"
PROTOCOL = 1

#: How long the pairing window waits for the user.
DECIDE_SECONDS = 60
#: How long a request waits for the user to unlock the app.
UNLOCK_SECONDS = 120
#: How far a sealed message's time may be from the app's clock.
CLOCK_SECONDS = 120
MAX_PAIRINGS = 20
LOG_LINES = 200
LABEL_CHARS = 60

#: Told when the app is not there, by the helper.
CLOSED = ("SecretSpace is not open. Open SecretSpace, unlock it and turn on "
          "Browser autofill in Settings.")
#: Told when the door closed while a question was open.
GONE = "SecretSpace closed the connection."

Refused = local_door.Refused

_SALT = b"SecretSpace browser"


# ---------------------------------------------------------------------------
# Where and whether
# ---------------------------------------------------------------------------
def session_path() -> str:
    """One per user: the app that last opened an account with browser
    autofill on answers."""
    return os.path.join(accounts.accounts_dir(), ".browser")


def is_enabled(account) -> bool:
    """Settings -> Browser autofill, off until the user turns it on."""
    return account.info.get("browser_enabled") is True


def set_enabled(account, on: bool) -> None:
    info = dict(account.info, browser_enabled=bool(on))
    accounts._write_info(account.username, info)
    account.info = info


# ---------------------------------------------------------------------------
# The sealing
# ---------------------------------------------------------------------------
def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text, size=None) -> bytes:
    if not isinstance(text, str) or len(text) > 200_000:
        raise ValueError("not base64")
    data = base64.b64decode(text.encode("ascii"), validate=True)
    if size is not None and len(data) != size:
        raise ValueError("wrong size")
    return data


def pairing_id(public: bytes) -> str:
    """A browser profile's name for its pairing: from its public key."""
    return hashlib.sha256(b"SecretSpace browser id" + public).hexdigest()[:24]


def pairing_code(app_public: bytes, browser_public: bytes) -> str:
    """The four digits the app and the extension both show: the same only
    when each has the other's real key."""
    digest = hashlib.sha256(b"SecretSpace browser pairing v1" + app_public
                            + browser_public).digest()
    return f"{int.from_bytes(digest[:4], 'big') % 10000:04d}"


def channel_key(private: X25519PrivateKey, browser_public: bytes) -> bytes:
    app_public = public_bytes(private)
    shared = private.exchange(X25519PublicKey.from_public_bytes(browser_public))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=_SALT,
                info=b"SecretSpace browser v1" + app_public
                + browser_public).derive(shared)


def public_bytes(private: X25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)


def request_aad(pid: str, n: int) -> bytes:
    return f"SecretSpace browser request {pid} {n}".encode()


def reply_aad(pid: str, n: int) -> bytes:
    return f"SecretSpace browser reply {pid} {n}".encode()


def seal(key: bytes, aad: bytes, message: dict) -> dict:
    iv = os.urandom(12)
    raw = json.dumps(message).encode("utf-8")
    return {"iv": b64(iv), "ct": b64(AESGCM(key).encrypt(iv, raw, aad))}


def unseal(key: bytes, aad: bytes, iv, ct) -> dict:
    """The message, or InvalidTag / ValueError."""
    raw = AESGCM(key).decrypt(unb64(iv, 12), unb64(ct), aad)
    message = json.loads(raw)
    if not isinstance(message, dict):
        raise ValueError("not a message")
    return message


# ---------------------------------------------------------------------------
# The pairings, per account, on this device only
# ---------------------------------------------------------------------------
def _ring_path(username):
    return os.path.join(accounts.account_dir(username), "browser.ssl")


def _ring_cipher(account):
    return AESGCM(account_crypto._hkdf(account._vault_key, b"",
                                       b"SecretSpace browser pairings"))


class Keyring:
    """The app's key for this account, and the browsers paired with it."""

    def __init__(self, private: X25519PrivateKey = None, pairings=()):
        self.private = private or X25519PrivateKey.generate()
        self.public = public_bytes(self.private)
        self.pairings = [dict(p) for p in pairings]
        self._keys = {}

    def find(self, pid):
        return next((p for p in self.pairings if p["id"] == pid), None)

    def key_for(self, pairing) -> bytes:
        if pairing["id"] not in self._keys:
            self._keys[pairing["id"]] = channel_key(
                self.private, unb64(pairing["public"], 32))
        return self._keys[pairing["id"]]

    def add(self, browser_public: bytes, browser: str) -> dict:
        pid = pairing_id(browser_public)
        found = self.find(pid)
        if found:
            return found
        if len(self.pairings) >= MAX_PAIRINGS:
            raise Refused(f"SecretSpace has {MAX_PAIRINGS} browsers paired. "
                          "Remove one in Settings, Browser autofill.")
        pairing = {"id": pid, "public": b64(browser_public),
                   "browser": browser, "added": vault.utc_now(), "n": 0}
        self.pairings.append(pairing)
        return pairing

    def remove(self, pid) -> None:
        self.pairings = [p for p in self.pairings if p["id"] != pid]
        self._keys.pop(pid, None)

    def to_json(self) -> dict:
        raw = self.private.private_bytes(serialization.Encoding.Raw,
                                         serialization.PrivateFormat.Raw,
                                         serialization.NoEncryption())
        return {"key": b64(raw), "pairings": self.pairings}

    @classmethod
    def from_json(cls, data: dict) -> "Keyring":
        private = X25519PrivateKey.from_private_bytes(unb64(data["key"], 32))
        pairings = []
        for p in data.get("pairings") or []:
            if isinstance(p, dict) and isinstance(p.get("id"), str) and \
                    isinstance(p.get("public"), str):
                pairings.append({"id": p["id"], "public": p["public"],
                                 "browser": str(p.get("browser", ""))[:LABEL_CHARS],
                                 "added": str(p.get("added", "")),
                                 "n": p["n"] if isinstance(p.get("n"), int) else 0})
        return cls(private, pairings)


def load_keyring(account) -> Keyring:
    """This account's, or a new one: none yet, or damaged (the browsers are
    then paired again)."""
    try:
        with open(_ring_path(account.username), "rb") as f:
            raw = f.read()
        return Keyring.from_json(json.loads(_ring_cipher(account).decrypt(
            raw[:12], raw[12:], account.vault_id)))
    except Exception:
        ring = Keyring()
        save_keyring(account, ring)
        return ring


def save_keyring(account, ring: Keyring) -> None:
    raw = json.dumps(ring.to_json()).encode("utf-8")
    nonce = os.urandom(12)
    vault._write_file_atomic(
        _ring_path(account.username),
        nonce + _ring_cipher(account).encrypt(nonce, raw, account.vault_id))


# ---------------------------------------------------------------------------
# The fill log, on this device only (like the AI log). Never a value.
# ---------------------------------------------------------------------------
def _log_path(username):
    return os.path.join(accounts.account_dir(username), "browser-log.ssl")


def _log_cipher(account):
    return AESGCM(account_crypto._hkdf(account._vault_key, b"",
                                       b"SecretSpace browser log"))


def read_log(account) -> list:
    """Newest last: {"at", "browser", "site", "entry", "what"}."""
    try:
        with open(_log_path(account.username), "rb") as f:
            raw = f.read()
        lines = json.loads(_log_cipher(account).decrypt(
            raw[:12], raw[12:], account.vault_id))
        return [x for x in lines if isinstance(x, dict)]
    except Exception:
        return []                       # none yet, or damaged: start again


def add_to_log(account, browser: str, site: str, entry: str,
               what: str) -> None:
    lines = read_log(account)
    lines.append({"at": vault.utc_now(), "browser": browser, "site": site,
                  "entry": entry, "what": what})
    raw = json.dumps(lines[-LOG_LINES:]).encode("utf-8")
    nonce = os.urandom(12)
    vault._write_file_atomic(
        _log_path(account.username),
        nonce + _log_cipher(account).encrypt(nonce, raw, account.vault_id))


# ---------------------------------------------------------------------------
# Which entries
# ---------------------------------------------------------------------------
def candidates(account, vaults: dict, origin: str) -> list:
    """The live entries of every vault of the account for this site: no
    secret, an opaque ref to ask for one."""
    out = []
    for vault_id in account.vault_ids():
        for entry in vault.active_accounts(vaults.get(vault_id)
                                           or {"accounts": []}):
            if site_match.matches(entry, origin):
                out.append({"ref": f"{vault_id}:{entry['id']}",
                            "name": entry.get("site", ""),
                            "username": entry.get("username", ""),
                            "vault": account.vault_file(vault_id).name,
                            "otp": bool(entry.get("totp"))})
    out.sort(key=lambda e: (e["name"].lower(), e["username"].lower()))
    return out


def find_for_site(account, vaults: dict, ref, origin: str) -> dict:
    """The entry ``ref`` names, if it is live and belongs to this site."""
    if not isinstance(ref, str) or ref.count(":") != 1:
        raise Refused("There is no such entry for this site.")
    vault_id, entry_id = ref.split(":")
    if vault_id not in account.vault_ids():
        raise Refused("There is no such entry for this site.")
    entry = vault.find_entry(vaults.get(vault_id) or {"accounts": []},
                             entry_id)
    if entry is None or vault.is_archived(entry) or \
            not site_match.matches(entry, origin):
        raise Refused("There is no such entry for this site.")
    return entry


def label(text, chars=LABEL_CHARS) -> str:
    """A name a browser chose, as the app may show it."""
    return "".join(c for c in str(text or "") if c.isprintable())[:chars]


# ---------------------------------------------------------------------------
# The app's side
# ---------------------------------------------------------------------------
class Gate:
    """
    Answers the browsers for one account. ``ui`` is the app (browser_ui) or
    a test's stand-in:

    ``current()``                 (account, vaults) open now, or None
    ``wait_unlocked(username, why, seconds)``  ask to unlock; True if it is
    ``on_main(work, seconds)``    run work() where the vaults may be read;
                                  its result, or what it raised
    ``ask_pairing(browser, code)``            True: Allow
    ``ask_master_password(title, text)``      True: typed right
    ``changed()``                 the pairings or the log changed
    """

    #: The sealed questions, and what answers them. Step 2 adds save/update.
    ASKS = ("status", "list", "fill", "fill_otp")

    def __init__(self, ui):
        self.ui = ui
        self.username = None
        self.ring = None
        self._lock = threading.RLock()       # the ring and its counters
        self._one = threading.Lock()         # one question to the user

    # -- the account it is for ------------------------------------------------
    def load(self, account) -> None:
        """An account with browser autofill on was unlocked."""
        ring = load_keyring(account)
        with self._lock:
            self.username, self.ring = account.username, ring

    def unload(self) -> None:
        with self._lock:
            self.username, self.ring = None, None

    def pairings(self, account) -> list:
        with self._lock:
            if self.username == account.username and self.ring is not None:
                return [dict(p) for p in self.ring.pairings]
        return [dict(p) for p in load_keyring(account).pairings]

    def remove(self, account, pid) -> None:
        with self._lock:
            if self.username == account.username and self.ring is not None:
                ring = self.ring
            else:
                ring = load_keyring(account)
            ring.remove(pid)
            save_keyring(account, ring)

    # -- on a worker thread -----------------------------------------------------
    def answer(self, request: dict) -> dict:
        """The door's question: {"caller": who started the helper, "msg":
        what the extension sent}."""
        msg = request.get("msg")
        if not isinstance(msg, dict):
            raise Refused(local_door.NOT_UNDERSTOOD)
        kind = msg.get("type")
        if kind == "hello":
            return self._hello()
        if kind == "pair":
            return self._pair(msg)
        if kind == "sealed":
            return self._sealed(msg)
        raise Refused(local_door.NOT_UNDERSTOOD)

    def _hello(self) -> dict:
        with self._lock:
            ring, username = self.ring, self.username
        if ring is None:
            raise Refused(CLOSED)
        return {"ok": True, "app": "SecretSpace", "protocol": PROTOCOL,
                "key": b64(ring.public), "locked": not self._is_open(username)}

    def _is_open(self, username) -> bool:
        now = self.ui.current()
        return bool(now) and now[0].username == username

    def _account(self, username, why):
        """(account, vaults) of ``username``, asking to unlock when locked."""
        now = self.ui.on_main(self.ui.current, 10)
        if not now:
            if not self.ui.wait_unlocked(username, why, UNLOCK_SECONDS):
                raise Refused("SecretSpace is locked. Unlock it and try "
                              "again.")
            now = self.ui.on_main(self.ui.current, 10)
        if not now or now[0].username != username:
            raise Refused("Another SecretSpace account is open, or it was "
                          "locked.")
        return now

    def _pair(self, msg) -> dict:
        try:
            public = unb64(msg.get("pub"), 32)
            X25519PublicKey.from_public_bytes(public)
        except (ValueError, TypeError):
            raise Refused(local_door.NOT_UNDERSTOOD) from None
        browser = label(msg.get("browser")) or "A browser"
        with self._lock:
            ring, username = self.ring, self.username
        if ring is None:
            raise Refused(CLOSED)
        if msg.get("key") != b64(ring.public):
            raise Refused("SecretSpace's key is not the one the extension "
                          "has. Start the pairing again.")
        if ring.find(pairing_id(public)):
            return {"ok": True, "paired": True, "id": pairing_id(public)}
        if not self._one.acquire(blocking=False):
            raise Refused("SecretSpace is asking about another request. Try "
                          "again after it.")
        try:
            self._account(username, f"{browser} wants to pair with "
                                    "SecretSpace")
            code = pairing_code(ring.public, public)
            if not self.ui.on_main(lambda: self.ui.ask_pairing(browser, code),
                                   DECIDE_SECONDS + 10):
                self._log(username, browser, "", "", "pairing refused")
                raise Refused("The pairing was refused in SecretSpace.")

            def keep():
                account, _ = self._account_now(username)
                with self._lock:
                    if self.ring is not ring:
                        raise Refused(GONE)
                    pairing = ring.add(public, browser)
                    save_keyring(account, ring)
                add_to_log(account, browser, "", "", "paired")
                self.ui.changed()
                return pairing["id"]
            return {"ok": True, "paired": True,
                    "id": self.ui.on_main(keep, 10)}
        finally:
            self._one.release()

    def _account_now(self, username):
        now = self.ui.current()
        if not now or now[0].username != username:
            raise Refused("SecretSpace was locked.")
        return now

    def _sealed(self, msg) -> dict:
        pid, n = msg.get("id"), msg.get("n")
        if not isinstance(pid, str) or not isinstance(n, int) or \
                isinstance(n, bool) or not 0 < n < 2 ** 53:
            raise Refused(local_door.NOT_UNDERSTOOD)
        with self._lock:
            ring, username = self.ring, self.username
            pairing = ring.find(pid) if ring is not None else None
            if pairing is None:
                return {"error": "not_paired",
                        "message": "This browser is not paired with "
                                   "SecretSpace. Pair it again."}
            key = ring.key_for(pairing)
            try:
                inner = unseal(key, request_aad(pid, n), msg.get("iv"),
                               msg.get("ct"))
            except (InvalidTag, ValueError, TypeError, UnicodeDecodeError):
                raise Refused("The message could not be read: the pairing "
                              "does not fit. Pair this browser again.") \
                    from None
            if n <= pairing["n"]:
                raise Refused("An old message was sent again.")
            sent = inner.get("t")
            if not isinstance(sent, (int, float)) or \
                    abs(sent / 1000 - time.time()) > CLOCK_SECONDS:
                raise Refused("The message is too old, or the clock is "
                              "wrong.")
            pairing["n"] = n
        try:
            reply = self._sealed_ask(inner, pairing, username)
        except Refused as e:
            reply = {"error": "refused", "message": str(e)}
        self._keep_counter(username, ring)
        return dict({"type": "sealed"}, **seal(key, reply_aad(pid, n), reply))

    def _keep_counter(self, username, ring):
        """The counters, on disk when the vault key is at hand."""
        def keep():
            now = self.ui.current()
            if now and now[0].username == username:
                with self._lock:
                    if self.ring is ring:
                        save_keyring(now[0], ring)
        try:
            self.ui.on_main(keep, 10)
        except Exception:
            pass

    def _sealed_ask(self, inner, pairing, username) -> dict:
        kind = inner.get("type")
        if kind not in self.ASKS:
            raise Refused(local_door.NOT_UNDERSTOOD)
        if kind == "status":
            return {"ok": True, "locked": not self._is_open(username),
                    "browser": pairing["browser"]}
        origin = inner.get("origin")
        if site_match.parse_origin(origin) is None:
            raise Refused("SecretSpace fills web pages (http and https) only.")
        site = site_match.origin_of(origin) or ""
        browser = pairing["browser"]
        if kind == "list":
            return self._list(username, browser, origin, site)
        if kind == "fill":
            return self._fill(username, browser, origin, site,
                              inner.get("ref"))
        return self._fill_otp(username, browser, origin, site,
                              inner.get("ref"))

    def _with_user(self, work):
        """Only one request at a time may wait for the user."""
        if not self._one.acquire(timeout=1):
            raise Refused("SecretSpace is asking about another request. Try "
                          "again after it.")
        try:
            return work()
        finally:
            self._one.release()

    def _ensure(self, username, why):
        if self._is_open(username):
            return
        self._with_user(lambda: self._account(username, why))

    def _list(self, username, browser, origin, site) -> dict:
        self._ensure(username, f"{browser} wants to fill on {site}")

        def work():
            account, vaults = self._account_now(username)
            return {"ok": True, "site": site,
                    "entries": candidates(account, vaults, origin)}
        return self.ui.on_main(work, 10)

    def _fill(self, username, browser, origin, site, ref) -> dict:
        self._ensure(username, f"{browser} wants to fill on {site}")

        def work():
            account, vaults = self._account_now(username)
            entry = find_for_site(account, vaults, ref, origin)
            self._log(username, browser, site, entry.get("site", ""),
                      "password")
            return {"ok": True, "name": entry.get("site", ""),
                    "username": entry.get("username", ""),
                    "password": entry.get("password", "")}
        return self.ui.on_main(work, 10)

    def _fill_otp(self, username, browser, origin, site, ref) -> dict:
        import totp

        def ask():
            self._account(username, f"{browser} wants a 2FA code for {site}")

            def check():
                account, vaults = self._account_now(username)
                entry = find_for_site(account, vaults, ref, origin)
                if not entry.get("totp"):
                    raise Refused("That entry has no 2FA code.")
                return entry.get("site", "")
            name = self.ui.on_main(check, 10)
            # The master password, every time: Windows Hello does not count.
            if not self.ui.on_main(lambda: self.ui.ask_master_password(
                    "2FA code for the browser",
                    f"{browser} wants the 2FA code of “{label(name)}” for "
                    f"{site}. Enter your master password to give it."),
                    DECIDE_SECONDS * 5):
                self._log(username, browser, site, name, "2FA code refused")
                raise Refused("The master password was not entered.")

            def code():
                account, vaults = self._account_now(username)
                entry = find_for_site(account, vaults, ref, origin)
                try:
                    value = totp.code(totp.parse(entry.get("totp", "")))
                except ValueError:
                    raise Refused("The 2FA secret cannot be used.") from None
                self._log(username, browser, site, entry.get("site", ""),
                          "2FA code")
                return {"ok": True, "name": entry.get("site", ""),
                        "code": value}
            return self.ui.on_main(code, 10)
        return self._with_user(ask)

    def _log(self, username, browser, site, entry, what):
        try:
            account, _ = self._account_now(username)
            add_to_log(account, browser, site, entry, what)
            self.ui.changed()
        except Exception:
            pass
