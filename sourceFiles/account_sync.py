"""
Accounts on a sync server (API v2, SecretSpace 3 and later).

Where 2.x had one shared token and a vault per username, an account has its
own login: the server keeps the account (its sealed keyset, recovery copy and
public keys) and its vaults, and lets into a vault only the accounts that are
members of it. Nothing secret leaves this device in a form the server can
read: it gets the Login Key (derived from master password + Secret Key, and
useless for opening anything), the recovery proof (which it keeps as a hash)
and blobs it cannot decrypt.

From 6.0 the Login Key alone opens no session: a login also carries a
signature over a one-time number and over the server this device is really
connected to, so what one server gets is worth nothing at another
(DESIGN-SEC-6.0.md; :meth:`AccountServer._signed`). A new password and a
recovery carry one by the account's signing key.

What lives here:

- :class:`AccountServer`, the HTTP calls, on sync_client's transport;
- :class:`AccountSync`, one sync of one vault in two halves, with the same
  three-way merge, conflict choices and base rules as 2.x
  (sync.merge_vaults, sync_client.base_matches);
- :func:`reconcile_vaults`, which makes the account's list of vaults the
  same here and on the server before they are synced;
- whose key is this: :func:`check_key` takes a vault key from the server
  only when it is signed, and says by whom it may be;
- sharing: :func:`lookup_contact`, :func:`share_vault`, :func:`change_key`;
- the account lifecycle around them: :func:`connect` (an account made here
  goes onto a server), :func:`sign_in` (a new device, or one catching up
  with a password changed elsewhere) and :func:`change_password`.

Like sync_client, nothing here touches a widget; account_sync_ui.py runs
these on a worker thread.
"""

import base64
import copy
import hashlib
import json
import os
import re
import urllib.parse

import account_crypto
import accounts
import changelog
import sync_client
import vault
import version
from account_crypto import CryptoError
from sync import fold, merge_vaults, resolve, merged_vault, same
from sync_client import (Conflict409, ServerUnreachable, SignAgain, SyncClient,
                         SyncError)

#: The server API this module speaks. A server lists the ones it has in
#: /health; a 1.x server answers without "api" and has only the 2.x one.
API_VERSION = 2

#: /health "features" entry of a server that keeps several vaults per
#: account (SecretSpace Server 2.0.0-alpha.2).
FEATURE_VAULTS = "vaults"

#: ... and of one that shares vaults between accounts and keeps a log
#: (2.0.0-alpha.3).
FEATURE_SHARING = "sharing"

#: ... and of one that recovers an account with its phrase (2.0.0-alpha.4).
FEATURE_RECOVERY = "recovery"

#: ... and of one that keeps a signature with every wrapped vault key
#: (2.0.0-alpha.5). Without it this client syncs only the personal vault:
#: a key that comes with no signature is never taken (see check_key).
FEATURE_SIGNED_KEYS = "signed-keys"

#: ... and of one that holds accounts and vaults in the current format.
#: This version syncs with nothing older than MIN_SERVER, the first release
#: that has it (the README's Compatibility table says the same; a test checks).
FEATURE_FORMAT_2 = "format-2"
MIN_SERVER = "6.0.0"

#: The server's admin page (DESIGN-ADMIN-WEB.md, 5.1): served by the server
#: itself on its own HTTPS port. The app only links to it (Settings -> Sync);
#: it never calls the server's admin API. A server that has the page lists
#: FEATURE_ADMIN_WEB in /health "features"; from 5.1.6 /health also says the
#: page's port in "admin_port" (0 = the page is off). A server that does not
#: say has it on ADMIN_PAGE_PORT.
FEATURE_ADMIN_WEB = "admin-web"
ADMIN_PAGE_PORT = 443
ADMIN_PAGE_PATH = "/admin"

#: ... and of one that keeps accounts' post-quantum keys and hybrid wrapped
#: keys (DESIGN-PQC.md step 1: SecretSpace Server 2.6.0 Linux / 2.5.0 Windows).
FEATURE_PQ = "pq1"

#: ... and of one that keeps an ML-DSA-65 signature (``key_sig_pq``) next to
#: each wrapped key's Ed25519 one, and takes a missing one afterwards
#: (POST /v2/vaults/{id}/key-sig-pq): DESIGN-PQC.md step 2a.
FEATURE_PQ2 = "pq2"

#: ... and of SecretSpace Server 5.0, which takes only post-quantum wrapped
#: keys, each with its ML-DSA signature (DESIGN-PQC.md §14). This version
#: writes nothing else, so it needs that server (MIN_SERVER).
FEATURE_PQ_ONLY = "pq-only"

#: ... and of SecretSpace Server 6.0, where a login is signed for the server
#: it is made to. This version logs in no other way.
FEATURE_LOGIN_SIG = "login-sig"

#: A one-time number as a server gives it out (base64).
_NONCE = re.compile(r"[A-Za-z0-9+/]{16,200}={0,2}")

#: What sharing with an account that has no post-quantum keys says.
NO_PQ_KEYS = ("“{name}” has no post-quantum keys yet, and SecretSpace 5.0 "
              "shares vaults only post-quantum. Ask {name} to update "
              "SecretSpace to 5.0 and sync once, then try again.")


class NeedsNewerApp(SyncError):
    """This vault was changed by a newer SecretSpace, and there are changes
    here that this version must not merge into it."""


class LoginFailed(SyncError):
    """The server did not take this username + password + Secret Key."""


class LoginForgotten(SyncError):
    """
    The server says it has never seen this account's login signature,
    though this device knows it has. It is not handed in again unasked: that
    is what a server would say to get back to the login of 5.x. The honest
    cause is a backup from before 6.0 that was put back; then the user says
    so (``register_again``).
    """

    def __init__(self):
        super().__init__(
            "This server does not know this account's login any more, though "
            "it knew it before. Nothing was changed. Press Sync in the app: "
            "it says what that can mean and what you can do.")


class KeyNotTrusted(SyncError):
    """The server offers a vault key this device has no reason to trust: it
    is not signed by this account or by someone known here. Nothing is
    taken, nothing is uploaded under it."""


class KeyChanged(SyncError):
    """The server gives other keys for an account than this device has seen
    for it: a new account under an old name, or a server that lies."""


class MembersNotConfirmed(SyncError):
    """A new vault key was to go to members this user never gave access to
    on this device, nor confirmed (accounts.confirmed_members). Nothing was
    changed; ``names`` says who, for the user to confirm or remove."""

    def __init__(self, names):
        super().__init__(
            "Check the members of this vault first. Not confirmed on this "
            "PC: " + ", ".join(names) + ". Nothing was changed.")
        self.names = list(names)


class AccountServer(SyncClient):
    """
    The /v2/ calls. ``token`` (the inherited Authorization header) is the
    session once :meth:`login` has run, and the server's token only for the
    one call that needs it, :meth:`sign_up`.
    """

    def __init__(self, url: str, ca_file: str = "",
                 timeout: int = sync_client.DEFAULT_TIMEOUT):
        super().__init__(url, "", ca_file, timeout)
        self._features = None
        self.version = ""               # the server's, once check_api ran
        # The admin page's port from /health (0 = off), once it was asked.
        self.admin_port = None
        # Set by logged_in(): logs this session in again. A call the server
        # answers 401 (the session expired, or another device ended it) runs
        # it once and is sent again, so a long sync does not fail half-way.
        self.relogin = None
        # Member lists asked for in this session (members_once): one sync
        # asks the server once per vault. Gone with the session; any change
        # to a vault's members or key drops that vault's.
        self._members = {}
        # What /v2/me said about each vault in this session (listed): a sync
        # asks /v2/me once, and a vault whose revision there is the one this
        # device last agreed with is not downloaded again (AccountSync).
        # Gone with the session; anything sent about a vault drops its entry.
        self._listed = {}

    #: Calls that are not made with the session (or that end it): a 401 on
    #: them is an answer, not an expired login.
    _NO_RELOGIN = ("/v2/login", "/v2/logout", "/v2/prelogin/", "/v2/recovery",
                   "/v2/challenge")

    def _request(self, method: str, path: str, body=None, headers=None) -> dict:
        if method != "GET" and path.startswith("/v2/vaults/"):
            # Whatever changes a vault's members or key makes a member list
            # asked for before it stale (a new blob does not).
            vault_id = path.split("/")[3]
            if not (method == "PUT" and path == f"/v2/vaults/{vault_id}"):
                self._members.pop(vault_id, None)
            # Its revision, key or members as /v2/me listed them may be
            # stale now: the next sync of it downloads.
            self._listed.pop(vault_id, None)
        try:
            return super()._request(method, path, body, headers)
        except LoginFailed:
            if (self.relogin is None or not self.token
                    or path.startswith(self._NO_RELOGIN)
                    or (method == "POST" and path == "/v2/accounts")):
                raise
        # The session is gone: log in once more, then send the call again.
        # A second 401 is an answer.
        relogin, self.relogin = self.relogin, None
        try:
            relogin()
        finally:
            self.relogin = relogin
        return super()._request(method, path, body, headers)

    @staticmethod
    def _http_error(e) -> SyncError:
        try:
            import json
            message = json.loads(e.read(sync_client.MAX_REPLY)
                                 .decode("utf-8")).get("error", "")
        except Exception:
            message = ""
        if e.code == 401:
            return LoginFailed(message or "The server did not accept the login.")
        if e.code == 412:
            return SignAgain(message or "The login took too long. Try again.")
        if e.code in (409, 428):
            return Conflict409(message or "The vault changed on the server.")
        return SyncError(message or f"Server error {e.code}.")

    # -- calls -------------------------------------------------------------
    def _heard(self, health: dict) -> None:
        """Keep what /health says the server can do."""
        self._features = list(health.get("features") or [])
        self.admin_port = admin_port_of(health)

    def check_api(self) -> None:
        health = self.health()
        self._heard(health)
        self.version = str(health.get("version") or "")[:32]
        needed = health.get("min_client")
        needed = needed.get(version.PLATFORM) if isinstance(needed, dict) else ""
        if sync_client.older(version.__version__, needed):
            raise SyncError(f"This server needs SecretSpace {needed} or newer "
                            "on this device. Update SecretSpace, then sync "
                            "again. Nothing was changed.")
        if API_VERSION not in (health.get("api") or [1]) or \
                FEATURE_FORMAT_2 not in self._features or \
                FEATURE_PQ_ONLY not in self._features or \
                FEATURE_LOGIN_SIG not in self._features:
            raise SyncError("This server is too old for this SecretSpace: it "
                            f"needs SecretSpace Server {MIN_SERVER} or newer. Update "
                            "the server, then sync again. Nothing was "
                            "changed; your vaults are on this PC.")

    def has_vaults(self) -> bool:
        """Can this server keep more than the personal vault? Asked once
        per connection."""
        if self._features is None:
            self._heard(self.health())
        return FEATURE_VAULTS in self._features

    def has_sharing(self) -> bool:
        self.has_vaults()
        return FEATURE_SHARING in self._features

    def has_recovery(self) -> bool:
        self.has_vaults()
        return FEATURE_RECOVERY in self._features

    def has_signed_keys(self) -> bool:
        self.has_vaults()
        return FEATURE_SIGNED_KEYS in self._features

    def has_pq(self) -> bool:
        self.has_vaults()
        return FEATURE_PQ in self._features

    def has_pq2(self) -> bool:
        self.has_vaults()
        return FEATURE_PQ2 in self._features

    def put_pq_keys(self, fields: dict) -> None:
        """The account's post-quantum public keys and their two signatures
        (account_crypto.sign_pq_keys). Set once; the server refuses a
        replacement (409)."""
        self._request("PUT", "/v2/me/pq-keys", body={
            k: fields[k] for k in ("mlkem_public", "mldsa_public", "pq_sig",
                                   "pq_sig_mldsa")})

    def put_key_sig(self, vault_id: str, key_sig: str,
                    key_sig_pq: str = "") -> None:
        body = {"key_sig": key_sig}
        if key_sig_pq:
            body["key_sig_pq"] = key_sig_pq
        self._request("PUT", f"/v2/vaults/{vault_id}/key-sig", body=body)

    def put_key_sig_pq(self, vault_id: str, member: str, key_sig_pq: str) -> None:
        """Add the ML-DSA signature to ``member``'s wrapped key, which this
        account signed with Ed25519 before (step 2a back-fill). Set once."""
        self._request("POST", f"/v2/vaults/{vault_id}/key-sig-pq",
                      body={"member": member, "key_sig_pq": key_sig_pq})

    # -- recovery (phase 5) ----------------------------------------------------
    def recovery_copy(self, username: str) -> dict:
        return self._request("GET", "/v2/recovery/" + urllib.parse.quote(
            username, safe=""))

    def recover(self, username: str, keyset: dict, login_seed: bytes,
                body: dict) -> dict:
        """``body`` holds the account under its new password and phrase;
        ``keyset`` is the open one, whose signing key vouches for it."""
        public = account_crypto.login_public_of(login_seed)
        return self._signed(
            "POST", "/v2/recovery", account_crypto.RECOVER, username,
            lambda message: account_crypto.sign(keyset, message),
            account_crypto.recover_extra(public, body["keyset"],
                                         body["recovery"]),
            {**body, "username": username, "login_public": public})

    def put_recovery_proof(self, proof: bytes) -> None:
        self._request("PUT", "/v2/me/recovery-proof", body={
            "recovery_proof": base64.b64encode(proof).decode("ascii")})

    def put_recovery(self, sealed_recovery: str, signature: str) -> None:
        """A new recovery copy with the account's signature on it (a server
        before 5.4 does not keep the signature)."""
        self._request("PUT", "/v2/me/recovery",
                      body={"recovery": sealed_recovery,
                            "recovery_sig": signature})

    # -- sharing (phase 4) ---------------------------------------------------
    def put_signing_key(self, signing_key: str) -> None:
        self._request("PUT", "/v2/me/signing-key",
                      body={"signing_key": signing_key})

    def public_keys(self, username: str) -> dict:
        return self._request("GET", "/v2/accounts/" + urllib.parse.quote(
            username, safe="") + "/public-key")

    def members(self, vault_id: str) -> dict:
        return self._request("GET", f"/v2/vaults/{vault_id}/members")

    def members_once(self, vault_id: str) -> dict:
        """members(), asked once per session: one sync's back-fill and its
        upgrade check share it. Never kept past the session (logout), so
        each sync -- and the membership check after every unlock -- asks
        the server again."""
        if vault_id not in self._members:
            self._members[vault_id] = self.members(vault_id)
        return self._members[vault_id]

    def put_member(self, vault_id: str, username: str, role: str,
                   wrapped_key: str = None, key_sig: str = None,
                   key_sig_pq: str = None) -> dict:
        body = {"role": role}
        if wrapped_key:
            body["wrapped_key"] = wrapped_key
        if key_sig:
            body["key_sig"] = key_sig
        if key_sig_pq:
            body["key_sig_pq"] = key_sig_pq
        return self._request("PUT", f"/v2/vaults/{vault_id}/members/" +
                             urllib.parse.quote(username, safe=""), body=body)

    def leave_vault(self, vault_id: str, username: str) -> None:
        self._request("DELETE", f"/v2/vaults/{vault_id}/members/" +
                      urllib.parse.quote(username, safe=""))

    def rotate(self, vault_id: str, body: dict) -> dict:
        return self._request("POST", f"/v2/vaults/{vault_id}/rotate", body=body)

    def vault_log(self, vault_id: str) -> list:
        return list(self._request("GET", f"/v2/vaults/{vault_id}/log")
                    .get("lines") or [])

    def create_vault(self, vault_id: str, sealed_name: str, wrapped_key: str,
                     key_sig: str = "", key_sig_pq: str = "") -> dict:
        body = {"id": vault_id, "name": sealed_name, "wrapped_key": wrapped_key,
                "key_sig": key_sig}
        if key_sig_pq:
            body["key_sig_pq"] = key_sig_pq
        return self._request("POST", "/v2/vaults", body=body)

    def rename_vault(self, vault_id: str, sealed_name: str) -> dict:
        return self._request("PUT", f"/v2/vaults/{vault_id}/name",
                             body={"name": sealed_name})

    def delete_vault(self, vault_id: str) -> None:
        self._request("DELETE", f"/v2/vaults/{vault_id}")

    def prelogin(self, username: str) -> dict:
        return self._request("GET", "/v2/prelogin/" + urllib.parse.quote(
            username, safe=""))

    def sign_up(self, server_token: str, body: dict) -> dict:
        session, self.token = self.token, server_token
        try:
            return self._request("POST", "/v2/accounts", body=body)
        finally:
            self.token = session

    # -- logging in (6.0) ------------------------------------------------------
    def challenge(self) -> str:
        """A one-time number for one signature."""
        nonce = self._request("GET", "/v2/challenge").get("nonce")
        if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
            raise SyncError("The server's answer to the login cannot be used. "
                            "Nothing was changed.")
        return nonce

    def _signed(self, method: str, path: str, what: str, username: str, sign,
                extra: str, body: dict) -> dict:
        """
        A request with a signature that is good once and for this server
        only: ``sign`` (message -> base64) signs account_crypto.login_message.
        The certificate in it is the one of the very connection the request
        goes over, as this device sees it (SyncClient._request). A number
        that was refused is replaced once.
        """
        origin = sync_client.origin_of(self.url)
        for attempt in (1, 2):
            nonce = self.challenge()

            def made(certificate, nonce=nonce):
                return {**body, "nonce": nonce, "certificate": certificate,
                        "origin": origin,
                        "signature": sign(account_crypto.login_message(
                            what, username, nonce, certificate, origin,
                            extra))}
            try:
                return self._request(method, path, body=made)
            except SignAgain:
                if attempt == 2:
                    raise
        raise AssertionError("unreachable")

    def login(self, username: str, login_key: bytes, login_seed: bytes) -> bool:
        """
        Open a session. True when the server says it does not have this
        login's public key ("enrol": an account from before 6.0): the session
        can then only hand it in (:func:`_enrol`).
        """
        reply = self._signed(
            "POST", "/v2/login", account_crypto.LOGIN, username,
            lambda message: account_crypto.sign_login(login_seed, message), "-",
            {"username": username, "login_key": account_crypto._b64(login_key)})
        self.token = reply["session"]
        self._members = {}
        self._listed = {}
        return bool(reply.get("enrol"))

    def _put_login(self, path: str, username: str, keyset: dict,
                   login_seed: bytes, body: dict) -> None:
        """A request that says how the account logs in from now on, with the
        account's signing key (in ``keyset``) vouching for it."""
        public = account_crypto.login_public_of(login_seed)
        self._signed("PUT", path, account_crypto.LOGIN_KEY, username,
                     lambda message: account_crypto.sign(keyset, message),
                     public, {**body, "login_public": public})

    def put_login_key(self, username: str, keyset: dict,
                      login_seed: bytes) -> None:
        """The login's public key, for an account that has none there. Set
        once (409 for another one). The account's signing key comes along:
        an account that never synced since 3.0 has none there either."""
        self._put_login("/v2/me/login-key", username, keyset, login_seed, {
            "signing_key": account_crypto._b64(
                account_crypto.signing_key_of(keyset))})

    def logout(self) -> None:
        """End the session and close the connection (5.1.4: one connection
        carries a whole sync)."""
        try:
            if self.token:
                try:
                    self._request("POST", "/v2/logout", body={})
                except SyncError:
                    pass
                self.token = ""
        finally:
            self._members = {}
            self._listed = {}
            self.close()

    def me(self) -> dict:
        reply = self._request("GET", "/v2/me")
        try:
            self._listed = {str(v["id"]): dict(v) for v in reply.get("vaults")
                            or [] if isinstance(v, dict) and v.get("id")}
        except (TypeError, ValueError, AttributeError):
            self._listed = {}
        return reply

    def listed(self, vault_id: str):
        """The vault as /v2/me listed it in this session, or None (not
        asked, or something about it was sent since)."""
        return self._listed.get(vault_id)

    def put_keyset(self, username: str, keyset: dict, login_key: bytes,
                   login_seed: bytes, sealed_keyset: str) -> None:
        """``keyset`` is what ``sealed_keyset`` holds, open."""
        self._put_login("/v2/me/keyset", username, keyset, login_seed, {
            "login_key": account_crypto._b64(login_key),
            "keyset": sealed_keyset})

    def get_vault(self, vault_id: str) -> dict:
        """``blob`` (text, or None when nothing is stored yet) and
        ``revision``."""
        reply = self._request("GET", f"/v2/vaults/{vault_id}")
        return {"blob": reply.get("blob"), "revision": int(reply.get("revision", 0))}

    def put_vault(self, vault_id: str, blob: str, revision: int) -> int:
        """Store a new revision unless the server has moved past
        ``revision`` (Conflict409); returns the new revision."""
        reply = self._request("PUT", f"/v2/vaults/{vault_id}", body={"blob": blob},
                              headers={"If-Match": str(revision)})
        return int(reply.get("revision", revision + 1))


def is_plain_remote(url: str) -> bool:
    """Is this an unencrypted (http://) address of another machine? On such
    a connection someone on the network can take the login and act as the
    account on the server (they still cannot read a vault)."""
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme.lower() != "http":
        return False
    host = (parts.hostname or "").lower()
    return host not in ("localhost", "::1") and not host.startswith("127.")


# ---------------------------------------------------------------------------
# Whose key is this? (security review, 2026-11-12)
# ---------------------------------------------------------------------------
# The server stores each member's copy of a vault key but must never be able
# to choose one: if it could hand a device a key of its own making, the
# device would encrypt the vault under it at the next sync and the server
# could read everything. So every wrapped key carries a signature by the
# account that wrapped it, and a device takes a key only when it is signed
# by itself or by someone it has reason to trust.
def key_message(vault_hex: str, generation: int, member: str, wrapped_key: str,
                signer: str) -> bytes:
    """What the signature on a wrapped key covers: which vault, which key
    generation, for whom, the wrapped key itself, and who vouches."""
    # In the format the key itself is wrapped in: a member whose app is
    # still SecretSpace 3 gets a key and a signature it can check.
    label = account_crypto.wrap_format(wrapped_key).label("vault key")
    return json.dumps([label.decode("ascii"), vault_hex, int(generation), member,
                       hashlib.sha256(wrapped_key.encode("ascii")).hexdigest(),
                       signer], separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def sign_key(account: accounts.Account, vault_hex: str, generation: int,
             member: str, wrapped_key: str) -> str:
    return account_crypto.sign(account.keyset, key_message(
        vault_hex, generation, member, wrapped_key, account.username))


def signs_pq(account: accounts.Account, server: "AccountServer") -> bool:
    """Does this device add ``key_sig_pq`` to the keys it signs? Always from
    5.0 (DESIGN-PQC.md §14 item 2): the server (pq-only) refuses a wrapped
    key without one. False only where this Python has no ML-DSA."""
    return account.pq_ready


def sign_key_pq(account: accounts.Account, server: "AccountServer",
                vault_hex: str, generation: int, member: str,
                wrapped_key: str) -> str:
    """The ML-DSA-65 signature over the SAME key_message as :func:`sign_key`,
    or "" when this device does not write one (:func:`signs_pq`)."""
    if not signs_pq(account, server):
        return ""
    return account_crypto.sign_pq(account.keyset, key_message(
        vault_hex, generation, member, wrapped_key, account.username))


def _signer_mldsa(account: accounts.Account, server: "AccountServer",
                  signer: str, seen, looked):
    """The signer's checked ML-DSA key for a ``key_sig_pq``, or None. Returns
    (key, contact keys to remember once the vault key is taken, or None)."""
    if signer == account.username:
        if not account_crypto.pq_available():
            return None, None
        return account_crypto.mldsa_public_of(account.keyset), None
    if looked is not None:                      # first sight: just looked up
        return looked.get("mldsa_public"), None
    if seen.get("mldsa_public"):
        return seen["mldsa_public"], None
    # Known before they turned post-quantum on: their PQ keys now, checked
    # against the signing key this device already has (as in step 1).
    keys = lookup_contact(account, server, signer)
    if keys["status"] != "known" or not keys.get("mldsa_public"):
        return None, None
    return keys["mldsa_public"], keys


def check_key(account: accounts.Account, server: "AccountServer", there: dict,
              name: str, held_from: str = None, own_pq_known: bool = None) -> str:
    """
    Decide whether to take the vault key the server lists (``there``, one
    vault of /v2/me) or raise :class:`KeyNotTrusted`. Returns who signed it.

    A key signed by this account is always its own. Otherwise:

    - for a vault this device does not have yet (``held_from`` None), the
      signer may be anyone; their keys are remembered on first sight, and
      the vault shows as shared by someone "not checked" until the user
      compares fingerprints;
    - for a vault this device already has (a new key generation), the
      signer must be whoever signed the key held now (``held_from``) or
      someone whose fingerprint the user has compared. A name the server
      could have introduced on its own is not enough to replace a key.

    Post-quantum (DESIGN-PQC.md §14 item 3, 5.0): when the signer's PQ keys
    are known here, ``key_sig_pq`` is REQUIRED and must verify with the
    signer's checked ML-DSA key, or the key is refused. Known means:

    - this account's own, once this device has seen them on the server
      (``own_pq_known``; default ``account.pq_keys_seen``, as it was before
      this sync published anything; it never goes back, so a server that
      hides the keys later cannot reopen the window): the device that published them
      back-filled every copy this account signed in that same sync;
    - a contact's stored (pinned) PQ keys, or the checked ones just looked
      up for a signer seen for the first time.

    A key without ``key_sig_pq`` from a signer whose PQ keys are not known
    here is taken on Ed25519 alone: the back-fill window, closed by the
    signer's next sync (back-fill runs at every sync). A ``key_sig_pq`` that
    is there is always checked, as in step 2a.
    """
    signer = str(there.get("key_signer") or "")
    sig = str(there.get("key_sig") or "")
    wrapped = str(there.get("wrapped_key") or "")
    if not sig or not signer:
        raise KeyNotTrusted(
            f"The server's key for the vault “{name}” has no signature (it "
            "was put there by an older SecretSpace). Sync once from a device "
            "that already has this vault, or ask its owner to change the "
            "vault's key (Members → Change key). Nothing was changed.")
    pq_sig = str(there.get("key_sig_pq") or "")
    seen = looked = None
    if signer == account.username:
        key = account_crypto.signing_key_of(account.keyset)
    else:
        seen = account.contact(signer)
        new_vault = held_from is None
        if seen is not None and (new_vault or seen["verified"]
                                 or signer == held_from):
            key = seen["signing_key"]
        elif seen is None and new_vault:
            # Remembered only once the key checks out (below).
            looked = lookup_contact(account, server, signer)
            key = looked["signing_key"]
        else:
            raise KeyNotTrusted(
                f"The server offers a new key for the vault “{name}”, signed "
                f"by “{signer}”, whose fingerprint was never checked on this "
                f"PC. Nothing was changed. If {signer} is an owner of this "
                "vault, compare fingerprints with them (Vaults → Members → "
                "Check), then sync again.")
    message = key_message(there.get("id", ""),
                          int(there.get("key_generation", 0) or 0),
                          account.username, wrapped, signer)
    if not account_crypto.verify(key, message, sig):
        raise KeyNotTrusted(
            f"The key the server offers for the vault “{name}” is not signed "
            f"by “{signer}” as it claims. Nothing was changed, and nothing "
            "of this vault was sent. If this keeps happening, do not trust "
            "this server with that vault.")
    noted = None
    if not pq_sig:
        if signer == account.username:
            known = account.pq_keys_seen if own_pq_known is None \
                else own_pq_known
        else:
            known = bool((looked or seen or {}).get("mldsa_public"))
        if known:
            raise KeyNotTrusted(
                f"The key the server offers for the vault “{name}” has no "
                f"post-quantum signature, though “{signer}” has post-quantum "
                "keys and SecretSpace 5.0 requires it. Nothing was changed, "
                f"and nothing of this vault was sent. {signer} adds it with "
                "their next sync; sync again after that.")
    else:
        mldsa, noted = _signer_mldsa(account, server, signer, seen, looked)
        if not mldsa:
            raise KeyNotTrusted(
                f"The key the server offers for the vault “{name}” carries a "
                f"post-quantum signature by “{signer}”, but this PC cannot "
                f"check {signer}'s post-quantum keys. Nothing was changed, "
                "and nothing of this vault was sent.")
        if not account_crypto.verify_pq(mldsa, message, pq_sig):
            raise KeyNotTrusted(
                f"The post-quantum signature on the key the server offers for "
                f"the vault “{name}” is not by “{signer}” as it claims. "
                "Nothing was changed, and nothing of this vault was sent. If "
                "this keeps happening, do not trust this server with that "
                "vault.")
    if looked is not None:
        trust_contact(account, looked, False)
    if noted is not None:
        note_pq_keys(account, noted)
    return signer


def backfill_key_sig_pq(account: accounts.Account, server: "AccountServer",
                        vault_id: str, there: dict) -> bool:
    """
    Back-fill (step 2a; every sync from 5.0): the copies of a vault key
    that this account signed with Ed25519 before it had post-quantum keys
    get their ``key_sig_pq`` now, so existing vaults gain it without a new
    key.

    - Its own copy (``there``, from /v2/me).
    - Other members' copies it signed (an owner who shared or changed the
      key): a server with pq2 hands each such copy back to its signer in
      /members (``signed``), and to nobody else.

    Only what was just recomputed is signed: the key generation must be the
    one this device holds, its own copy must be the key it holds, and the
    Ed25519 signature on the server must be this account's over exactly the
    recomputed key_message -- a copy the server changed is never signed.
    Returns whether any signature was sent.
    """
    if not signs_pq(account, server):
        return False
    record = account.vault_record(vault_id)
    held = int(record.get("key_generation", 0) or 0)
    sent = _backfill_one(account, server, vault_id, held, account.username, {
        "wrapped_key": there.get("wrapped_key"), "key_sig": there.get("key_sig"),
        "key_sig_pq": there.get("key_sig_pq")},
        there.get("key_signer") == account.username
        and str(there.get("wrapped_key") or "") == record.get("wrapped_key")
        and int(there.get("key_generation", 0) or 0) == held)
    if int(there.get("members", 1) or 1) < 2:
        return sent                         # nobody else holds a copy
    listing = server.members_once(vault_id)
    if int(listing.get("key_generation", 0) or 0) != held:
        return sent                         # changed meantime: next sync
    for member in listing.get("members") or []:
        name = str(member.get("username") or "")
        signed = member.get("signed")
        if not name or name == account.username or not isinstance(signed, dict):
            continue
        sent = _backfill_one(account, server, vault_id, held, name,
                             signed, True) or sent
    return sent


def _backfill_one(account: accounts.Account, server: "AccountServer",
                  vault_id: str, generation: int, member: str, copy: dict,
                  ours: bool) -> bool:
    """Sign ``member``'s copy (wrapped_key, key_sig, key_sig_pq) when it
    has no PQ signature yet and its Ed25519 one is this account's over the
    key_message recomputed here."""
    wrapped = str(copy.get("wrapped_key") or "")
    key_sig = str(copy.get("key_sig") or "")
    if not ours or not wrapped or not key_sig or copy.get("key_sig_pq"):
        return False
    try:
        message = key_message(vault_id, generation, member, wrapped,
                              account.username)
    except (CryptoError, ValueError, TypeError):
        # A copy the server lists with a wrapped key that is not one (junk):
        # nothing to sign, and no reason to stop the sync -- skip it.
        return False
    if not account_crypto.verify(account_crypto.signing_key_of(account.keyset),
                                 message, key_sig):
        return False
    try:
        server.put_key_sig_pq(vault_id, member,
                              account_crypto.sign_pq(account.keyset, message))
    except SyncError:
        return False                # another device was first: it is there
    return True


def sync_on_unlock(account: accounts.Account) -> bool:
    """Settings -> Sync: sync by itself right after it is unlocked here. Off
    unless the user turns it on (owner, 2026-11-06)."""
    return bool(account.server) and account.info.get("sync_on_unlock") is True


def set_sync_on_unlock(account: accounts.Account, on: bool) -> None:
    account.change_info(sync_on_unlock=bool(on))


def sync_after_change(account: accounts.Account) -> bool:
    """Settings -> Sync: sync by itself after every change made here. On
    unless the user turns it off (owner, 2026-12-31)."""
    return bool(account.server) \
        and account.info.get("sync_after_change") is not False


def set_sync_after_change(account: accounts.Account, on: bool) -> None:
    account.change_info(sync_after_change=bool(on))


def server_for(account: accounts.Account) -> AccountServer:
    found = account.server
    if not found:
        raise SyncError("This account is not on a sync server yet. Set it up in "
                        "Settings → Sync.")
    return AccountServer(found["url"], found.get("ca_file", ""))


def logged_in(account: accounts.Account, server: AccountServer = None,
              register_again: bool = False) -> AccountServer:
    """A server session for an open account. ``register_again``: the user
    confirmed what LoginForgotten asks about."""
    server = server or server_for(account)
    if account.login_key is None or account.login_seed is None:
        raise SyncError("Lock and unlock the account once, then sync.")
    server.check_api()
    account.server_version = server.version
    account.server_features = list(server._features or [])
    account.server_admin_port = server.admin_port

    def log_in(register_again=False):
        try:
            _login(server, account, register_again)
        except LoginFailed:
            raise LoginFailed(
                "The server did not accept this account's login. If the master "
                "password was changed on another device, lock SecretSpace, "
                "enter the new password and choose “Changed it on another "
                "device?”.") from None
        account.note_login_known(server.url)
    log_in(register_again)
    server.relogin = log_in
    return server


def server_features(account: accounts.Account) -> list:
    """What the account's server says it can do (/health "features"), asked
    now, without logging in; kept on the account for Settings, with the
    admin page's port."""
    server = server_for(account)
    try:
        server._heard(server.health())
    finally:
        server.close()
    account.server_features = list(server._features)
    account.server_admin_port = server.admin_port
    return account.server_features


def admin_port_of(health: dict) -> int:
    """The admin page's port from a /health reply: its "admin_port", 0 when
    the page is off; ADMIN_PAGE_PORT when the server does not say (older than
    5.1.6) or says something that is not a port."""
    port = health.get("admin_port") if isinstance(health, dict) else None
    if isinstance(port, bool) or not isinstance(port, int) or \
            not 0 <= port < 65536:
        return ADMIN_PAGE_PORT
    return port


#: What Settings -> Sync can offer for the server's admin page.
ADMIN_PAGE_OPEN = "open"        # a link to it
ADMIN_PAGE_OFF = "off"          # the server has it, turned off
ADMIN_PAGE_NONE = "none"        # the server has none (older than 5.1)
ADMIN_PAGE_UNKNOWN = "unknown"  # not asked since the unlock


def admin_page(account) -> tuple:
    """(state, link) for the account's server admin page, from what the
    server said when it was last asked since the unlock. ``link`` is the
    address for ADMIN_PAGE_OPEN, else None."""
    features = getattr(account, "server_features", None)
    if features is None:
        return ADMIN_PAGE_UNKNOWN, None
    if FEATURE_ADMIN_WEB not in features:
        return ADMIN_PAGE_NONE, None
    port = getattr(account, "server_admin_port", None)
    port = ADMIN_PAGE_PORT if port is None else port
    if port == 0:
        return ADMIN_PAGE_OFF, None
    server = getattr(account, "server", None) or {}
    return ADMIN_PAGE_OPEN, admin_page_url(server.get("url", ""), port)


def admin_page_url(server_url: str, port: int = ADMIN_PAGE_PORT):
    """The server's admin web page for a sync address: always https, on the
    same host as ``server_url``, on ``port`` (443, left out of the address
    as browsers do), at /admin. None when the address names no host."""
    try:
        host = urllib.parse.urlsplit((server_url or "").strip()).hostname
        port = int(port)
    except (ValueError, TypeError):
        return None
    if not host or not 0 < port < 65536:
        return None
    if ":" in host:                                 # an IPv6 address
        host = f"[{host}]"
    where = host if port == 443 else f"{host}:{port}"
    return f"https://{where}{ADMIN_PAGE_PATH}"


def _enrol(server: AccountServer, username: str, keyset: dict,
           login_key: bytes, login_seed: bytes) -> None:
    """
    An account from before 6.0, just logged in with ``login_key``: hand in
    the public key of its login, after which the session is a full one.
    """
    try:
        server.put_login_key(username, keyset, login_seed)
    except Conflict409:
        # Another device was quicker, with the login of another password: then
        # this one fails now, as it should. Else the server is in step.
        if server.login(username, login_key, login_seed):
            raise


def _login(server: AccountServer, account: accounts.Account,
           register_again: bool = False) -> None:
    """
    Log in, and hand in the login's public key where the server has none: an
    account from before 6.0, at the first login of its first device. A server
    that had it before is refused (LoginForgotten) unless the user said to
    ``register_again``.

    An account converted from SecretSpace 3 has a new login key; a
    server that has not heard of the conversion still expects the old one.
    Then log in with that, and hand over the converted keyset and the new
    login key -- from here on the server holds the account in the current
    format. If another device was first, the new key simply works.
    """
    used = account.login_key
    try:
        enrol = server.login(account.username, used, account.login_seed)
    except LoginFailed:
        if account.old_login_key is None:
            raise
        used = account.old_login_key
        enrol = server.login(account.username, used, account.login_seed)
    if enrol:
        if account.login_known(server.url) and not register_again:
            server.logout()
            raise LoginForgotten()
        _enrol(server, account.username, account.keyset, used,
               account.login_seed)
    if used is not account.login_key:
        server.put_keyset(account.username, account.keyset, account.login_key,
                          account.login_seed, account.sealed_files()["keyset"])
    if account.server_conversion_pending:
        account.server_converted()


# ---------------------------------------------------------------------------
# An account made here goes onto a server
# ---------------------------------------------------------------------------
def connect(account: accounts.Account, url: str, ca_file: str,
            server_token: str, register_again: bool = False) -> str:
    """
    Put ``account`` on the server at ``url`` and remember it.

    If the server already has this account (set up from another device)
    the login simply works. Otherwise the account is created there with the
    server's token as the sign-up code. Returns "created" or "joined".
    Nothing is remembered unless it worked. ``register_again``: as for
    :func:`logged_in`.
    """
    server = AccountServer(url, ca_file)
    server.check_api()
    outcome = "joined"
    try:
        _login(server, account, register_again)
    except LoginFailed:
        if not server_token:
            raise LoginFailed("The server has no such account yet. Enter the "
                              "server's token to create it there.") from None
        files = account.sealed_files()
        try:
            server.sign_up(server_token, {
                "username": account.username,
                "login_key": base64.b64encode(account.login_key).decode("ascii"),
                "login_public": account_crypto.login_public_of(
                    account.login_seed),
                "keyset": files["keyset"], "recovery": files["recovery"],
                **({"recovery_sig": files["recovery_sig"]}
                   if files["recovery_sig"] else {}),
                "public_key": account.info["public_key"],
                "signing_key": account.signing_key,
                "recovery_proof": base64.b64encode(account_crypto.recovery_proof(
                    account.keyset)).decode("ascii"),
                "personal_vault": account.vault_id.hex(),
                # The four post-quantum fields: a 5.0 server requires them.
                **account_crypto.sign_pq_keys(account.keyset,
                                              account.username)})
        except Conflict409:
            raise SyncError(
                f"The server already has an account called “{account.username}” "
                "with another master password or Secret Key — or it is "
                "someone else's. Nothing was changed.") from None
        except LoginFailed:
            raise LoginFailed("The server did not accept that token.") from None
        if server.login(account.username, account.login_key,
                        account.login_seed):
            server.logout()
            raise LoginForgotten()      # it got it a moment ago
        outcome = "created"
    if server.me()["personal_vault"] != account.vault_id.hex():
        raise SyncError(f"The server's account “{account.username}” has a "
                        "different personal vault: it is another account with "
                        "the same name. Nothing was changed.")
    # Created with its PQ keys; joined: an older account's first 5.0 server
    # gets them now if it has none.
    published = outcome == "created" or publish_pq_keys(account, server)
    server.logout()
    account.set_server(url, ca_file)
    account.set_pq_published(published)     # (after: a new server forgets it)
    account.note_login_known(url)
    return outcome


# ---------------------------------------------------------------------------
# One sync of the personal vault
# ---------------------------------------------------------------------------
class AccountSync:
    """
    sync_client.SyncSession for an account: :meth:`prepare` pulls and merges,
    :meth:`commit` saves, pushes and records the base. There is no password
    dance here -- the vault key does not change with the master password.

    ``local_vault`` may be None: the vault as it is saved on this device. The
    app always syncs that, never the vault it has open, and goes on saving
    while the sync asks the server: what was saved meanwhile is folded into
    what the sync writes (:meth:`_save_here`), never overwritten.
    """

    def __init__(self, account: accounts.Account, server: AccountServer = None,
                 vault_id: str = None):
        self.account = account
        self.server = server
        # The vault this sync is for: the personal one unless told otherwise.
        self.file = account.vault_file(vault_id)
        self.revision = 0
        self.result = None
        self.first_push = False
        self.base_ignored = False
        self._fingerprint = None
        self._local = self._found = None
        self._remote_log = []
        self._log_in = self._log_out = False
        # Post-quantum seals on the log (DESIGN-PQC.md §13, step 2b).
        self._remote_seals = []
        self._seals_in = self._seals_out = self._seal_due = False
        # The server still holds this vault as SecretSpace 3 wrote it, and
        # the vault itself is in the current format (the personal vault of
        # a converted account): it is uploaded again as it is here.
        self._reformat = False
        # Set by prepare() when the vault was in step and not downloaded.
        self.skipped = False

    def prepare(self, local_vault: dict = None):
        # A server handed in is the sync's logged-in session: used as it is
        # (it logs in again by itself if the session expired). Logging in
        # once per vault cost a health check, a login (the server's scrypt)
        # and a session left open on the server for each.
        if self.server is None:
            self.server = logged_in(self.account)
        self.skipped = False
        with self.account.lock:
            self._found = self.file.stored()
            if local_vault is None:
                local_vault = self.file.load() if self.file.has_file \
                    else {"accounts": []}
        self._local = local_vault
        unchanged = self._unchanged(local_vault)
        if unchanged is not None:
            # Nothing moved on either side since the last sync: the server
            # holds the base, so the merge runs against the base instead of
            # a download of the same thing. Only when that leaves nothing to
            # do is the download skipped; otherwise it runs as always.
            revision, base = unchanged
            self._reformat = False
            self._merge(local_vault, revision, copy.deepcopy(base), base)
            if not self.has_work():
                self.skipped = True
                return self.result
        stored = self.server.get_vault(self.file.hex)
        blob = stored["blob"]
        remote = None
        self._reformat = False
        if blob is not None:
            try:
                remote = self.file.decrypt(blob)
            except (CryptoError, ValueError) as e:
                raise SyncError(f"The vault on the server cannot be read: {e}") from e
            self._reformat = account_crypto.vault_header(blob)["format"] \
                < self.file.fmt.number
        base = self.file.load_base() if blob is not None else None
        result = self._merge(local_vault, stored["revision"], remote, base)
        if blob is not None and not self.has_work() \
                and not (self._log_out or self._seals_out):
            self._note_agreed(local_vault, base)
        return result

    def _note_agreed(self, local_vault: dict, base) -> None:
        """
        Both sides hold the same and the base is not that: a sync ended
        between its upload and its last write. Written now, or this device
        would believe forever that it has something to send (unsynced).
        """
        origin = sync_client.base_origin_for(self.server.url, self.revision)
        agreed = {k: v for k, v in (base or {}).items()
                  if k != vault.BASE_ORIGIN_KEY}
        if vault.base_origin(base) == origin and json.dumps(
                agreed, sort_keys=True) == json.dumps(local_vault,
                                                      sort_keys=True):
            return
        with self.account.lock:
            self._still_here()
            self.file.save_base(local_vault, origin)

    def _unchanged(self, local_vault: dict):
        """
        (revision, base) when this vault need not be downloaded: /v2/me (this
        session's) lists it at the revision this device last agreed with
        this same server, under the key generation held here, and the vault
        here is exactly that agreed state (the base). Else None -- and the
        vault is downloaded as before. A base rewritten by an account
        conversion is never trusted for this: the server's copy may still
        need uploading in the new format.
        """
        listed = getattr(self.server, "listed", None)
        there = listed(self.file.hex) if listed is not None else None
        if not there:
            return None
        try:
            revision = int(there.get("revision"))
            generation = int(there.get("key_generation", 0) or 0)
        except (TypeError, ValueError):
            return None
        if self.file.hex == self.account.personal_id:
            held, members = generation, None
        else:
            record = self.account.vault_record(self.file.hex)
            held = int(record.get("key_generation", 0) or 0)
            members = int(record.get("members", 1) or 1)
        try:
            if members is not None and \
                    int(there.get("members", 1) or 1) != members:
                return None
        except (TypeError, ValueError):
            return None
        if revision <= 0 or generation != held \
                or generation != self.file.generation:
            return None
        base = self.file.load_base()
        origin = vault.base_origin(base)
        if not origin or set(origin) != {"url", "revision"} \
                or not origin.get("url") \
                or not sync_client.same_server(origin["url"], self.server.url):
            return None
        try:
            if int(origin["revision"]) != revision:
                return None
        except (TypeError, ValueError):
            return None
        agreed = {k: v for k, v in base.items() if k != vault.BASE_ORIGIN_KEY}
        if json.dumps(agreed, sort_keys=True) != \
                json.dumps(local_vault, sort_keys=True):
            return None
        return revision, agreed

    def _merge(self, local_vault: dict, revision: int, remote, base):
        """prepare() from the server's copy (``remote``, None when the
        server has none) and the base loaded for it."""
        blob_there = remote is not None
        self.revision = revision
        self._fingerprint = sync_client.SyncSession.fingerprint(local_vault)
        # For the base of a vault this account may only read (commit).
        self._theirs = None if remote is None or self.file.can_write \
            else copy.deepcopy(remote)
        self.first_push = not blob_there
        if not blob_there:
            remote = {"accounts": []}
        # The 2.x rules for the base (sync_client.SyncSession.prepare): none
        # when the server is empty, and none if it was agreed elsewhere.
        self.base_ignored = False
        if blob_there and base is not None and not sync_client.base_matches(
                base, self.server.url, self.revision):
            base, self.base_ignored = None, True
        self.result = merge_vaults(base, local_vault, remote)
        # The change log is merged on its own: each side's lines, once.
        self._remote_log = changelog.lines_of(remote)
        here = {l["id"] for l in changelog.lines_of(local_vault)}
        there = {l["id"] for l in self._remote_log}
        merged = {l["id"] for l in changelog.merge(
            changelog.lines_of(local_vault), self._remote_log)}
        self._log_in = merged != here            # lines to take from the server
        self._log_out = merged != there and blob_there   # ... to give it
        self._prepare_seals(local_vault, remote, blob_there)
        if vault.too_new(remote) or vault.too_new(local_vault):
            # Only taken, as it is. With changes of this device's own it is
            # left alone: they stay here until SecretSpace is updated.
            self._seal_due = False
            if self.result.needs_push or self.first_push or self._log_out \
                    or self._seals_out:
                raise NeedsNewerApp(
                    f"“{self.file.name}” was changed by a newer SecretSpace, "
                    "and this PC has changes of its own in it. They stay on "
                    "this PC: update SecretSpace, then sync again.")
            self._reformat = False
        return self.result

    def _prepare_seals(self, local_vault: dict, remote: dict, on_server: bool):
        """
        The log's post-quantum seals (DESIGN-PQC.md §13): which side lacks
        some, and whether this account owes one. Seals are made HERE, at
        sync, not at each save (changelog.record): one sync is one batch, so
        an author adds at most one seal (about 4.4 KB) per sync however many
        saves came before it -- and every way lines are written (the app,
        the command line, a move) is covered by this one place.
        """
        log = changelog.merge(changelog.lines_of(local_vault), self._remote_log)
        self._remote_seals = changelog.seals_of(remote)
        local_seals = changelog.seals_of(local_vault)
        seals = changelog.merge_seals(local_seals, self._remote_seals, log=log)
        found = {changelog.seal_key(s) for s in seals}
        self._seals_in = bool(found - {changelog.seal_key(s)
                                       for s in local_seals})
        self._seals_out = on_server and bool(
            found - {changelog.seal_key(s) for s in self._remote_seals})
        self._seal_due = False
        if self.file.can_write and self.account.pq_ready:
            try:
                self._seal_due = bool(changelog.unsealed(
                    self.account.keyset, self.file.hex, self.account.username,
                    log, seals))
            except Exception:
                pass            # a seal is worth less than the sync

    def _seal(self, local_vault: dict, merged: dict, log: list) -> bool:
        """Put the merged seals into ``merged``, with this account's new
        one when it owes one. Returns whether a seal was made."""
        seals = changelog.merge_seals(changelog.seals_of(local_vault),
                                      self._remote_seals, log=log)
        made = None
        if self._seal_due and self.account.pq_ready:
            try:
                made = changelog.make_seal(self.account.keyset, self.file.hex,
                                           self.account.username, log, seals)
            except Exception:
                made = None     # never stops a sync; the next one tries again
            if made is not None:
                seals = changelog.merge_seals(seals, [made], log=log)
        if seals or changelog.SEALS_KEY in merged:
            merged[changelog.SEALS_KEY] = seals
        return made is not None

    def has_work(self) -> bool:
        return (self.result is not None and self.result.changed) \
            or self.base_ignored or self.first_push \
            or self._log_in or self._seals_in \
            or ((self._log_out or self._reformat or self._seals_out
                 or self._seal_due) and self.file.can_write)

    def _still_here(self) -> None:
        """(The lock is held.) Nothing is written for an account that was
        locked meanwhile, a vault that went, or under a key it had before."""
        if self.account.closed:
            raise accounts.AccountClosed("The account was locked meanwhile.")
        if self.file.personal:
            return
        if self.file.hex not in self.account.vault_ids():
            raise SyncError("The vault is no longer on this PC.")
        if self.account.vault_file(self.file.hex)._key != self.file._key:
            raise Conflict409("The vault got a new key meanwhile. Press Sync "
                              "again.")

    def _save_here(self, merged: dict) -> None:
        """The merge into the vault's file. Was the vault saved here since
        prepare() read it, the file gets both: those changes are not in
        ``merged`` nor in the base, so they are what the next sync sends."""
        with self.account.lock:
            self._still_here()
            now = self.file.stored()
            if now is not None and now != self._found:
                before = self.file.decrypt(self._found) \
                    if self._found is not None else {"accounts": []}
                self.file.save(fold(before, self.file.decrypt(now), merged))
            else:
                self.file.save(merged)

    def commit(self, local_vault: dict = None, choices=None) -> dict:
        """Returns what this device and the server now agree on. The file
        here may hold more: see :meth:`_save_here`."""
        if self.result is None:
            raise SyncError("Nothing prepared to commit.")
        if local_vault is None:
            local_vault = self._local
        if sync_client.SyncSession.fingerprint(local_vault) != self._fingerprint:
            raise SyncError("The vault changed while the sync was open. "
                            "Press Sync again to merge the newer version.")
        merged = vault.validate_vault(
            merged_vault(local_vault, resolve(self.result, choices),
                         self.result.extra))
        log = changelog.merge(changelog.lines_of(local_vault), self._remote_log)
        if log or changelog.CHANGES_KEY in merged:
            merged[changelog.CHANGES_KEY] = log
        sealed = self._seal(local_vault, merged, log)
        # Saved here first, then pushed: if the network fails in between,
        # this device holds the merge and the next sync pushes it.
        self._save_here(merged)
        # A reader only ever takes: the server would refuse its upload, and
        # it has nothing of its own to give.
        if (self.result.needs_push or self.first_push or self._log_out
                or self._reformat or self._seals_out or sealed) \
                and self.file.can_write:
            self.revision = self.server.put_vault(
                self.file.hex, self.file.encrypt_for_server(merged),
                self.revision)
        # What a reader has of their own, from before they were one, never got
        # to the server: the base must not say so, or a log out would lose it
        # without a word.
        agreed = self._theirs if self._theirs is not None and (
            self.result.needs_push or self._log_out) else merged
        with self.account.lock:
            self._still_here()
            self.file.save_base(agreed, sync_client.base_origin_for(
                self.server.url, self.revision))
        return merged

    def close(self) -> None:
        if self.server is not None:
            self.server.logout()


# ---------------------------------------------------------------------------
# The account's list of vaults, here and on the server
# ---------------------------------------------------------------------------
class VaultChanges:
    """What :func:`reconcile_vaults` did, for the user to be told."""

    def __init__(self):
        self.added = []          # names: came from the server to this device
        self.uploaded = []       # names: made here, now on the server too
        self.gone = []           # names: not on the server (any more), kept here
        self.removed = []        # names: someone else's, no longer ours, deleted here
        self.renamed = []        # (old, new): renamed on another device
        self.rekeyed = []        # names: the vault got a new key
        self.roles = []          # (name, role): what this account may do changed
        self.server_too_old = False
        self.failed = []         # (vault id, name, why): left alone this time

    def __bool__(self):
        return bool(self.added or self.uploaded or self.gone or self.removed
                    or self.renamed
                    or self.rekeyed or self.roles or self.server_too_old
                    or self.failed)


def ends_sync(error) -> bool:
    """
    Whether an error met at one vault ends the whole sync. A server that
    cannot be reached or refuses the login does: the other vaults would fail
    too. So does anything that is no SyncError. All else is about that one
    vault, and the others are still synced (SEC-64).
    """
    return not isinstance(error, SyncError) \
        or isinstance(error, (ServerUnreachable, LoginFailed, LoginForgotten))


def not_synced(name: str, why: str) -> str:
    """The line that tells the user a vault was left out, and why."""
    vault = f"“{name}”" if name else "A new vault on the server"
    return f"{vault} was not synced: {why}"


def reconcile_vaults(account: accounts.Account, server: AccountServer,
                     keep_going: bool = False) -> VaultChanges:
    """
    Make the list of vaults the same on this device and on the server.
    ``server`` is logged in. Vault *contents* are not touched here; the
    caller syncs each vault afterwards.

    - A vault the server has and this device does not is added here (its
      entries arrive with its first sync).
    - A vault made here goes onto the server.
    - A vault of this account's (it is or ever was an owner) that was on the
      server and is no longer there was deleted from another device, or the
      server lost or hides it. It is **kept** on this one, marked, and left
      out of the sync: deleting someone's entries is their decision, not a
      sync's. So is one the server does not take because it has another
      vault with that id.
    - Someone else's vault (this account was only ever an editor or reader)
      that is no longer there: this account was removed from it, or its owner
      deleted it. It is **deleted** on this device too (owner, 2026-11-28).
    - A name changed here is told to the server; one changed elsewhere is
      taken over.

    A server older than 2.0.0-alpha.2 keeps only the personal vault; the
    others then simply stay on this device.

    With ``keep_going`` a vault that fails (:func:`ends_sync` says no) is
    put in ``changes.failed`` and the rest go on. The caller must then leave
    that vault alone for the whole sync: its key may not be one to trust.
    Without it the first failure is raised.
    """
    changes = VaultChanges()
    extra_here = [v for v in account.vault_ids() if v != account.personal_id]
    me = server.me()
    listed, bad_ids = _vaults_listed(account, me)
    if not server.has_vaults() or not server.has_signed_keys():
        changes.server_too_old = bool(extra_here)
        return changes
    if server.has_sharing() and not me.get("signing_key"):
        # An account made before changes were signed: the server learns its
        # signing key now, once, so other members can check its lines.
        server.put_signing_key(account.signing_key)
    # Whether this device knew its own PQ keys to be on the server BEFORE
    # this sync (check_key): an account whose keys are published only now
    # (the first 5.0 sync of an older account, a direct jump) has own keys
    # without key_sig_pq until the back-fill below signs them.
    own_pq_known = account.pq_keys_seen
    publish_pq_keys(account, server, me)
    if server.has_recovery() and not me.get("can_recover"):
        # Likewise what lets the server recover the account with its phrase.
        server.put_recovery_proof(account_crypto.recovery_proof(account.keyset))
    # A new phrase may have been made on another device: this one takes the
    # copy that goes with it.
    account.take_recovery(me.get("recovery"), me.get("recovery_sig"))
    for _ in range(bad_ids):
        changes.failed.append(("", "", "the server gives it an id that is "
                                       "not a vault's"))

    def one_vault(step, vault_id):
        """Run one vault's step; note its failure, or raise it."""
        try:
            step(account, server, changes, vault_id, listed.get(vault_id),
                 own_pq_known)
        except SyncError as e:
            if not keep_going or ends_sync(e):
                raise
            name = account.vault_file(vault_id).name \
                if vault_id in account.vault_ids() else ""
            changes.failed.append((vault_id, name, str(e)))

    for vault_id in extra_here:
        one_vault(_reconcile_here, vault_id)
    for vault_id in listed:
        if vault_id not in extra_here:
            one_vault(_reconcile_new, vault_id)
    return changes


def _vaults_listed(account, me: dict) -> tuple:
    """
    The further vaults in a /v2/me reply, by id, and how many were left out
    for an id that is not written as one. An id names files on this device
    and is compared as text, so "AB..." must never pass for "ab...": with it
    a server could have the personal vault's files deleted.
    """
    listed, bad = {}, 0
    for there in me.get("vaults") or []:
        vault_id = there.get("id") if isinstance(there, dict) else None
        if not accounts.valid_vault_id(vault_id):
            bad += 1
        elif vault_id != account.personal_id \
                and there.get("kind") != "personal":
            listed[vault_id] = there
    return listed, bad


def _is_key_held(account, file, wrapped_key) -> bool:
    """Is this wrapped key the very vault key this device holds?"""
    try:
        return account_crypto.unwrap_key(account.keyset, str(wrapped_key or ""),
                                         file.id, account.username) == file._key
    except (CryptoError, ValueError):
        return False


def _old_key_offered(name: str) -> KeyNotTrusted:
    # An older key can only come back from a server that lies (or a restored
    # backup): the people removed since could read again.
    return KeyNotTrusted(
        f"The server offers an older key for the vault “{name}” than this PC "
        "has seen. Nothing was changed, and nothing of this vault was sent.")


def _reconcile_here(account, server, changes, vault_id, there, own_pq_known):
    """reconcile_vaults for one vault this device has; ``there`` is how the
    server lists it, or None."""
    record = account.vault_record(vault_id)
    file = account.vault_file(vault_id)
    if there is None:
        if record.get("on_server") and not account.was_owner(vault_id):
            # Someone else's vault, no longer listed for this account:
            # it was removed from it, or an owner deleted the vault. Its
            # copy goes from this device too (owner, 2026-11-28). The copy
            # of whoever ever owned it is kept below, whatever role the
            # server says they have now, so that no server can take a vault
            # from the person whose it is.
            account.delete_vault(vault_id)
            changes.removed.append(file.name)
            return
        if record.get("on_server"):
            if not record.get("gone_from_server"):
                _keep_here(account, vault_id)
                changes.gone.append(file.name)
            return
        record = _own_wrap_for_server(account, server, vault_id, record)
        try:
            server.create_vault(
                vault_id, file.sealed_name(), record["wrapped_key"],
                sign_key(account, vault_id, file.generation,
                         account.username, record["wrapped_key"]),
                sign_key_pq(account, server, vault_id, file.generation,
                            account.username, record["wrapped_key"]))
        except Conflict409:
            # The server has a vault with this id. Another device of this
            # account may have put it there a moment ago: then it is listed
            # by now, and this goes on as with any vault on both sides.
            there = _vaults_listed(account, server.me())[0].get(vault_id)
            if there is None:
                # Not for this account: a member who moved to this server
                # first put it there as theirs, or this account was removed
                # from it. Only the server says so, so the copy here is kept
                # and the user told; it does not stop the sync.
                _keep_here(account, vault_id, id_taken=True)
                changes.gone.append(file.name)
                return
        else:
            account.mark_vault(
                vault_id, on_server=True, gone_from_server=False,
                key_signer=account.username,
                wrap_kinds={account.username: account_crypto.wrap_kind(
                    record["wrapped_key"])})
            changes.uploaded.append(file.name)
            return
    if not record.get("on_server") or record.get("gone_from_server"):
        account.mark_vault(vault_id, on_server=True, gone_from_server=False,
                           id_taken=False)
    generation = int(there.get("key_generation", 0) or 0)
    held = int(record.get("key_generation", 0) or 0)
    same_key = _is_key_held(account, file, there.get("wrapped_key"))
    if generation < held and not same_key:
        raise _old_key_offered(file.name)
    if generation != held:
        # The key was changed (someone was removed). Before anything
        # else: is it a key an owner made? Then the name and the entries
        # are under it now. (A lower generation with the key held here: the
        # vault was deleted and put on the server again, which starts at 0.)
        signer = check_key(account, server, there, file.name,
                           held_from=record.get("key_signer") or "",
                           own_pq_known=own_pq_known)
        try:
            account.rekey_vault(vault_id, there.get("wrapped_key", ""),
                                generation)
        except accounts.OldKey:
            raise _old_key_offered(file.name) from None
        except (CryptoError, ValueError) as e:
            raise SyncError(f"The new key of “{file.name}” cannot be "
                            f"opened by this account ({e}). Nothing was "
                            "changed.") from e
        account.mark_vault(vault_id, key_signer=signer)
        if not same_key:
            changes.rekeyed.append(file.name)
        file = account.vault_file(vault_id)
    elif same_key and there.get("wrapped_key", "") != \
            record.get("wrapped_key", ""):
        # The same key, wrapped again (another device put the vault on this
        # server, or another member shared it): nothing changes with it.
        account.mark_vault(vault_id, wrapped_key=there["wrapped_key"])
    elif there.get("wrapped_key", "") != record.get("wrapped_key", ""):
        # The same generation with another key: nothing honest does that.
        raise KeyNotTrusted(
            f"The server's key for the vault “{file.name}” is not the "
            "one this PC holds, though the vault's key was not changed. "
            "Nothing was changed, and nothing of this vault was sent.")
    elif not there.get("key_sig"):
        # A vault from before keys were signed: this device vouches for
        # the key it already holds, so the account's other devices take it.
        try:
            server.put_key_sig(vault_id, sign_key(
                account, vault_id, held, account.username,
                record["wrapped_key"]), sign_key_pq(
                account, server, vault_id, held, account.username,
                record["wrapped_key"]))
        except SyncError:
            pass                    # signed meanwhile: nothing to add
        if not record.get("key_signer"):
            account.mark_vault(vault_id, key_signer=account.username)
    # A key this account signed before it had PQ keys gets its ML-DSA
    # signature now (every sync; one without key_sig gets none).
    backfill_key_sig_pq(account, server, vault_id, there)
    role = there.get("role") if there.get("role") in accounts.ROLES \
        else accounts.ROLE_OWNER
    if role != account.vault_role(vault_id):
        account.mark_vault(vault_id, role=role)
        if role != accounts.ROLE_OWNER and record.get("check_members"):
            account.mark_vault(vault_id, check_members=False)
        changes.roles.append((file.name, role))
    count = int(there.get("members", 1) or 1)
    if count != int(record.get("members", 1) or 1):
        account.mark_vault(vault_id, members=count)
    if account.confirmed_members(vault_id):
        # Whoever left is asked about again should they come back.
        account.keep_confirmed(vault_id, _member_names(
            server.members_once(vault_id)) if count > 1 else ())
    if record.get("rename_pending") and role != accounts.ROLE_OWNER:
        account.mark_vault(vault_id, rename_pending=False)   # not theirs to name
        record = account.vault_record(vault_id)
    if record.get("rename_pending"):
        server.rename_vault(vault_id, file.sealed_name())
        account.mark_vault(vault_id, rename_pending=False)
        return
    try:
        name = accounts.clean_vault_name(file.open_name(there.get("name", "")))
    except (CryptoError, ValueError):
        return                          # an unreadable name changes nothing
    if name != file.name:
        try:
            account.rename_vault(vault_id, name, pending=False)
            changes.renamed.append((file.name, name))
        except ValueError:
            pass                    # taken here: keep this device's name


def _keep_here(account, vault_id: str, id_taken: bool = False) -> None:
    """
    This account's vault is not on its server: it stays on this device, out
    of the sync, until the user deletes it or puts it (back) on the server.
    It is theirs now, whatever role the server gave last: ``role`` also
    makes SecretSpace 5.3 keep it. ``id_taken``: the server has another
    vault with its id (see :func:`put_vault_back`).
    """
    account.mark_vault(vault_id, on_server=True, gone_from_server=True,
                       id_taken=id_taken, role=accounts.ROLE_OWNER,
                       confirmed_members={}, check_members=False)


def _reconcile_new(account, server, changes, vault_id, there, own_pq_known):
    """reconcile_vaults for one vault only the server has."""
    signer = check_key(account, server, there, "(new on the server)",
                       own_pq_known=own_pq_known)
    try:
        file = account.adopt_vault(vault_id, there.get("wrapped_key", ""),
                                   there.get("name", ""),
                                   there.get("role", accounts.ROLE_OWNER),
                                   there.get("key_generation", 0),
                                   there.get("members", 1))
    except accounts.OldKey:
        raise _old_key_offered("(new on the server)") from None
    except (CryptoError, ValueError) as e:
        raise SyncError(f"The server lists a vault this account cannot "
                        f"open ({e}). Nothing was changed.") from e
    account.mark_vault(vault_id, key_signer=signer)
    backfill_key_sig_pq(account, server, vault_id, there)
    changes.added.append(file.name)


def check_membership(account: accounts.Account) -> list:
    """
    Right after every unlock, whatever "Sync when I unlock" says (owner,
    2026-11-30): is this account still a member of each shared vault? A
    vault of someone else's (this account was never its owner) that the
    server no longer lists for it -- it was removed, or the owner deleted
    the vault -- is deleted here, as the next sync would. Nothing else is
    changed and nothing is sent: entries, names and keys wait for a sync.

    Returns the names of the vaults deleted. A server that cannot be
    reached raises (the caller says nothing: the vaults stay as they were
    until the server answers).
    """
    server = logged_in(account)
    try:
        if not server.has_vaults() or not server.has_signed_keys():
            return []
        listed = _vaults_listed(account, server.me())[0]
    finally:
        server.logout()
    removed = []
    for vault_id in account.vault_ids():
        if vault_id == account.personal_id or vault_id in listed:
            continue
        if not account.vault_record(vault_id).get("on_server") \
                or account.was_owner(vault_id):
            continue                # made here, or an owner's: the sync decides
        name = account.vault_file(vault_id).name
        account.delete_vault(vault_id)
        removed.append(name)
    return removed


def syncable_vaults(account: accounts.Account, server: AccountServer) -> list:
    """Ids of the vaults a sync covers: the personal one, and every other
    that is on the server."""
    if not server.has_vaults() or not server.has_signed_keys():
        return [account.personal_id]
    return [v for v in account.vault_ids()
            if v == account.personal_id or (
                account.vault_record(v).get("on_server")
                and not account.vault_record(v).get("gone_from_server"))]


# ---------------------------------------------------------------------------
# What is only on this device
# ---------------------------------------------------------------------------
#: Unsynced.why: changes of this device's own; a vault that never was on the
#: server; one that is not there any more; one whose files do not tell; one
#: changed here before this account could only read it.
CHANGED, NOT_THERE, GONE, UNKNOWN = "changed", "not there", "gone", "unknown"
READ_ONLY = "read only"


class Unsynced:
    """A vault that holds something the account's server does not have."""

    def __init__(self, vault_id: str, name: str, why: str, entries=None):
        self.vault_id = vault_id
        self.name = name
        self.why = why
        #: How many entries differ, or None: not known, or none of them (a
        #: new name for the vault, a line of its log).
        self.entries = entries

    @property
    def for_sync(self) -> bool:
        """Can a sync do something about it? Not for a vault that is gone
        from the server: what happens to that one is the user's decision.
        Nor for one that became read-only: the server takes nothing for it."""
        return self.why not in (GONE, READ_ONLY)

    def __repr__(self):
        return f"<Unsynced {self.name!r} {self.why} {self.entries}>"


def _own_changes(local: dict, base: dict):
    """How many entries of ``local`` the server does not have like this, if
    it holds ``base``; None when it is in step."""
    result = merge_vaults(base, local, base)
    if result.needs_push:
        here, there = ({e["id"]: e for e in data["accounts"]}
                       for data in (local, base))
        return sum(1 for i in {*here, *there}
                   if i not in here or i not in there
                   or not same(here[i], there[i])
                   or vault.history_signature(here[i])
                   != vault.history_signature(there[i]))
    here = changelog.merge(changelog.lines_of(local), changelog.lines_of(base))
    if {l["id"] for l in here} != {l["id"] for l in changelog.lines_of(base)}:
        return 0
    return None


def unsynced(account: accounts.Account) -> list:
    """
    The vaults with something on this device that its server does not have, as
    :class:`Unsynced`. Decided by comparing each vault with the state last
    agreed with the server (its base), never by a flag that could be lost.
    What cannot be read or compared counts as unsynced: this also decides
    what a log out would lose. Asks no server.
    """
    if not account.server:
        return []
    found = []
    for vault_id in account.vault_ids():
        personal = vault_id == account.personal_id
        name = accounts.PERSONAL_NAME if personal else \
            str(account.vault_record(vault_id).get("name", ""))
        try:
            one = _unsynced_vault(account, vault_id, name)
        except Exception:               # noqa: BLE001 - whatever it is
            one = Unsynced(vault_id, name, UNKNOWN)
        if one is not None:
            found.append(one)
    return found


def _unsynced_vault(account, vault_id, name):
    with account.lock:
        record = account.vault_record(vault_id)
        file = account.vault_file(vault_id)
        there = file.personal or bool(record.get("on_server"))
        gone = bool(record.get("gone_from_server"))
        if there and not gone and \
                account.vault_role(vault_id) == accounts.ROLE_READER:
            # Only what was changed here before it became read-only.
            base = file.load_base() if file.has_file else None
            own = None if base is None else \
                _own_changes(file.decrypt(file.stored()), base)
            return None if own is None else \
                Unsynced(vault_id, name, READ_ONLY, own or None)
        if not file.has_file:
            if there and not gone and not file.personal \
                    and file.load_base() is None:
                return None             # listed, and not fetched yet
            return Unsynced(vault_id, name, UNKNOWN)
        # The file itself: load() would take its .bak for a damaged one, and
        # what only the damaged one held would go unmentioned.
        local, base = file.decrypt(file.stored()), file.load_base()
    count = len(local["accounts"])
    if gone:
        return Unsynced(vault_id, name, GONE, count)
    if not there:
        return Unsynced(vault_id, name, NOT_THERE, count)
    origin = vault.base_origin(base) or {}
    if base is None or not sync_client.same_server(
            origin.get("url") or "", account.server["url"]):
        # Never agreed with this server, as far as this device knows.
        return Unsynced(vault_id, name, CHANGED, count)
    changed = _own_changes(local, base)
    if changed is not None:
        return Unsynced(vault_id, name, CHANGED, changed or None)
    if record.get("rename_pending"):
        return Unsynced(vault_id, name, CHANGED)
    return None


def log_out(account: accounts.Account, anyway: bool = False) -> list:
    """
    Remove an account that is on a server from this device; the server keeps
    it. Compared and removed in one go, so nothing can be saved in between.
    With something that is only here nothing is removed and it is returned
    (:func:`unsynced`), unless ``anyway``: the user saw it and said so.
    Returns [] once the account is gone from this device.
    """
    if not account.server:
        raise ValueError("This account is only on this device.")
    with account.lock:
        left = [] if anyway else unsynced(account)
        if left:
            return left
        account.close()             # a sync still running writes no more
        try:
            accounts.delete_account(account.username)
        except BaseException:
            account.closed = False
            raise
    return []


def delete_vault(account: accounts.Account, vault_id: str) -> None:
    """
    Delete a vault for good. On a server it is deleted there first: if the
    server cannot be reached nothing is deleted anywhere, so a vault never
    comes back from the server after being deleted here.
    """
    record = account.vault_record(vault_id)
    if account.server and record.get("on_server") \
            and not record.get("gone_from_server"):
        server = logged_in(account)
        try:
            if account.vault_role(vault_id) == accounts.ROLE_OWNER:
                server.delete_vault(vault_id)
            else:
                # Someone else's vault: this account leaves it. The vault
                # stays for the others.
                server.leave_vault(vault_id, account.username)
        finally:
            server.logout()
    account.delete_vault(vault_id)


def put_vault_back(account: accounts.Account, vault_id: str) -> str:
    """A vault that is not on the server and was kept here goes onto it
    (again) with the next sync (the user's choice, in the Vaults window).
    Returns its id, a new one when the server has another vault under the
    old one."""
    if account.vault_record(vault_id).get("id_taken"):
        return account.renew_vault(vault_id).hex
    # It goes back as this account's own vault, with a first key generation.
    account.mark_vault(vault_id, on_server=False, gone_from_server=False,
                       role=accounts.ROLE_OWNER, key_generation=0, members=1,
                       key_signer=account.username, confirmed_members={},
                       check_members=False)
    try:
        os.remove(account.vault_file(vault_id).base_path)   # agreed with a vault that is gone
    except OSError:
        pass
    return vault_id


# ---------------------------------------------------------------------------
# Sharing a vault (phase 4)
# ---------------------------------------------------------------------------
def _same_name(asked: str, reply: dict) -> str:
    """The name in a server's reply, as the server spells it. It must be the
    one asked for, in any letter case (as the server compares names)."""
    name = str(reply.get("username") or asked)
    if name.lower() != asked.lower():
        raise SyncError(f"The server was asked for “{asked}” and answered "
                        f"about “{name[:64]}”. Nothing was changed. Do not "
                        "trust this server with shared vaults.")
    return name


def lookup_contact(account: accounts.Account, server: AccountServer,
                   username: str) -> dict:
    """
    Another account's keys from the server, set against what this device
    has seen for it before. The reply must be about the name asked for:
    a server that answers "bob" with "bob2" and her keys would otherwise get
    past the keys remembered for bob. Returns {"username" (as the server
    spells it),
    "public_key", "signing_key" (bytes), "fingerprint", "status": "new" |
    "known" | "changed", "verified": the user compared this fingerprint}.
    Nothing is remembered here; :func:`trust_contact` does that.
    """
    reply = server.public_keys(username)
    name = _same_name(username, reply)
    try:
        public = base64.b64decode(reply["public_key"], validate=True)
        signing = base64.b64decode(reply.get("signing_key") or "", validate=True)
    except (KeyError, ValueError, TypeError):
        raise SyncError("The server sent keys this version cannot use.") from None
    if len(public) != 32:
        raise SyncError("The server sent keys this version cannot use.")
    if len(signing) != 32:
        raise SyncError(f"“{name}” has not used a SecretSpace version that can "
                        "share vaults yet. Ask them to update and sync once.")
    if name.lower() == account.username.lower():
        raise SyncError("That is your own account.")
    # Post-quantum keys (DESIGN-PQC.md §3): taken only when both signatures
    # hold -- Ed25519 by the signing key above, ML-DSA by the new key itself.
    # A bad signature means no PQ keys, never trusted ones.
    mlkem = mldsa = None
    pq_warning = ""
    if any(reply.get(k) for k in ("mlkem_public", "mldsa_public", "pq_sig",
                                  "pq_sig_mldsa")):
        try:
            mlkem, mldsa = account_crypto.verify_pq_keys(signing, name, reply)
        except CryptoError:
            pq_warning = (f"The server's post-quantum keys for “{name}” do not "
                          "check out; they were ignored.")
    seen = account.contact(username)
    status, verified = "new", False
    if seen is not None:
        same = seen["public_key"] == public and seen["signing_key"] == signing
        # PQ keys are set once: different ones, or none where there were
        # some, is a change like the other keys. (Some where there were none
        # is the account turning post-quantum on.)
        if seen.get("mlkem_public") and (seen["mlkem_public"] != mlkem
                                         or seen.get("mldsa_public") != mldsa):
            same = False
        status = "known" if same else "changed"
        verified = same and seen["verified"]
    return {"username": name, "public_key": public, "signing_key": signing,
            # Version 2 (5.0) over the PQ keys too when they checked out;
            # an account without them still has the first one.
            "fingerprint": account_crypto.account_fingerprint(public, signing,
                                                              mlkem, mldsa),
            "fingerprint_v2": bool(mlkem and mldsa),
            "status": status, "verified": verified,
            "mlkem_public": mlkem, "mldsa_public": mldsa,
            "pq_warning": pq_warning}


def trust_contact(account: accounts.Account, keys: dict, verified: bool) -> None:
    """Remember ``keys`` (from :func:`lookup_contact`) for that account;
    ``verified`` when the user compared the fingerprint with its owner."""
    account.remember_contact(keys["username"], keys["public_key"],
                             keys["signing_key"], verified,
                             keys.get("mlkem_public"), keys.get("mldsa_public"))


def note_pq_keys(account: accounts.Account, keys: dict) -> None:
    """A known contact who has since published checked PQ keys: remember
    them, keeping whether the fingerprint was compared."""
    seen = account.contact(keys["username"])
    if keys["status"] == "known" and keys.get("mlkem_public") and seen \
            and not seen.get("mlkem_public"):
        trust_contact(account, keys, seen["verified"])


# ---------------------------------------------------------------------------
# Who may get a vault's key
# ---------------------------------------------------------------------------
# The server keeps the list of a vault's members, so it can add anybody to
# it. A new key therefore goes only to the members this user gave access to
# or confirmed FOR THAT VAULT on this device (accounts.confirmed_members),
# with the keys seen then. Being a known contact, or a member of another
# vault, is not enough, and nothing the server says about a member (role,
# wrap, format) changes that.
def _member_names(listing: dict) -> list:
    """The names in a /members reply."""
    return [str(m.get("username") or "") for m in listing.get("members") or []
            if isinstance(m, dict) and m.get("username")]


def is_confirmed(account: accounts.Account, vault_id: str, keys: dict) -> bool:
    """May the account behind ``keys`` (:func:`lookup_contact`) get this
    vault's key: confirmed for it, and still with the keys seen then?"""
    return keys["status"] == "known" and account.member_confirmed(
        vault_id, keys["username"])


def confirm_member(account: accounts.Account, vault_id: str, keys: dict) -> None:
    """The user compared the fingerprint of ``keys`` and says this person
    belongs in this vault."""
    if not (keys.get("mlkem_public") and keys.get("mldsa_public")):
        raise SyncError(NO_PQ_KEYS.format(name=keys["username"]))
    trust_contact(account, keys, True)
    account.confirm_member(vault_id, keys["username"], keys["fingerprint"])


def members_to_check(account: accounts.Account, server: AccountServer,
                     vault_id: str) -> list:
    """
    Every other member of a vault, for "Check the members of this vault":
    {"username", "role", "keys" (lookup_contact, or None), "problem" (why
    there are none), "confirmed"}.
    """
    listing = server.members(vault_id)
    found = []
    for member in listing.get("members") or []:
        name = str(member.get("username") or "")
        if not name or name == account.username:
            continue
        keys, problem = None, ""
        try:
            keys = lookup_contact(account, server, name)
            if not (keys.get("mlkem_public") and keys.get("mldsa_public")):
                keys, problem = None, NO_PQ_KEYS.format(name=name)
        except SyncError as e:
            if ends_sync(e):
                raise
            problem = str(e)
        found.append({"username": name, "role": str(member.get("role") or ""),
                      "keys": keys, "problem": problem,
                      "confirmed": keys is not None
                      and is_confirmed(account, vault_id, keys)})
    return found


# ---------------------------------------------------------------------------
# Post-quantum protection (DESIGN-PQC.md; owner decisions D1, D2)
# ---------------------------------------------------------------------------
def publish_pq_keys(account: accounts.Account, server: AccountServer,
                    me: dict = None) -> bool:
    """
    The account's PQ keys onto its server, once: at the first sync of an
    account that has none there (5.0: always, no switch). Notes whether the
    server holds THIS account's PQ keys (account.pq_published). Returns that.
    """
    if not server.has_pq() or not account_crypto.pq_available():
        return False
    me = me if me is not None else server.me()
    ours = account_crypto.mlkem_public_of(account.keyset)
    there = str(me.get("mlkem_public") or "")
    if there:
        # Set before (by this or another device of the account).
        account.set_pq_published(there == account_crypto._b64(ours))
        return account.pq_published
    try:
        server.put_pq_keys(account_crypto.sign_pq_keys(account.keyset,
                                                       account.username))
    except Conflict409:
        # Another device of the account was first: they are the same keys.
        there = str(server.me().get("mlkem_public") or "")
        account.set_pq_published(there == account_crypto._b64(ours))
        return account.pq_published
    account.set_pq_published(True)
    return True


def _wrap(account: accounts.Account, server: AccountServer, key: bytes,
          vault_id: bytes, fmt, name: str, keys: dict = None) -> str:
    """
    ``key`` wrapped for ``name``: from 5.0 always the hybrid wrap
    (DESIGN-PQC.md §14 item 2), which exists only in the current format.
    A member without checked PQ keys gets nothing (SyncError), never a
    classic wrap.
    """
    if fmt is not account_crypto.NOW:
        raise SyncError("This vault is still in the format of SecretSpace 3. "
                        "It moves to the current one by itself at a sync once "
                        "every member has updated; try again after that.")
    if not account_crypto.pq_available():
        raise SyncError("This SecretSpace has no post-quantum cryptography "
                        "(it needs cryptography 49 or newer).")
    if name == account.username:
        return account.wrap_for_self(key, vault_id, True, fmt)
    if not (keys and keys.get("mlkem_public") and keys.get("mldsa_public")):
        raise SyncError(NO_PQ_KEYS.format(name=name))
    return account_crypto.wrap_key_pq(keys["public_key"], keys["mlkem_public"],
                                      key, vault_id, name)


def _own_wrap_for_server(account: accounts.Account, server: AccountServer,
                         vault_id: str, record: dict) -> dict:
    """A vault made here, about to go onto the server for the first time:
    its key wrapped as a 5.0 server takes it (hybrid). The key has never
    left this device, so wrapping it again is safe."""
    file = account.vault_file(vault_id)
    wanted = file.fmt is account_crypto.NOW and account.pq_ready
    if (account_crypto.wrap_kind(record["wrapped_key"]) == "pq") == wanted:
        return record
    account.mark_vault(vault_id, wrapped_key=account.wrap_for_self(
        file._key, file.id, wanted, file.fmt))
    return account.vault_record(vault_id)


def _note_wrap_kinds(account: accounts.Account, vault_id: str, kinds: dict,
                     replace: bool = False) -> None:
    known = {} if replace else dict(account.vault_record(vault_id)
                                    .get("wrap_kinds") or {})
    known.update(kinds)
    account.mark_vault(vault_id, wrap_kinds=known)


def wrap_kind_of(account: accounts.Account, vault_id: str, member: str,
                 listed: dict = None) -> str:
    """"pq", "classic", or "" when not known. A server with pq1 says it for
    every member in /members ("wrap", from the stored wrapped key's length);
    an older one does not, and then only what this account holds itself
    and what this device wrapped are known."""
    if listed is not None and "wrap" in listed:
        found = str(listed.get("wrap") or "")
        return found if found in ("pq", "classic") else ""
    record = account.vault_record(vault_id)
    if member == account.username and record.get("wrapped_key"):
        return account_crypto.wrap_kind(record["wrapped_key"])
    return str((record.get("wrap_kinds") or {}).get(member) or "")


#: What :func:`upgrade_state` says about a vault: a new key by itself is not
#: needed, or not possible yet; the user has to check the members first; now.
UPGRADE_NO, UPGRADE_CHECK, UPGRADE_NOW = "no", "check", "now"


def upgrade_state(account: accounts.Account, server: AccountServer,
                  vault_id: str) -> str:
    """
    Owner decision U (DESIGN-PQC.md §14 item 5): does this vault get a new,
    post-quantum key at this sync? It is one this account owns (not the
    personal one, whose key lives in the keyset), on the server, still in
    the format of SecretSpace 3 or with copies that are not all "pq" as the
    server lists them ("wrap"), and every member -- this account included --
    has checked PQ keys and an account in the current format.

    Nobody is asked about a key change that happens by itself, so it needs
    every other member to be confirmed for this vault on this device
    (:func:`is_confirmed`), or it does not happen: UPGRADE_CHECK.
    """
    record = account.vault_record(vault_id)
    if vault_id == account.personal_id \
            or account.vault_role(vault_id) != accounts.ROLE_OWNER \
            or not record.get("on_server") or record.get("gone_from_server") \
            or not account.pq_ready:
        return UPGRADE_NO
    listing = server.members_once(vault_id)
    listed = list(listing.get("members") or [])
    if not listed or not members_converted(listing):
        return UPGRADE_NO
    if account.vault_format(vault_id) is account_crypto.NOW and all(
            wrap_kind_of(account, vault_id, str(m.get("username") or ""), m)
            == "pq" for m in listed):
        return UPGRADE_NO
    state = UPGRADE_NOW
    for name in _member_names(listing):
        if name == account.username:
            continue
        try:
            keys = lookup_contact(account, server, name)
        except SyncError:
            return UPGRADE_NO
        if not keys.get("mlkem_public"):
            return UPGRADE_NO
        if not is_confirmed(account, vault_id, keys):
            state = UPGRADE_CHECK
    return state


def pq_upgrade_due(account: accounts.Account, server: AccountServer,
                   vault_id: str) -> bool:
    return upgrade_state(account, server, vault_id) == UPGRADE_NOW


def _new_key_by_itself(account: accounts.Account, server: AccountServer,
                       vault_id: str) -> bool:
    """:func:`upgrade_state`, and the mark "Check the members of this
    vault" on the vault while that is what it waits for."""
    state = upgrade_state(account, server, vault_id)
    waits = state == UPGRADE_CHECK
    if bool(account.vault_record(vault_id).get("check_members")) != waits:
        account.mark_vault(vault_id, check_members=waits)
    return state == UPGRADE_NOW


def upgrade_vaults(account: accounts.Account, server: AccountServer,
                   local_vaults: dict) -> dict:
    """
    Owner decision U: at sync, every vault this account owns whose key is
    not yet post-quantum for every member gets a new one by itself, once
    every member has PQ keys -- the existing rotate (:func:`change_key`,
    nobody removed), which writes only hybrid wraps. At most once per vault
    per sync: the caller runs this once, after the vaults are synced.

    ``local_vaults`` maps vault id to its data here (None: as it is saved).
    Returns {vault id: its
    data afterwards} for the vaults upgraded. A vault that cannot be
    upgraded yet (a member without PQ keys, a sync decision pending, a key
    changed on another device meanwhile) is left for a later sync; nothing
    here is an error the user must act on. One with a member who is not
    confirmed here is marked for the user (``check_members``).
    """
    done = {}
    for vault_id in account.vault_ids():
        if vault_id == account.personal_id or vault_id not in local_vaults:
            continue
        try:
            if not _new_key_by_itself(account, server, vault_id):
                continue
            done[vault_id] = change_key(account, server, vault_id,
                                        local_vaults[vault_id])
        except (SyncError, CryptoError):
            continue
    return done


def share_vault(account: accounts.Account, server: AccountServer, vault_id: str,
                keys: dict, role: str) -> dict:
    """
    Give the account behind ``keys`` (looked up, and its fingerprint
    confirmed by the user) the vault's key, wrapped so that only it can open
    it. The server stores the wrapped copy; it never holds the key itself.
    """
    if account.vault_role(vault_id) != accounts.ROLE_OWNER:
        raise SyncError("Only an owner of this vault can share it.")
    file = account.vault_file(vault_id)
    if file.personal:
        raise SyncError("The personal vault cannot be shared; make another "
                        "vault for that.")
    if not (keys.get("mlkem_public") and keys.get("mldsa_public")):
        # 5.0 shares only post-quantum (DESIGN-PQC.md §14 item 7).
        raise SyncError(NO_PQ_KEYS.format(name=keys["username"]))
    wrapped = _wrap(account, server, file._key, file.id, file.fmt,
                    keys["username"], keys)
    done = server.put_member(vault_id, keys["username"], role, wrapped,
                             sign_key(account, vault_id, file.generation,
                                      keys["username"], wrapped),
                             sign_key_pq(account, server, vault_id,
                                         file.generation, keys["username"],
                                         wrapped))
    confirm_member(account, vault_id, keys)
    _note_wrap_kinds(account, vault_id, {
        keys["username"]: account_crypto.wrap_kind(wrapped)})
    account.mark_vault(vault_id, members=len(server.members(vault_id)
                                             .get("members") or [1]))
    return done


def list_members(account: accounts.Account, server: AccountServer,
                 vault_id: str) -> list:
    """The vault's members as the server lists them, each with "me",
    "verified" (this device has compared their fingerprint) and "confirmed"
    (they may get this vault's next key: accounts.confirmed_members)."""
    found = []
    for member in server.members(vault_id).get("members") or []:
        name = member.get("username", "")
        seen = account.contact(name)
        found.append({"username": name, "role": member.get("role", ""),
                      "added_by": member.get("added_by", ""),
                      "added_at": member.get("added_at", ""),
                      "me": name == account.username,
                      "verified": bool(seen and seen["verified"]),
                      "confirmed": account.member_confirmed(vault_id, name),
                      # "pq", "classic" or "" (not known)
                      "wrap": wrap_kind_of(account, vault_id, name, member)})
    account.mark_vault(vault_id, members=max(1, len(found)))
    account.keep_confirmed(vault_id, [m["username"] for m in found])
    return found


def change_key(account: accounts.Account, server: AccountServer, vault_id: str,
               local_vault: dict = None, remove=()) -> dict:
    """
    Give a vault a new key, removing ``remove`` (usernames) in the same
    step -- what "Remove" does, so that a removed member can open nothing
    written afterwards. (What they already saw they may have copied; no
    password manager can undo that.)

    The vault is synced first, so the copy that goes under the new key is
    the one everybody agrees on; a sync that needs the user's decision stops
    this with nothing changed. Returns the vault's data as the server now has
    it; the file here also holds what was saved meanwhile (AccountSync).
    ``local_vault`` None: the vault as it is saved on this device.

    The new key goes only to members confirmed for this vault on this device
    (:func:`is_confirmed`); with anyone else staying it is not made at all:
    MembersNotConfirmed, or KeyChanged for keys other than the ones seen.
    """
    if account.vault_role(vault_id) != accounts.ROLE_OWNER:
        raise SyncError("Only an owner of this vault can do that.")
    sync = AccountSync(account, server, vault_id)
    result = sync.prepare(local_vault)
    if result.conflicts:
        raise SyncError("This vault has changes here and on the server that "
                        "need your decision. Press Sync first, then try again.")
    merged = sync.commit(local_vault)
    if vault.too_new(merged):
        raise SyncError("This vault was changed by a newer SecretSpace. "
                        "Update SecretSpace, then try again.")
    file = sync.file
    listing = server.members(vault_id)
    if int(listing.get("key_generation", 0) or 0) != file.generation:
        raise SyncError("This vault's key was changed on another device. "
                        "Press Sync first, then try again.")
    names = _member_names(listing)
    if account.username not in names or account.username in remove:
        raise SyncError("The server does not list this account as a member "
                        "of the vault. Nothing was changed.")
    missing = [name for name in remove if name not in names]
    if missing:
        raise SyncError("Not a member any more: " + ", ".join(missing) + ".")
    staying = [name for name in names if name not in remove]
    # From 5.0 a new key is written only post-quantum, which exists only in
    # the current format: every member who stays must have converted their
    # account (an app that has not cannot be on a 5.0 server anyway).
    if not members_converted(listing, staying):
        raise SyncError("A member of this vault has not updated SecretSpace "
                        "yet, so it cannot get a new key now. Nothing was "
                        "changed.")
    fmt = account_crypto.NOW
    found, unconfirmed = {account.username: None}, []
    for name in staying:
        if name == account.username:
            continue
        keys = found[name] = lookup_contact(account, server, name)
        if keys["status"] == "changed":
            raise KeyChanged(
                f"The server now gives different keys for “{name}” than "
                "this PC has seen before. Nothing was changed. Check "
                f"with {name} (Members → Check), or remove them too.")
        if not keys.get("mlkem_public"):
            raise SyncError(NO_PQ_KEYS.format(name=name))
        if not is_confirmed(account, vault_id, keys):
            unconfirmed.append(name)
    if unconfirmed:
        raise MembersNotConfirmed(unconfirmed)
    new_key = account_crypto.new_vault_key()
    generation = file.generation + 1
    # Only hybrid (5.0).
    wrapped = {name: _wrap(account, server, new_key, file.id, fmt, name,
                           found[name]) for name in staying}
    body = {
        "generation": generation, "remove": list(remove),
        "wrapped_keys": wrapped,
        "key_sigs": {name: sign_key(account, vault_id, generation, name, key)
                     for name, key in wrapped.items()},
        "name": account_crypto.seal_vault_name(new_key, file.id, file.name,
                                               fmt),
        "blob": account_crypto.encrypt_vault(new_key, file.id, generation,
                                             vault.validate_vault(dict(merged)),
                                             fmt),
        "revision": sync.revision}
    # Required by a 5.0 server for every member who stays.
    body["key_sigs_pq"] = {
        name: sign_key_pq(account, server, vault_id, generation, name, key)
        for name, key in wrapped.items()}
    view = server.rotate(vault_id, body)
    # The server has it; now this device. (If this is interrupted, the next
    # sync finds the new generation and takes the key from the server.)
    account.rekey_vault(vault_id, wrapped[account.username], generation)
    account.mark_vault(vault_id, key_signer=account.username)
    _note_wrap_kinds(account, vault_id, {
        n: account_crypto.wrap_kind(w) for n, w in wrapped.items()}, replace=True)
    with account.lock:
        account.vault_file(vault_id).save_base(
            merged, sync_client.base_origin_for(
                server.url, int(view.get("revision", sync.revision + 1))))
    account.mark_vault(vault_id, members=len(staying), check_members=False)
    account.keep_confirmed(vault_id, staying)
    return merged


def members_converted(listing: dict, names=None) -> bool:
    """Has every member (or every one of ``names``) of a vault, as the
    server lists them, an account in the current format?"""
    members = [m for m in listing.get("members") or []
               if names is None or m.get("username", "") in names]
    return bool(members) and all(
        account_crypto.format_of(m.get("format")) is account_crypto.NOW
        for m in members)


def convert_vaults(account: accounts.Account, server: AccountServer,
                   local_vaults: dict) -> dict:
    """
    Move every vault this account owns from the format of SecretSpace 3 to
    the current one, where that is possible now: when every member's
    account is converted. It is done by changing the vault's key
    (:func:`change_key` with nobody removed), which writes the key for each
    member, its signature, the name and the vault itself anew in one step.

    ``local_vaults`` maps vault id to its data on this device (None: as it
    is saved). Returns
    {vault id: its data afterwards} for the vaults that were converted. A
    vault that cannot be converted yet -- a member has not updated, or it
    needs a sync decision first -- is left for the next sync; nothing here
    is an error the user must act on. One with a member who is not confirmed
    here is marked for the user, as in :func:`upgrade_vaults`.
    """
    done = {}
    for vault_id in account.vault_ids():
        if vault_id == account.personal_id or vault_id not in local_vaults:
            continue
        record = account.vault_record(vault_id)
        if account.vault_format(vault_id) is account_crypto.NOW \
                or not record.get("on_server") or record.get("gone_from_server") \
                or account.vault_role(vault_id) != accounts.ROLE_OWNER:
            continue
        try:
            if not _new_key_by_itself(account, server, vault_id):
                continue
            done[vault_id] = change_key(account, server, vault_id,
                                        local_vaults[vault_id])
        except (SyncError, CryptoError):
            continue
    return done


# ---------------------------------------------------------------------------
# Signing in from a server
# ---------------------------------------------------------------------------
def sign_in(url: str, ca_file: str, username: str, password: str,
            secret_key_text: str = None, convert: bool = False,
            register_again: bool = False, login_known: bool = False):
    """
    Bring an account from the server onto this device -- a new device, or
    this one after the master password was changed on another.

    An account that no device has converted from SecretSpace 3 yet is
    converted on the server by this sign-in -- which locks out every device
    of it that still runs SecretSpace 3. So that only happens with
    ``convert=True``; without it accounts.NeedsConversion is raised, the
    details having been right and nothing having been changed, for the
    caller to ask the user.

    ``secret_key_text`` comes from the Emergency Kit; it may be left out when
    this device already has the account and keeps its Secret Key. Returns
    (account, vault data or None when the server has no vault yet). A
    device that already had the account keeps its own vault files; the
    caller syncs to merge them.

    An account from before 6.0 hands in its login's public key here, unless
    this device (or the caller: ``login_known``) knows that the server has
    it: LoginForgotten, until the user says ``register_again``.
    """
    server = AccountServer(url, ca_file)
    server.check_api()
    pre = server.prelogin(username)
    username = _same_name(username, pre)               # the server's spelling

    if secret_key_text:
        secret = account_crypto.parse_secret_key(secret_key_text)
    elif accounts.account_exists(username):
        secret = accounts.stored_secret(username, password)   # or SecretKeyNeeded
    else:
        raise accounts.SecretKeyNeeded(username)

    kdf = pre["kdf"]
    try:
        salt = base64.b64decode(kdf["salt"])
        cost = (int(kdf["passes"]), int(kdf["memory_kib"]), int(kdf["lanes"]))
        auk, login, seed = account_crypto.derive_account_keys(
            password, secret, username, salt, *cost)
    except (KeyError, TypeError, ValueError) as e:
        if isinstance(e, CryptoError):
            raise
        raise SyncError("The server sent sign-in details this version cannot "
                        "use.") from e
    old_auk, used = None, login
    try:
        enrol = server.login(username, used, seed)
    except LoginFailed:
        # The same password and Secret Key give another login key in the
        # format of SecretSpace 3: an account no device has converted yet.
        old_auk, used, _ = account_crypto.derive_account_keys(
            password, secret, username, salt, *cost, account_crypto.OLD)
        try:
            enrol = server.login(username, used, seed)
        except LoginFailed:
            raise LoginFailed("Wrong username, master password or Secret "
                              "Key.") from None
        if not convert:
            server.logout()
            raise accounts.NeedsConversion(username)
    me = server.me()
    try:
        keyset = account_crypto.open_keyset(old_auk or auk, me["keyset"])
    except CryptoError:
        raise SyncError("The server's copy of the account does not open with "
                        "these details. Nothing was changed.") from None
    sealed = me["keyset"]
    if enrol:
        if not register_again and (login_known or accounts.login_known_here(
                username, keyset, server.url)):
            server.logout()
            raise LoginForgotten()
        _enrol(server, username, keyset, used, seed)
    if old_auk is not None:
        # Converted here and now: the same keys, sealed in the current
        # format with the same salt, and the server told at once.
        sealed = account_crypto.seal_keyset(auk, keyset, salt,
                                            account_crypto.KDF_ARGON2ID, *cost)
        server.put_keyset(username, keyset, login, seed, sealed)
    if enrol:
        me = server.me()            # the whole of it: it was cut until now
    # The keyset that opened, or the one made from it; never one unseen.
    me = dict(me, keyset=sealed)

    had_it = accounts.account_exists(username)
    account = accounts.adopt_from_server(
        username, me, keyset, secret, login, password,
        {"url": url.rstrip("/"), "ca_file": ca_file or ""}, seed)
    account.note_login_known(server.url)
    data = None
    if not had_it or not account.has_vault_file:
        stored = server.get_vault(me["personal_vault"])
        data = account.decrypt(stored["blob"]) if stored["blob"] else {"accounts": []}
        account.save_vault(data)
        if stored["blob"]:
            account.save_base(data, sync_client.base_origin_for(
                server.url, stored["revision"]))
    # The account's other vaults come with it, so a new device opens with
    # everything; a later sync merges whatever this device already had.
    reconcile_vaults(account, server)
    for vault_id in syncable_vaults(account, server):
        file = account.vault_file(vault_id)
        if file.personal or file.has_file:
            continue
        stored = server.get_vault(vault_id)
        fetched = file.decrypt(stored["blob"]) if stored["blob"] else {"accounts": []}
        file.save(fetched)
        if stored["blob"]:
            file.save_base(fetched, sync_client.base_origin_for(
                server.url, stored["revision"]))
    server.logout()
    return account, data


class OldPasswordWrong(ValueError):
    """The master password that is to open the Secret Key stored on this
    device does not."""


def sign_in_again(username: str, password: str, old_password: str = "",
                  secret_key_text: str = None, convert: bool = False,
                  register_again: bool = False) -> accounts.Account:
    """
    An account of this device whose master password was changed on another
    one: :func:`sign_in` with the server, certificate and name it is stored
    with, and with the Secret Key stored here -- which may be sealed under
    the password from before (``old_password``) -- or ``secret_key_text``.
    What this device has not synced yet stays in its vaults.

    Raises what sign_in does, and OldPasswordWrong. Then nothing on this
    device has changed.
    """
    found = accounts.server_of(username)
    if not found:
        raise SyncError("This account is only on this device.")
    if not secret_key_text:
        needs = accounts.secret_needs(username)
        if needs == accounts.KIT:
            raise accounts.SecretKeyNeeded(username)
        try:
            secret = accounts.stored_secret(
                username, old_password if needs == accounts.OLD_PASSWORD else "")
        except accounts.SecretKeyNeeded as e:
            if getattr(e, "reason", ""):
                raise           # Linux: the login keyring cannot be read now
            raise OldPasswordWrong(
                "The old master password is not right.") from None
        secret_key_text = account_crypto.format_secret_key(secret)
    before = _stored_keyset(username)
    try:
        return sign_in(found["url"], found.get("ca_file", ""), username,
                       password, secret_key_text, convert, register_again)[0]
    except Exception:
        # The connection broke after this device had taken the new password:
        # the account opens with it, and the sync that follows does the rest.
        if _stored_keyset(username) == before:
            raise
        return accounts.unlock(username, password, secret_key_text)


def _stored_keyset(username: str) -> str:
    return accounts._read_optional(accounts._path(username,
                                                  accounts.KEYSET_FILE))


# ---------------------------------------------------------------------------
# A new master password, on the server and here together
# ---------------------------------------------------------------------------
def change_password(account: accounts.Account, new_password: str) -> None:
    """
    For an account on a server, the server learns the new password first:
    if it cannot be reached nothing changes anywhere, so this device and the
    server never disagree about which password opens the account.
    """
    if not account.server:
        return account.change_password(new_password)
    server = logged_in(account)
    try:
        account.change_password(
            new_password, before_write=lambda sealed, login, seed:
            server.put_keyset(account.username, account.keyset, login, seed,
                              sealed))
    finally:
        server.logout()
