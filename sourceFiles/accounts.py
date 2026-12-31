"""
SecretSpace accounts on this device. An account may also live on a sync
server (account_sync.py); this module stays files only.

An account replaces the 2.x "one vault file per user". It is a folder::

    <home>/accounts/<username>/
        account.json        in the clear only what is needed before the
                            unlock (CLEAR_FIELDS): the personal vault's id,
                            the Secret Key as this device keeps it
                            (secret_store), the server's address; the rest --
                            vault names, contacts and their fingerprints,
                            settings -- sealed under a key only the unlocked
                            account has (5.3.7, SEC-48)
        keyset.ssk          the keyset, under master password + Secret Key
        recovery.ssk        the same keyset, under the 12-word phrase
        recovery-earlier.ssk  only after a server gave this device another
                            recovery copy without the account's signature:
                            the one from before it
        vaults/<id>.ssv     a vault (+ .bak, the previous save, + .base,
                            the state last agreed with the server): the
                            personal one, and any further vaults the account
                            has (account.json "vaults")

That is format 2 (account.json alone says 3 since it has a sealed part). An
account made by SecretSpace 3 is format 1: the same folder with files named
after the project's old name and sealed with its old labels (legacy_names).
It is opened once more the old way and written again in the current format
-- ``convert`` -- and never used unconverted.

``<home>`` is the folder that holds the 2.x ``vault`` folder (beside the app
for a lab copy, %APPDATA%\\SecretSpace when installed). 2.x vault files are only
ever *read*, by the importer; nothing here writes to them.

The cryptography is account_crypto; this module is files and lifecycle.
"""

import json
import functools
import hashlib
import os
import re
import shutil
import threading

import account_crypto
import legacy_names
import secret_store
import vault
import version
from account_crypto import CryptoError

ACCOUNTS_DIR_NAME = "accounts"
ACCOUNT_FILE = "account.json"
KEYSET_FILE = "keyset.ssk"
RECOVERY_FILE = "recovery.ssk"
#: The recovery copy from before a server handed out another one that the
#: account did not sign (Account.take_recovery).
EARLIER_RECOVERY_FILE = "recovery-earlier.ssk"
VAULTS_DIR = "vaults"
VAULT_SUFFIX = ".ssv"
ACCOUNT_FORMAT = account_crypto.NOW.number
OLD_ACCOUNT_FORMAT = account_crypto.OLD.number
#: "format" of an account.json with a sealed part (5.3.7). The rest of the
#: account is still format 2. The number went up so that 5.3.6 and older say
#: "made by a newer SecretSpace" instead of opening it without its contacts:
#: they would then take whatever key a server names for one as a first one.
SEALED_ACCOUNT_FORMAT = 3
#: account.json's sealed part (account_crypto.seal_account_info), and one that
#: did not open and that the user chose to go on without (forget_sealed).
SEALED, SEALED_DAMAGED = "sealed", "sealed_damaged"
#: What stays readable in account.json. Everything else is sealed, a field
#: added later too. Needed before the account is open:
#: format, username  which account this is, and how to read it
#: personal_vault    a recovery or a sign-in checks it is the same account
#: secret_key        half of what opens it, itself encrypted (secret_store)
#: server            the unlock screen shows it, a recovery asks it
CLEAR_FIELDS = ("format", "username", "personal_vault", "secret_key",
                "server", SEALED_DAMAGED)
MODE_PERSONAL = "personal"

#: What the personal vault is called wherever vaults are listed. It has no
#: stored name, and no other vault may take this one.
PERSONAL_NAME = "Personal"

#: What a member of a vault may do (the server enforces it; the app follows).
ROLE_OWNER, ROLE_EDITOR, ROLE_READER = "owner", "editor", "reader"
ROLES = (ROLE_OWNER, ROLE_EDITOR, ROLE_READER)

#: How much of a vault's id the server's admin web page shows, and so the app
#: too (5.1.1): a vault's name is sealed, so the server never sees it, and
#: this short id is how the two tell the same vault apart.
SHORT_ID_LENGTH = 8


def short_vault_id(vault_id) -> str:
    """The first characters of a vault id, as the server's admin page shows
    them: ``4c7f7ed9``. "" for no id."""
    return str(vault_id or "").strip()[:SHORT_ID_LENGTH]


#: How a vault's id is written, exactly. It names the vault's files, so
#: "AB..." or "ab c..." could mean another vault's.
_VAULT_ID = re.compile(r"[0-9a-f]{32}")


def valid_vault_id(vault_id) -> bool:
    return isinstance(vault_id, str) and bool(_VAULT_ID.fullmatch(vault_id))


class OldKey(ValueError):
    """A key this vault had before its present one: whoever was removed
    since still has it, so it is never taken again."""


class NeedsConversion(Exception):
    """
    The account was made by SecretSpace 3 and is still in its format. The
    password (and Secret Key) given were right; ask the user, then call
    :func:`convert`. Nothing has been changed.
    """


class SecretKeyNeeded(Exception):
    """
    This device does not hold the account's Secret Key -- a copied folder on
    a new PC, another Windows user. Ask for the Emergency Kit and call
    :func:`unlock` again with ``secret_key_text``.
    """


class SealedInfoDamaged(ValueError):
    """
    The sealed part of account.json is missing, damaged or was changed. The
    password (and Secret Key) were right. Never taken for "no contacts seen":
    that would accept any key a server names for one. Tell the user, and
    only if they agree call :func:`unlock` again with ``forget_sealed``.
    """

    def __init__(self, username: str):
        super().__init__(
            "The part of this account's file that holds its vault names, "
            "contacts and compared fingerprints is damaged, or was changed "
            "outside SecretSpace. Your passwords are not in it. Unlock the "
            "account on the app's first screen: it says what you can do.")
        self.username = username


# ---------------------------------------------------------------------------
# Where things are
# ---------------------------------------------------------------------------
def accounts_dir() -> str:
    """Beside the 2.x vault folder, so SECRETSPACE_DATA_DIR moves both."""
    return os.path.join(os.path.dirname(os.path.abspath(vault.get_data_dir())),
                        ACCOUNTS_DIR_NAME)


def account_dir(username: str) -> str:
    return os.path.join(accounts_dir(), vault.validate_username(username))


def _path(username: str, name: str) -> str:
    return os.path.join(account_dir(username), name)


def list_accounts() -> list:
    """Accounts on this PC, by name. A folder without account.json is not one."""
    root = accounts_dir()
    try:
        names = os.listdir(root)
    except OSError:
        return []
    found = []
    for name in names:
        try:
            vault.validate_username(name)
        except ValueError:
            continue
        if os.path.isfile(os.path.join(root, name, ACCOUNT_FILE)):
            found.append(name)
    return sorted(found, key=str.lower)


def account_exists(username: str) -> bool:
    return os.path.isfile(_path(username, ACCOUNT_FILE))


def _write_text(path: str, text: str) -> None:
    vault._write_file_atomic(path, text.encode("utf-8"))


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def _read_any_info(username: str) -> dict:
    """account.json as it is stored, in any format: without its sealed part
    opened, so only for CLEAR_FIELDS (see :func:`_open_info`)."""
    try:
        with open(_path(username, ACCOUNT_FILE), "r", encoding="utf-8") as f:
            info = json.load(f)
    except FileNotFoundError:
        raise FileNotFoundError(f"There is no account “{username}” on this "
                                "PC.") from None
    except (OSError, ValueError):
        raise ValueError(f"The account file of “{username}” is damaged.") from None
    if not isinstance(info, dict) or \
            info.get("format") not in (SEALED_ACCOUNT_FORMAT, ACCOUNT_FORMAT,
                                       OLD_ACCOUNT_FORMAT):
        raise ValueError(f"The account “{username}” was made by a newer "
                         "SecretSpace; update this one.")
    return info


def _is_sealed(raw: dict) -> bool:
    return raw["format"] == SEALED_ACCOUNT_FORMAT or SEALED in raw


def _open_info(username: str, raw: dict, keyset: dict) -> dict:
    """The whole of ``raw`` (:func:`_read_any_info`), its sealed part opened.
    One from 5.3.6 or older has none and is returned as it is. Raises
    SealedInfoDamaged."""
    if not _is_sealed(raw):
        return dict(raw)
    try:
        info = account_crypto.open_account_info(keyset, username,
                                                raw.get(SEALED))
    except CryptoError:
        raise SealedInfoDamaged(username) from None
    # Nothing readable but CLEAR_FIELDS counts: a "contact" written beside
    # the sealed part is no contact.
    info.update((k, raw[k]) for k in CLEAR_FIELDS if k in raw)
    return info


def _read_info(username: str, keyset: dict) -> dict:
    """The whole account.json of an account in the current format, whose
    keyset is open."""
    raw = _read_any_info(username)
    if raw["format"] == OLD_ACCOUNT_FORMAT:
        raise NeedsConversion(username)
    return _open_info(username, raw, keyset)


def account_format(username: str) -> int:
    """2, or 1 for an account from SecretSpace 3 that is not converted yet."""
    return OLD_ACCOUNT_FORMAT if _read_any_info(username)["format"] \
        == OLD_ACCOUNT_FORMAT else ACCOUNT_FORMAT


def _write_raw(username: str, raw: dict) -> None:
    _write_text(_path(username, ACCOUNT_FILE),
                json.dumps(raw, indent=2, sort_keys=True))
    _info_writes[username.lower()] = _info_writes.get(username.lower(), 0) + 1


#: How often this program wrote each account.json: how an open account knows
#: that another object (a sync from before a lock) did (Account.fresh_info).
_info_writes = {}


def _write_info(username: str, info: dict, keyset: dict) -> dict:
    """
    ``info`` as account.json: CLEAR_FIELDS readable, the rest sealed. What
    is about to be written is first read back and compared, so a file that
    does not open again never replaces one that does. Replaced whole; no
    copy of the old one is kept. Returns the info as it is now.
    """
    info = dict(info, format=SEALED_ACCOUNT_FORMAT)
    raw = {k: info[k] for k in CLEAR_FIELDS if k in info}
    raw[SEALED] = account_crypto.seal_account_info(
        keyset, username, {k: v for k, v in info.items()
                           if k not in CLEAR_FIELDS})
    again = _open_info(username, json.loads(json.dumps(raw)), keyset)
    if again != json.loads(json.dumps(info)):
        raise CryptoError("The account file could not be sealed. Nothing "
                          "was changed.")
    _write_raw(username, raw)
    return info


def _seal_old_info(username: str, raw: dict, info: dict, keyset: dict) -> dict:
    """
    After an unlock: an account.json from 5.3.6 or older is written again
    with its sealed part. Whatever goes wrong, the old file stays and the
    account is open; the next unlock, or the next change, tries again.
    """
    if _is_sealed(raw) or info.get("format") == SEALED_ACCOUNT_FORMAT:
        return info
    try:
        if _read_any_info(username) != raw:     # someone else wrote meanwhile
            return info
        return _write_info(username, info, keyset)
    except Exception:                           # noqa: BLE001 - see above
        return info


def _without_sealed(raw: dict, keyset: dict) -> dict:
    """
    The account's info when the user goes on without a sealed part that does
    not open: no further vaults (a server gives them back), no contacts,
    every setting off. The part itself is kept, unread, in case it is only
    this version that cannot open it: the keys of vaults that are on no
    server are in it.
    """
    info = {k: raw[k] for k in CLEAR_FIELDS if k in raw}
    if raw.get(SEALED) is not None:
        info[SEALED_DAMAGED] = raw[SEALED]
    info.update(mode=MODE_PERSONAL, created_at=vault.utc_now(),
                public_key=account_crypto._b64(
                    account_crypto.public_key_of(keyset)),
                fingerprints_seen={}, vaults={})
    return info


# ---------------------------------------------------------------------------
# One vault of an open account
# ---------------------------------------------------------------------------
def clean_vault_name(name: str) -> str:
    """A vault name as it is stored, or ValueError saying what is wrong."""
    name = " ".join((name or "").split())
    if not name:
        raise ValueError("Give the vault a name.")
    if len(name) > account_crypto.VAULT_NAME_CHARS or \
            len(name.encode("utf-8")) > account_crypto.VAULT_NAME_BYTES:
        raise ValueError(f"A vault name can be up to "
                         f"{account_crypto.VAULT_NAME_CHARS} characters.")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("A vault name cannot contain control characters.")
    return name


class VaultFile:
    """
    One vault of an unlocked account: its id, name and key in memory, its
    files on disk. Everything that reads, writes or syncs a vault goes
    through one of these, the personal vault and any other alike.
    """

    def __init__(self, username: str, vault_id: bytes, key: bytes, name: str,
                 personal: bool, generation: int = 0, role: str = ROLE_OWNER,
                 fmt: account_crypto.Format = account_crypto.NOW,
                 too_new: dict = None):
        # The format the vault has on the server and for its other members
        # (see Account.vault_format). The file on this device is always in
        # the current one.
        self.fmt = fmt
        # Shared with the account: vault id -> the version that is needed,
        # for the vaults this version may only read (vault.too_new).
        self._too_new = {} if too_new is None else too_new
        self.id = vault_id
        self.hex = vault_id.hex()
        self.name = name
        self.personal = personal
        # How many times the vault's key was changed (a member removed);
        # written into each file's header so the server can refuse an upload
        # made under a key that is no longer the vault's.
        self.generation = generation
        self.role = role
        self._key = key
        self.path = os.path.join(account_dir(username), VAULTS_DIR,
                                 self.hex + VAULT_SUFFIX)

    @property
    def base_path(self) -> str:
        return self.path + vault.BASE_SUFFIX

    @property
    def has_file(self) -> bool:
        return os.path.exists(self.path)

    def stored(self):
        """The file as it is written, still encrypted, or None: every save
        makes it another one, so two of these tell whether it was saved."""
        try:
            return _read_text(self.path)
        except (OSError, ValueError):
            return None

    @property
    def can_write(self) -> bool:
        """May this account change the vault (owner or editor), and does
        this version understand all of it?"""
        return self.role != ROLE_READER and self.hex not in self._too_new

    def _note_level(self, data: dict) -> None:
        if vault.too_new(data):
            self._too_new[self.hex] = vault.needed_version(data,
                                                           version.PLATFORM)
        else:
            self._too_new.pop(self.hex, None)

    def encrypt(self, data: dict) -> str:
        """``data`` under this vault's key, as this device stores it."""
        return account_crypto.encrypt_vault(self._key, self.id, self.generation,
                                            vault.validate_vault(data))

    def encrypt_for_server(self, data: dict) -> str:
        """``data`` under this vault's key, as the server and the other
        members' apps expect it: in the vault's own format."""
        return account_crypto.encrypt_vault(self._key, self.id, self.generation,
                                            vault.validate_vault(data), self.fmt)

    def decrypt(self, blob: str) -> dict:
        """A blob of this vault, in either format (it must name this vault)."""
        return vault.validate_vault(account_crypto.decrypt_vault(
            self._key, blob, self.id))

    def load(self) -> dict:
        """The vault's data. Falls back to .bak like a 2.x vault does."""
        first_error = None
        for path in (self.path, self.path + vault.BACKUP_SUFFIX):
            if not os.path.exists(path):
                continue
            try:
                data = self.decrypt(_read_text(path))
                self._note_level(data)
                return data
            except (ValueError, OSError) as e:      # CryptoError is a ValueError
                if first_error is None:
                    first_error = e
        raise first_error or FileNotFoundError(
            f"The vault “{self.name}” is missing on this PC.")

    def save(self, data: dict) -> None:
        vault._rotate_backup(self.path)
        _write_text(self.path, self.encrypt(data))
        self._note_level(data)

    def load_base(self):
        """
        The vault as last agreed with the server, or None -- as 2.x's
        vault.load_base: a missing or unreadable base only makes the next
        merge noisier, never destructive.
        """
        try:
            return self.decrypt(_read_text(self.base_path))
        except (OSError, ValueError):
            return None

    def save_base(self, data: dict, origin: dict) -> None:
        """Written at the very end of a successful sync, with the server and
        revision it was agreed at (sync_client.base_matches)."""
        data = dict(data)
        data[vault.BASE_ORIGIN_KEY] = origin
        _write_text(self.base_path, self.encrypt(data))

    def sealed_name(self) -> str:
        """The name as the server keeps it (it cannot read it)."""
        return account_crypto.seal_vault_name(self._key, self.id, self.name,
                                              self.fmt)

    def open_name(self, sealed: str) -> str:
        return account_crypto.open_vault_name(self._key, self.id, sealed)

    def remove_files(self) -> None:
        for path in (self.path, self.path + vault.BACKUP_SUFFIX, self.base_path):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass


# ---------------------------------------------------------------------------
# An open account
# ---------------------------------------------------------------------------
_locks = {}
_locks_guard = threading.Lock()


def files_lock(username: str):
    """
    Held while an account's files are read, changed and written back. A sync
    works on its own thread while the user goes on in the window: without it
    one of the two would write back what it read before the other wrote. Per
    username, so an account locked and unlocked again shares it with a sync
    from before. Never held while a server is asked.
    """
    with _locks_guard:
        return _locks.setdefault(username.lower(), threading.RLock())


def _with_lock(method):
    """An Account method that reads, changes and writes account.json."""
    @functools.wraps(method)
    def locked(self, *args, **kwargs):
        with self.lock:
            self.fresh_info()
            return method(self, *args, **kwargs)
    return locked


class AccountClosed(RuntimeError):
    """The account was locked or removed from this PC while a sync was still
    running: what that sync would write now is left out."""


class Account:
    """An unlocked account: its keys in memory, its files on disk."""

    def __init__(self, username: str, info: dict, keyset: dict, secret: bytes,
                 login_key: bytes = None, old_login_key: bytes = None,
                 login_seed: bytes = None):
        self.username = username
        self.lock = files_lock(username)
        # Set at a lock (:meth:`close`): this object is not the open account
        # any more, and what it knows may be older than what is on disk.
        self.closed = False
        self.info = info
        self._info_seen = None          # (_info_writes when it was read)
        self.keyset = keyset
        self._secret = secret
        # What logs this account in to its server (account_sync). Derived at
        # unlock from the password and the Secret Key, so it is kept only in
        # memory, like the keys it travels with.
        self.login_key = login_key
        # ... and what signs the login (6.0): kept exactly like it.
        self.login_seed = login_seed
        # Only while a converted account's server has not been told yet
        # (``server_conversion_pending``): what that server still expects.
        self.old_login_key = old_login_key
        self.vault_id = bytes.fromhex(info["personal_vault"])
        self._vault_key = account_crypto._unb64(keyset["personal_vault_key"],
                                                "vault key")
        # Keys of the further vaults, unwrapped once per unlock.
        self._vault_keys = {}
        # Vaults changed by a newer SecretSpace (VaultFile): read-only here.
        self._too_new = {}
        # What the server last said its version is ("" = it does not say).
        self.server_version = None
        # ... and its /health "features" (None = not asked since the unlock).
        self.server_features = None
        # ... and the port of its admin page, 0 = off (None = not asked).
        self.server_admin_port = None

    def close(self) -> None:
        """The account was locked, or is about to be removed: a sync still
        running with this object changes no vault here any more."""
        with self.lock:
            self.closed = True

    @_with_lock
    def change_info(self, **fields) -> None:
        """Set these fields of account.json, whatever else changes in it."""
        self.save_info(dict(self.info, **fields))

    def save_info(self, info: dict) -> None:
        """``info`` into account.json (and as :attr:`info`, once written)."""
        self.info = _write_info(self.username, info, self.keyset)
        self._info_seen = _info_writes.get(self.username.lower())

    def fresh_info(self) -> dict:
        """:attr:`info`, read again when something else than this object
        wrote it, so that is not written away. With :attr:`lock` held."""
        written = _info_writes.get(self.username.lower())
        if self.closed or (
                self._info_seen != written
                and os.path.exists(_path(self.username, ACCOUNT_FILE))):
            self.reload_info()
            self._info_seen = written
        return self.info

    def reload_info(self) -> None:
        """account.json as it is now: another program may have changed it."""
        self.info = _read_info(self.username, self.keyset)

    @property
    def mode(self) -> str:
        return self.info.get("mode", MODE_PERSONAL)

    @property
    def fingerprint(self) -> str:
        """What this account's owner reads out to someone who is about to
        share a vault with them."""
        return account_crypto.own_fingerprint(self.keyset)

    @property
    def signing_key(self) -> str:
        """The public signing key, as the server and other members get it."""
        return account_crypto._b64(account_crypto.signing_key_of(self.keyset))

    # -- other people ------------------------------------------------------------
    def _spelling(self, username: str) -> str:
        """``username`` as this device has it among its contacts. A server
        knows a name in any letter case; so do the contacts here, or "BOB"
        would be a stranger beside a known "bob"."""
        seen = self.info.get("fingerprints_seen")
        if not isinstance(seen, dict) or username in seen:
            return username
        return next((n for n in seen if n.lower() == str(username).lower()),
                    username)

    def contact(self, username: str):
        """
        The keys this device has seen for another account, or None:
        {"public_key", "signing_key" (bytes), "verified" (the fingerprint was
        compared by the user)}.
        """
        seen = self.info.get("fingerprints_seen")
        found = seen.get(self._spelling(username)) \
            if isinstance(seen, dict) else None
        if not isinstance(found, dict):
            return None
        try:
            return {"public_key": account_crypto._unb64(found["public_key"], "key"),
                    "signing_key": account_crypto._unb64(found["signing_key"], "key"),
                    "verified": bool(found.get("verified")),
                    # Post-quantum keys, kept only once their signatures
                    # checked out (account_sync.lookup_contact); None if none.
                    "mlkem_public": account_crypto._unb64(found["mlkem_public"], "key")
                    if found.get("mlkem_public") else None,
                    "mldsa_public": account_crypto._unb64(found["mldsa_public"], "key")
                    if found.get("mldsa_public") else None}
        except (KeyError, CryptoError):
            return None

    @_with_lock
    def remember_contact(self, username: str, public_key: bytes,
                         signing_key: bytes, verified: bool,
                         mlkem_public: bytes = None,
                         mldsa_public: bytes = None) -> None:
        """Keep an account's keys, so a later change of them is noticed.
        The post-quantum keys only when they were checked (both or none)."""
        info = dict(self.info)
        seen = dict(info.get("fingerprints_seen") or {})
        username = self._spelling(username)
        seen[username] = {"public_key": account_crypto._b64(public_key),
                          "signing_key": account_crypto._b64(signing_key),
                          "verified": bool(verified), "seen_at": vault.utc_now()}
        if mlkem_public and mldsa_public:
            seen[username]["mlkem_public"] = account_crypto._b64(mlkem_public)
            seen[username]["mldsa_public"] = account_crypto._b64(mldsa_public)
        info["fingerprints_seen"] = seen
        self.save_info(info)

    # Who may get a vault's key: the members this user gave access to, or
    # confirmed, on this device. A list per vault, name -> fingerprint, in
    # the vault's record (sealed). Never filled from what a server says.
    def confirmed_members(self, vault_id: str) -> dict:
        found = self._extra().get(vault_id, {}).get("confirmed_members")
        return dict(found) if isinstance(found, dict) else {}

    @_with_lock
    def confirm_member(self, vault_id: str, username: str,
                       fingerprint: str) -> None:
        """The user saw this fingerprint and wants them in this vault."""
        kept = {n: f for n, f in self.confirmed_members(vault_id).items()
                if n.lower() != username.lower()}
        kept[username] = fingerprint
        self.mark_vault(vault_id, confirmed_members=kept)

    @_with_lock
    def keep_confirmed(self, vault_id: str, names) -> None:
        """Whoever is not in ``names`` is no member any more: should they
        come back, the user is asked again."""
        names = {str(n).lower() for n in names}
        before = self.confirmed_members(vault_id)
        kept = {n: f for n, f in before.items() if n.lower() in names}
        if kept != before:
            self.mark_vault(vault_id, confirmed_members=kept)

    def member_confirmed(self, vault_id: str, username: str) -> bool:
        """Is this member confirmed for this vault, with the keys this
        device has for them now?"""
        seen = self.contact(username)
        told = next((f for n, f in self.confirmed_members(vault_id).items()
                     if n.lower() == str(username).lower()), None)
        return seen is not None and told is not None and \
            told == account_crypto.account_fingerprint(
                seen["public_key"], seen["signing_key"],
                seen["mlkem_public"], seen["mldsa_public"])

    def signing_key_for(self, username: str):
        """The key to check ``username``'s signatures with, or None."""
        if username == self.username:
            return account_crypto.signing_key_of(self.keyset)
        found = self.contact(username)
        return found["signing_key"] if found else None

    def mldsa_key_for(self, username: str):
        """The ML-DSA-65 key to check ``username``'s post-quantum seals
        with (changelog.pq_checked), or None: this account's own, or a
        contact's that was stored once its signatures checked out."""
        if username == self.username:
            return account_crypto.mldsa_public_of(self.keyset)                 if account_crypto.pq_available() else None
        found = self.contact(username)
        return found.get("mldsa_public") if found else None

    # -- post-quantum protection (DESIGN-PQC.md §14: always on from 5.0) ------
    @property
    def pq_enabled(self) -> bool:
        """Always on from SecretSpace 5.0: the 4.15 - 4.17 Settings switch is
        gone. An account file that still says ``pq_on: false`` reads the
        same; the field is left as it is and no longer means anything."""
        return True

    @property
    def pq_published(self) -> bool:
        """Has the account's server got its post-quantum keys (seen in /v2/me)?
        (Whether the own vault keys must carry their post-quantum signature
        goes by :attr:`pq_keys_seen`, which never goes back.)"""
        return self.info.get("pq_published") is True

    @_with_lock
    def set_pq_published(self, published: bool) -> None:
        if self.pq_published != bool(published) \
                or (published and not self.pq_keys_seen):
            info = dict(self.info, pq_published=bool(published))
            if published:
                info["pq_keys_seen"] = True
            self.save_info(info)

    @property
    def pq_keys_seen(self) -> bool:
        """Has this device ever seen the account's PQ keys on its server? It
        stays so (only another server forgets it), so a server that later
        hides or swaps the keys cannot reopen the back-fill window in which
        the account's own vault keys are taken on Ed25519 alone
        (account_sync.check_key)."""
        return self.info.get("pq_keys_seen") is True

    @property
    def pq_ready(self) -> bool:
        """Does this account wrap, sign and seal post-quantum? Always from
        5.0, wherever this Python has ML-KEM / ML-DSA (the bundled one
        does): the keys are derived from the keyset, so they need nothing
        published to be used (they are published at the next sync)."""
        return account_crypto.pq_available()

    def wrap_for_self(self, key: bytes, vault_id: bytes, pq: bool = None,
                      fmt: account_crypto.Format = account_crypto.NOW) -> str:
        """A vault key wrapped to this account's own keys: hybrid when
        ``pq`` (default: :attr:`pq_ready`, and only in the current format),
        else classic in ``fmt``."""
        if (self.pq_ready if pq is None else pq) and fmt is account_crypto.NOW:
            return account_crypto.wrap_key_pq(
                account_crypto.public_key_of(self.keyset),
                account_crypto.mlkem_public_of(self.keyset), key, vault_id,
                self.username)
        return account_crypto.wrap_key(account_crypto.public_key_of(self.keyset),
                                       key, vault_id, self.username, fmt)

    @property
    def secret_key_text(self) -> str:
        """For the Emergency Kit again (Settings)."""
        return account_crypto.format_secret_key(self._secret)

    # -- after a conversion from SecretSpace 3 -------------------------------------
    @property
    def server_conversion_pending(self) -> bool:
        """The account was converted on this device and its server may still
        hold the old keyset and login key."""
        return bool((self.info.get("convert") or {}).get("server"))

    @_with_lock
    def server_converted(self) -> None:
        """The server holds the converted account (told by this device, or
        found so because another device was first)."""
        if "convert" in self.info:
            info = dict(self.info)
            del info["convert"]
            self.save_info(info)
        self.old_login_key = None

    @property
    def recovery_converted(self) -> bool:
        """Is the recovery copy in the current format? (False until the 12
        words have been typed once after a conversion.)"""
        try:
            sealed = _read_text(_path(self.username, RECOVERY_FILE))
            return account_crypto.keyset_format(sealed) is account_crypto.NOW
        except (CryptoError, OSError):
            return True                       # nothing here to convert

    def convert_recovery(self, phrase: str) -> str:
        """
        The recovery copy sealed again in the current format, under the SAME
        12 words -- which only the user has, so this cannot be part of
        :func:`convert`. Returns the new copy (for the server). CryptoError
        when the words are not this account's.
        """
        recover_here(self.username, phrase)
        fresh = account_crypto.seal_recovery(phrase, self.username, self.keyset)
        self.set_recovery(fresh)
        return fresh

    # -- its vaults -----------------------------------------------------------
    @property
    def personal_id(self) -> str:
        return self.info["personal_vault"]

    def _extra(self) -> dict:
        """account.json's record of the vaults besides the personal one."""
        found = self.info.get("vaults")
        if not isinstance(found, dict):
            return {}
        # An id written another way ("AB...") would name another vault's
        # files, the personal vault's too (5.3 took such ids from a server).
        return {v: r for v, r in found.items()
                if valid_vault_id(v) and v != self.personal_id}

    def vault_ids(self) -> list:
        """Every vault of the account, by id: the personal one first, then
        the others by name."""
        extra = self._extra()
        return [self.personal_id] + sorted(
            extra, key=lambda v: (str(extra[v].get("name", "")).lower(), v))

    def vault_record(self, vault_id: str) -> dict:
        """What account.json holds about a further vault ({} for the personal
        one): name, wrapped_key, on_server, gone_from_server, rename_pending,
        and since phase 4 role, key_generation and members (how many)."""
        return dict(self._extra().get(vault_id, {}))

    def server_vault_id(self, vault_id: str) -> str:
        """
        The id the account's server keeps this vault under, or "" when the
        vault is not on a server: an account with no server, a vault the
        next sync has yet to put there, or one gone from it. The personal
        vault is on the server as soon as the account is.
        """
        if not self.server or not vault_id:
            return ""
        if vault_id == self.personal_id:
            return vault_id
        record = self._extra().get(vault_id, {})
        if record.get("on_server") and not record.get("gone_from_server"):
            return vault_id
        return ""

    def vault_role(self, vault_id: str) -> str:
        if vault_id is None or vault_id == self.personal_id:
            return ROLE_OWNER
        role = self._extra().get(vault_id, {}).get("role")
        return role if role in ROLES else ROLE_OWNER

    def can_write(self, vault_id: str) -> bool:
        return self.vault_role(vault_id) != ROLE_READER \
            and not self.needs_newer_app(vault_id)

    def needs_newer_app(self, vault_id: str) -> bool:
        """Was this vault changed by a newer SecretSpace (vault.too_new), as
        far as it was read here?"""
        return (vault_id or self.personal_id) in self._too_new

    def newer_app_text(self, vault_id: str) -> str:
        """"SecretSpace 5.0 or newer", for a needs_newer_app vault."""
        needed = self._too_new.get(vault_id or self.personal_id)
        return f"SecretSpace {needed} or newer" if needed \
            else "a newer SecretSpace"

    def was_owner(self, vault_id: str) -> bool:
        """Did this account make this vault, or was it ever its owner? Such
        a vault is never deleted because of what a server says."""
        return self.vault_role(vault_id) == ROLE_OWNER or \
            self._extra().get(vault_id, {}).get("was_owner") is True

    # -- the keys a vault has had ------------------------------------------------
    # info["vault_keys_seen"]: vault id -> {"generation": the key generation
    # last held, "keys": every key held, as account_crypto.vault_key_id, the
    # newest last}. It stays when the vault goes, so that a server cannot take
    # a vault away and bring it back under a key a removed member has.
    def _keys_seen(self, vault_id: str) -> dict:
        found = self.info.get("vault_keys_seen")
        found = found.get(vault_id) if isinstance(found, dict) else None
        found = found if isinstance(found, dict) else {}
        seen = {"generation": int(found.get("generation", 0) or 0),
                "keys": list(found.get("keys") or [])}
        if vault_id in self._extra():
            # The key held now counts, also one from before this list was
            # kept or one that SecretSpace 5.3 took meanwhile.
            try:
                file = self.vault_file(vault_id)
            except (CryptoError, ValueError, KeyError):
                return seen
            held = account_crypto.vault_key_id(vault_id, file._key)
            if held not in seen["keys"]:
                seen["keys"].append(held)
            if held == seen["keys"][-1]:
                seen["generation"] = file.generation
        return seen

    def key_is_old(self, vault_id: str, key: bytes, generation: int) -> bool:
        """
        Is ``key`` one this vault had before? By its place in the list, and
        by its generation: a lower one is only taken with the very key that
        was last held (a vault put on a server again starts at 0 with it).
        """
        seen = self._keys_seen(vault_id)
        offered = account_crypto.vault_key_id(vault_id, key)
        if offered in seen["keys"][:-1]:
            return True
        return bool(seen["keys"]) and offered != seen["keys"][-1] \
            and int(generation) < seen["generation"]

    def _with_key_seen(self, vault_id: str, key: bytes = None,
                       generation: int = 0) -> dict:
        """info["vault_keys_seen"] with what is held of this vault now, and
        with ``key`` as its newest."""
        seen = self._keys_seen(vault_id)
        if key is not None:
            offered = account_crypto.vault_key_id(vault_id, key)
            if offered not in seen["keys"]:
                seen["keys"].append(offered)
            seen["generation"] = int(generation)
        whole = self.info.get("vault_keys_seen")
        return dict(whole if isinstance(whole, dict) else {}, **{vault_id: seen})

    def vault_format(self, vault_id: str = None) -> account_crypto.Format:
        """
        The format a vault has for the server and its other members. The
        personal vault is the account's own, so the current one. A further
        vault has the format its key is wrapped in: a vault that came from
        SecretSpace 3 keeps the old one -- so a member who has not updated
        can still open it -- until an owner changes its key, which happens
        by itself once every member has converted (account_sync).
        """
        if vault_id is None or vault_id == self.personal_id:
            return account_crypto.NOW
        wrapped = self._extra().get(vault_id, {}).get("wrapped_key")
        try:
            return account_crypto.wrap_format(wrapped)
        except CryptoError:
            return account_crypto.NOW

    def is_shared(self, vault_id: str) -> bool:
        """Is anyone else in this vault (as far as the last sync knew)?"""
        record = self._extra().get(vault_id, {})
        return int(record.get("members", 1) or 1) > 1 or \
            self.vault_role(vault_id) != ROLE_OWNER

    def vault_file(self, vault_id: str = None) -> VaultFile:
        """The vault with this id (the personal one when None)."""
        if vault_id is None or vault_id == self.personal_id:
            return VaultFile(self.username, self.vault_id, self._vault_key,
                             PERSONAL_NAME, True, too_new=self._too_new)
        record = self._extra().get(vault_id)
        if record is None:
            raise KeyError(f"This account has no vault {vault_id}.")
        key = self._vault_keys.get(vault_id)
        if key is None:
            key = account_crypto.unwrap_key(
                self.keyset, record["wrapped_key"], bytes.fromhex(vault_id),
                self.username)
            self._vault_keys[vault_id] = key
        return VaultFile(self.username, bytes.fromhex(vault_id), key,
                         record.get("name", ""), False,
                         int(record.get("key_generation", 0) or 0),
                         self.vault_role(vault_id), self.vault_format(vault_id),
                         self._too_new)

    def _name_taken(self, name: str, except_id: str = None) -> bool:
        wanted = name.lower()
        if wanted == PERSONAL_NAME.lower():
            return True
        return any(str(r.get("name", "")).lower() == wanted
                   for v, r in self._extra().items() if v != except_id)

    def _write_vaults(self, extra: dict, keys_seen: dict = None) -> None:
        if self.closed:
            raise AccountClosed("The account was locked meanwhile.")
        info = dict(self.info)
        info["vaults"] = extra
        if keys_seen is not None:
            info["vault_keys_seen"] = keys_seen
        self.save_info(info)

    @_with_lock
    def create_vault(self, name: str) -> VaultFile:
        """
        A further vault, empty, on this device. Its key is random and kept
        wrapped to the account's own public key -- exactly how it will be
        handed to another member once vaults are shared.
        """
        name = clean_vault_name(name)
        if self._name_taken(name):
            raise ValueError(f"There is already a vault called “{name}”.")
        vault_id = account_crypto.new_vault_id()
        key = account_crypto.new_vault_key()
        wrapped = self.wrap_for_self(key, vault_id)
        made = VaultFile(self.username, vault_id, key, name, False)
        made.save({"accounts": []})
        extra = dict(self._extra())
        extra[made.hex] = {"name": name, "wrapped_key": wrapped,
                           "created_at": vault.utc_now(), "on_server": False,
                           "key_signer": self.username, "was_owner": True}
        # Last: it makes it a vault.
        self._write_vaults(extra, self._with_key_seen(made.hex, key, 0))
        self._vault_keys[made.hex] = key
        return made

    @_with_lock
    def renew_vault(self, vault_id: str) -> VaultFile:
        """
        This device's copy of a vault as a new vault: a new id, a new key,
        the same name and entries. For a vault whose id the server has for
        another one. Its entries get new ids too (the other vault may have
        the same), and the change log stays behind: its lines are signed for
        the old vault.
        """
        old = self.vault_file(vault_id)
        data = {k: v for k, v in old.load().items()
                if k not in ("changes", "change_seals")}
        data["accounts"] = [
            {k: v for k, v in dict(entry, id=vault.new_id()).items()
             if k != vault.MOVED_KEY} for entry in data.get("accounts", [])]
        raw_id, key = account_crypto.new_vault_id(), account_crypto.new_vault_key()
        made = VaultFile(self.username, raw_id, key, old.name, False)
        made.save(data)
        extra = dict(self._extra())
        del extra[vault_id]
        extra[made.hex] = {"name": old.name,
                           "wrapped_key": self.wrap_for_self(key, raw_id),
                           "created_at": vault.utc_now(), "on_server": False,
                           "key_signer": self.username, "was_owner": True}
        self._write_vaults(extra, self._with_key_seen(made.hex, key, 0))
        self._vault_keys[made.hex] = key
        self._vault_keys.pop(vault_id, None)
        old.remove_files()
        return made

    @_with_lock
    def adopt_vault(self, vault_id: str, wrapped_key: str, sealed_name: str,
                    role: str = ROLE_OWNER, key_generation: int = 0,
                    members: int = 1) -> VaultFile:
        """
        A vault the server holds for this account and this device does not
        have yet. The key must open with this account's key, and the name
        with the vault's -- otherwise it is not ours and nothing is written.
        Raises :class:`OldKey` for a key the vault had before.
        """
        if not valid_vault_id(vault_id) or vault_id in self.vault_ids():
            raise ValueError("its id is not one for a new vault")
        raw_id = bytes.fromhex(vault_id)
        key = account_crypto.unwrap_key(self.keyset, wrapped_key, raw_id,
                                        self.username)
        generation = int(key_generation or 0)
        if self.key_is_old(vault_id, key, generation):
            raise OldKey("it is an old key of that vault")
        name = clean_vault_name(account_crypto.open_vault_name(key, raw_id,
                                                               sealed_name))
        # Two devices may each have made a vault of the same name while
        # offline: both are kept, and told apart.
        base, n = name, 2
        while self._name_taken(name, except_id=vault_id):
            name = f"{base} ({n})"
            n += 1
        extra = dict(self._extra())
        extra[vault_id] = {"name": name, "wrapped_key": wrapped_key,
                           "created_at": vault.utc_now(), "on_server": True,
                           "role": role if role in ROLES else ROLE_OWNER,
                           "was_owner": role not in (ROLE_EDITOR, ROLE_READER),
                           "key_generation": generation,
                           "members": int(members or 1)}
        self._write_vaults(extra, self._with_key_seen(vault_id, key, generation))
        self._vault_keys[vault_id] = key
        return self.vault_file(vault_id)

    @_with_lock
    def rekey_vault(self, vault_id: str, wrapped_key: str, generation: int) -> None:
        """
        The vault has a new key (a member was removed, here or by another
        owner): take it, and put this device's copy of the vault under it.
        ``wrapped_key`` must open with this account's key, or nothing changes;
        nor does it for a key the vault had before (:class:`OldKey`).
        """
        if vault_id == self.personal_id or vault_id not in self._extra():
            raise ValueError("That vault has no key to change.")
        raw_id = bytes.fromhex(vault_id)
        new_key = account_crypto.unwrap_key(self.keyset, wrapped_key, raw_id,
                                            self.username)
        if self.key_is_old(vault_id, new_key, generation):
            raise OldKey("it is an old key of that vault")
        old = self.vault_file(vault_id)
        data = base = None
        if old.has_file:
            try:
                data = old.load()
            except (ValueError, OSError):
                data = None             # unreadable already: a sync refetches it
        base = old.load_base()
        extra = dict(self._extra())
        record = dict(extra[vault_id])
        record["wrapped_key"] = wrapped_key
        record["key_generation"] = int(generation)
        # What each member's copy of the old key was is no longer known.
        record.pop("wrap_kinds", None)
        extra[vault_id] = record
        self._write_vaults(extra, self._with_key_seen(vault_id, new_key,
                                                      generation))
        self._vault_keys[vault_id] = new_key
        new = self.vault_file(vault_id)
        if data is not None:
            new.save(data)              # the old file becomes its .bak ...
        else:
            old.remove_files()
        # ... which, like the old base, is under the old key and unreadable
        # from now on.
        for stale in (new.path + vault.BACKUP_SUFFIX, new.base_path):
            try:
                os.remove(stale)
            except OSError:
                pass
        origin = (base or {}).pop(vault.BASE_ORIGIN_KEY, None)
        if base is not None and origin:
            new.save_base(base, origin)

    @_with_lock
    def rename_vault(self, vault_id: str, name: str, pending: bool = True) -> None:
        """``pending`` marks a name the server has not been told yet."""
        name = clean_vault_name(name)
        if vault_id == self.personal_id or vault_id not in self._extra():
            raise ValueError("That vault cannot be renamed.")
        if self._name_taken(name, except_id=vault_id):
            raise ValueError(f"There is already a vault called “{name}”.")
        extra = dict(self._extra())
        record = dict(extra[vault_id])
        record["name"] = name
        record["rename_pending"] = bool(pending and record.get("on_server"))
        extra[vault_id] = record
        self._write_vaults(extra)

    @_with_lock
    def mark_vault(self, vault_id: str, **flags) -> None:
        """Set on_server / gone_from_server / rename_pending for a vault. An
        owner's vault stays marked ``was_owner`` whatever the role becomes."""
        extra = dict(self._extra())
        if vault_id not in extra:
            return
        record = dict(extra[vault_id])
        if self.was_owner(vault_id) or flags.get("role") == ROLE_OWNER:
            record["was_owner"] = True
        record.update(flags)
        extra[vault_id] = record
        self._write_vaults(extra)

    @_with_lock
    def delete_vault(self, vault_id: str) -> None:
        """Forget a further vault on this device: its record and its files.
        The caller has checked the password (and told the server first)."""
        if vault_id == self.personal_id or vault_id not in self._extra():
            raise ValueError("That vault cannot be deleted.")
        target = self.vault_file(vault_id)
        seen = self._with_key_seen(vault_id)   # stays: see key_is_old
        extra = dict(self._extra())
        del extra[vault_id]
        self._write_vaults(extra, seen)        # first: no record, no vault
        self._vault_keys.pop(vault_id, None)
        target.remove_files()

    # -- the personal vault, as before phase 3 -----------------------------------
    @property
    def vault_path(self) -> str:
        return self.vault_file().path

    def load_vault(self) -> dict:
        return self.vault_file().load()

    def save_vault(self, data: dict) -> None:
        self.vault_file().save(data)

    def encrypt(self, data: dict) -> str:
        return self.vault_file().encrypt(data)

    def decrypt(self, blob: str) -> dict:
        return self.vault_file().decrypt(blob)

    @property
    def has_vault_file(self) -> bool:
        return self.vault_file().has_file

    # -- the server -----------------------------------------------------------
    @property
    def server(self) -> dict:
        """{"url", "ca_file"} of the server this account syncs with, or None."""
        found = self.info.get("server")
        return found if isinstance(found, dict) and found.get("url") else None

    @_with_lock
    def set_server(self, url, ca_file: str = "") -> None:
        """
        Remember the server (None forgets it). account.json only.

        The same server at a changed address -- http:// becoming https://
        when HTTPS is turned on, the same host and port -- keeps what this
        device knows about its vaults there. Only another server (or none)
        starts them afresh.
        """
        import sync_client              # late: it is not needed to unlock
        info = dict(self.info)
        before = (info.get("server") or {}).get("url")
        info["server"] = ({"url": url.rstrip("/"), "ca_file": ca_file or ""}
                          if url else None)
        after = (info["server"] or {}).get("url")
        if after != before and not sync_client.same_server(after, before):
            # Another server (or none) knows nothing of these vaults: they
            # are this device's again, to be put on whichever comes next.
            # (Roles and key generations were that server's too: on the next
            # one each vault starts as this account's own, at generation 0.
            # The same name there is another person's account, so nobody is
            # confirmed as a member. The keys the vaults had stay known.)
            info["vault_keys_seen"] = {
                v: dict(self._keys_seen(v), generation=0)
                for v in {*(info.get("vault_keys_seen") or {}), *self._extra()}}
            info["vaults"] = {
                v: {k: x for k, x in r.items()
                    if k not in ("on_server", "gone_from_server",
                                 "rename_pending", "role", "key_generation",
                                 "members", "wrap_kinds", "id_taken",
                                 "confirmed_members", "check_members")}
                for v, r in self._extra().items()}
            info.pop("pq_published", None)       # that server had the PQ keys
            info.pop("pq_keys_seen", None)
        self.save_info(info)

    def login_known(self, url: str) -> bool:
        """Has this account logged in with a signature to the server at
        ``url`` from this device? That server then has the login's public
        key, and one that asks for it again is not believed
        (account_sync.LoginForgotten)."""
        return _login_known(self.info, url)

    @_with_lock
    def note_login_known(self, url: str) -> None:
        """This server has the login's public key. Never forgotten, also when
        the account leaves the server and comes back."""
        if not self.login_known(url):
            known = _logins_known(self.info)
            self.save_info(dict(self.info,
                                logins_known=known + [_server_name(url)]))

    @property
    def base_path(self) -> str:
        return self.vault_file().base_path

    def load_base(self):
        return self.vault_file().load_base()

    def save_base(self, data: dict, origin: dict) -> None:
        self.vault_file().save_base(data, origin)

    def check_password(self, password: str) -> bool:
        """Is this the master password? (Re-derives: 2FA reveal, delete.)"""
        try:
            account_crypto.unlock_account(self.username, password, self._secret,
                                          _read_text(_path(self.username,
                                                           KEYSET_FILE)))
            return True
        except (CryptoError, OSError):
            return False

    def change_password(self, new_password: str, before_write=None) -> None:
        """
        The same keyset under a new password, so the vault file is not
        touched. The old keyset file is replaced, not kept: a .bak of it would
        still open with the old password.

        ``before_write(sealed_keyset, login_key, login_seed)`` runs before
        anything here is written; account_sync passes one that tells the
        server. If it raises, nothing changes on this device either, so the two can never
        disagree about the password.
        """
        sealed, login, seed = account_crypto.reseal_with_new_password(
            self.username, self.keyset, new_password, self._secret,
            account_crypto.ARGON2_PASSES, account_crypto.ARGON2_MEMORY_KIB,
            account_crypto.ARGON2_LANES)
        if before_write is not None:
            before_write(sealed, login, seed)
        # Under the password scheme the stored Secret Key is sealed with the
        # password too; DPAPI does not care, but re-protecting is harmless.
        record = secret_store.protect(self._secret, self.username, new_password)
        with self.lock:                 # (not while the server was asked)
            _write_text(_path(self.username, KEYSET_FILE), sealed)
            self.change_info(secret_key=record)
        self.login_key, self.login_seed = login, seed

    @_with_lock
    def set_recovery(self, sealed_recovery: str) -> None:
        """A new recovery copy made on this device (a new phrase); the old
        copy is replaced, not kept -- a .bak of it would still open with the
        old phrase."""
        self.save_info(_replace_recovery(
            self.username, self.info, sealed_recovery,
            account_crypto.sign_recovery(self.keyset, self.username,
                                         sealed_recovery)))

    @_with_lock
    def take_recovery(self, sealed_recovery, signature) -> None:
        """The recovery copy the server has, as far as it can be believed
        (:func:`_receive_recovery`)."""
        info = _receive_recovery(self.username, self.keyset, self.info,
                                 sealed_recovery, signature)
        if info != self.info:
            self.save_info(info)

    def sealed_files(self) -> dict:
        """The sealed keyset and recovery copy, as stored -- what a server
        keeps so another device can sign in -- and the account's signature
        on the copy ("" when this device cannot vouch for it)."""
        recovery = _read_optional(_path(self.username, RECOVERY_FILE))
        signature = str(self.info.get("recovery_sig") or "")
        if not account_crypto.recovery_signed(self.keyset, self.username,
                                              recovery, signature):
            signature = ""
        return {"keyset": _read_text(_path(self.username, KEYSET_FILE)),
                "recovery": recovery, "recovery_sig": signature}


# ---------------------------------------------------------------------------
# Which servers know the account's login signature (6.0)
# ---------------------------------------------------------------------------
def _server_name(url: str) -> str:
    """A server for "logins_known": host, port and path, as
    sync_client.same_server compares them."""
    import sync_client                  # late: it is not needed to unlock
    host, port, path = sync_client.server_identity(url)
    return f"[{host}]:{port}{path}"


def _logins_known(info: dict) -> list:
    known = info.get("logins_known")
    return [k for k in known if isinstance(k, str)] \
        if isinstance(known, list) else []


def _login_known(info: dict, url: str) -> bool:
    return _server_name(url) in _logins_known(info)


def login_known_here(username: str, keyset: dict, url: str) -> bool:
    """:meth:`Account.login_known` for a sign-in: the account may be on this
    device already, and is not open yet. ``keyset`` is its open one."""
    if not account_exists(username):
        return False
    try:
        return _login_known(_open_info(username, _read_any_info(username),
                                       keyset), url)
    except ValueError:          # damaged: rather ask than pass it over
        return True


# ---------------------------------------------------------------------------
# The recovery copy
# ---------------------------------------------------------------------------
#: How many recovery copies that were replaced are remembered (their hashes).
RECOVERY_REPLACED_KEPT = 20


def _read_optional(path: str) -> str:
    try:
        return _read_text(path)
    except FileNotFoundError:
        return ""


def _copy_hash(sealed: str) -> str:
    return hashlib.sha256(sealed.encode("utf-8")).hexdigest()


def _replace_recovery(username: str, info: dict, sealed: str,
                      signature: str) -> dict:
    """``sealed`` is the account's recovery copy, by its own signature: the
    copies here before it go. Returns ``info`` with what is to be kept."""
    current = _read_optional(_path(username, RECOVERY_FILE))
    earlier = _read_optional(_path(username, EARLIER_RECOVERY_FILE))
    _write_text(_path(username, RECOVERY_FILE), sealed)
    try:
        os.remove(_path(username, EARLIER_RECOVERY_FILE))
    except FileNotFoundError:
        pass
    replaced = [h for h in info.get("recovery_replaced") or []
                if h != _copy_hash(sealed)]
    replaced += [_copy_hash(c) for c in (earlier, current)
                 if c and c != sealed and _copy_hash(c) not in replaced]
    return dict(info, recovery_sig=signature,
                recovery_replaced=replaced[-RECOVERY_REPLACED_KEPT:])


def _receive_recovery(username: str, keyset: dict, info: dict, sealed,
                      signature) -> dict:
    """
    A recovery copy from a server, which must not be able to take the user's
    way back in away. Returns ``info`` with what is to be kept.

    - One that is no recovery copy, or has a signature that is not this
      account's, is ignored; so is one that was replaced here before.
    - With the account's signature it replaces the one here (a new phrase
      was made on another device; the old phrase opens nothing any more).
    - Without a signature (an older server or app) nobody can tell a new
      phrase from junk: it is taken, and the copy from before is kept beside
      it. A recovery tries both (:func:`recover_here`).
    """
    signature = str(signature or "")
    if not account_crypto.is_recovery_copy(sealed) or (
            signature and not account_crypto.recovery_signed(
                keyset, username, sealed, signature)) or \
            _copy_hash(sealed) in (info.get("recovery_replaced") or []):
        return info
    current = _read_optional(_path(username, RECOVERY_FILE))
    earlier = _read_optional(_path(username, EARLIER_RECOVERY_FILE))
    if signature:
        if sealed == current and not earlier \
                and info.get("recovery_sig") == signature:
            return info
        return _replace_recovery(username, info, sealed, signature)
    if sealed in (current, earlier):
        return info
    if current and not earlier:
        _write_text(_path(username, EARLIER_RECOVERY_FILE), current)
    _write_text(_path(username, RECOVERY_FILE), sealed)
    return info


def recover_here(username: str, phrase: str) -> dict:
    """The keyset from the 12 words and this device's recovery copy, or the
    one from before it. CryptoError when they open neither."""
    copies = [read_recovery_copy(username)]
    copies.append(_read_optional(_path(username, EARLIER_RECOVERY_FILE)))
    problem = None
    for sealed in filter(None, copies):
        try:
            return account_crypto.recover_account(username, phrase, sealed)
        except CryptoError as e:
            problem = problem or e
    raise problem or CryptoError("There is no recovery copy of this account "
                                 "on this device.")


# ---------------------------------------------------------------------------
# Making one
# ---------------------------------------------------------------------------
class NewAccount:
    """
    An account made in memory and not yet written. The create flow shows
    the Emergency Kit and the phrase first and writes only at the end, so
    closing the window half-way leaves nothing behind.
    """

    def __init__(self, username: str, password: str, made: dict):
        self.username = username
        self._password = password
        self._made = made
        self.secret_key_text = made["secret_key_text"]
        self.recovery_phrase = made["recovery_phrase"]
        self.fingerprint = account_crypto.own_fingerprint(made["keyset"])

    def save(self) -> Account:
        username = self.username
        if account_exists(username):
            raise FileExistsError(f"There is already an account “{username}”.")
        folder = account_dir(username)
        if os.path.exists(folder):
            raise FileExistsError(
                f"A folder for “{username}” is already there ({folder}) but "
                "holds no account. Move it away to use this name.")
        made = self._made
        vault_id = account_crypto.new_vault_id()
        info = {
            "format": ACCOUNT_FORMAT,
            "username": username,
            "mode": MODE_PERSONAL,
            "created_at": vault.utc_now(),
            "public_key": account_crypto._b64(made["public_key"]),
            "personal_vault": vault_id.hex(),
            "secret_key": secret_store.protect(made["secret_key"], username,
                                               self._password),
            "server": None,
            "fingerprints_seen": {},
        }
        # This user's only, as the 2.x vault folder is on Linux: the other
        # users of the machine cannot even list whose accounts are here.
        os.makedirs(accounts_dir(), mode=0o700, exist_ok=True)
        os.mkdir(folder, 0o700)
        try:
            _write_text(os.path.join(folder, KEYSET_FILE), made["sealed_keyset"])
            _write_text(os.path.join(folder, RECOVERY_FILE),
                        made["sealed_recovery"])
            account = Account(username, info, made["keyset"], made["secret_key"],
                              made["login_key"], login_seed=made["login_seed"])
            account.save_vault({"accounts": []})
            info["recovery_sig"] = account_crypto.sign_recovery(
                made["keyset"], username, made["sealed_recovery"])
            account.save_info(info)            # last: it makes it an account
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        self._password = None
        return account


def prepare_account(username: str, password: str) -> NewAccount:
    username = vault.validate_username(username)
    if not password:
        raise ValueError("Master password is required.")
    if account_exists(username):
        raise FileExistsError(f"There is already an account “{username}”.")
    made = account_crypto.create_account(
        username, password, account_crypto.ARGON2_PASSES,
        account_crypto.ARGON2_MEMORY_KIB, account_crypto.ARGON2_LANES)
    return NewAccount(username, password, made)


# ---------------------------------------------------------------------------
# Opening one
# ---------------------------------------------------------------------------
def unlock(username: str, password: str, secret_key_text: str = None,
           forget_sealed: bool = False) -> Account:
    """
    Open an account. Raises :class:`SecretKeyNeeded` when this device does
    not hold the Secret Key and none was given, and CryptoError("Wrong
    master password or Secret Key.") for a wrong one. A Secret Key typed in
    is stored (secret_store) once it has opened the account, so it is asked
    for once per device.

    Raises :class:`SealedInfoDamaged` when account.json's sealed part does
    not open; ``forget_sealed`` (only after the user agreed) goes on
    without it. An account.json from before 5.3.7 gets its sealed part here.
    """
    info = _read_any_info(username)
    old = info["format"] == OLD_ACCOUNT_FORMAT
    sealed = _read_text(_path(username, legacy_names.KEYSET_FILE if old
                              else KEYSET_FILE))
    typed = None
    if secret_key_text:
        typed = account_crypto.parse_secret_key(secret_key_text)
        secret = typed
    else:
        try:
            secret = secret_store.unprotect(info.get("secret_key"), username,
                                            password)
        except secret_store.Unavailable:
            raise SecretKeyNeeded(username) from None
    keyset, login, seed = account_crypto.unlock_account(username, password,
                                                        secret, sealed)
    if old:
        # Right password, right Secret Key -- and an account this version
        # does not use as it is. Nothing is written until the user agrees.
        raise NeedsConversion(username)
    raw = info
    try:
        info = _open_info(username, raw, keyset)
        forgot = False
    except SealedInfoDamaged:
        if not forget_sealed:
            raise
        info, forgot = _without_sealed(raw, keyset), True
        # Which servers know the login was in it too: its own counts as one
        # that does, so that the user is asked and not passed over.
        url = (info.get("server") or {}).get("url")
        if url:
            info["logins_known"] = [_server_name(url)]
    _remove_old_files(username)
    if typed is not None:
        info = dict(info)
        info["secret_key"] = secret_store.protect(typed, username, password)
    if typed is not None or forgot:
        info = _write_info(username, info, keyset)
    info = _seal_old_info(username, raw, info, keyset)
    old_login = None
    if (info.get("convert") or {}).get("server"):
        old_login = account_crypto.login_key_for(username, password, secret,
                                                 sealed, account_crypto.OLD)
    return Account(username, info, keyset, secret, login, old_login, seed)


# ---------------------------------------------------------------------------
# An account from SecretSpace 3
# ---------------------------------------------------------------------------
def _old_vault_path(username: str, vault_id: str) -> str:
    return os.path.join(account_dir(username), VAULTS_DIR,
                        vault_id + legacy_names.VAULT_SUFFIX)


def _new_vault_path(username: str, vault_id: str) -> str:
    return os.path.join(account_dir(username), VAULTS_DIR,
                        vault_id + VAULT_SUFFIX)


def _old_files(username: str) -> list:
    """Every file of the old format in an account's folder."""
    folder = account_dir(username)
    found = [os.path.join(folder, name) for name in
             (legacy_names.KEYSET_FILE, legacy_names.RECOVERY_FILE)]
    try:
        names = os.listdir(os.path.join(folder, VAULTS_DIR))
    except OSError:
        names = []
    found += [os.path.join(folder, VAULTS_DIR, name) for name in names
              if name.endswith((legacy_names.VAULT_SUFFIX,
                                legacy_names.VAULT_SUFFIX + vault.BACKUP_SUFFIX,
                                legacy_names.VAULT_SUFFIX + vault.BASE_SUFFIX))]
    return [path for path in found if os.path.isfile(path)]


def _remove_old_files(username: str) -> None:
    """What a conversion that was interrupted after its last write left."""
    for path in _old_files(username):
        try:
            os.remove(path)
        except OSError:
            pass


def copy_account_folder(username: str, destination: str) -> str:
    """
    A copy of the account's folder as it is now, in ``destination`` -- what
    "Save a copy first" does before a conversion. The user chose to make it
    and where, so it is theirs to keep or delete. Returns the copy's path.
    """
    target = os.path.join(destination, f"{username} (before conversion)")
    if os.path.exists(target):
        raise FileExistsError(f"There is already a folder {target}.")
    shutil.copytree(account_dir(username), target)
    return target


def convert(username: str, password: str, secret_key_text: str = None) -> Account:
    """
    Write an account from SecretSpace 3 again in the current format, and
    open it. Everything is first opened the old way with the password and
    the Secret Key; nothing of the old account is touched until the new
    files are complete:

    1. the keyset, sealed again (same salt, so every device of the account
       arrives at the same new login key);
    2. the Secret Key, stored for this device the current way;
    3. every vault file and its sync base, encrypted again;
    4. the key of every vault that is on no server, wrapped again;
    5. ``account.json`` with ``"format": 2`` -- from here on the account is
       converted; then the old files are deleted.

    Stopped before 5, the old account is whole and this simply runs again.
    Stopped after it, the next unlock removes what is left of the old files.

    The recovery copy is kept as it is: it opens only with the 12 words
    (see Account.convert_recovery). A server is told at the next sync
    (account_sync).
    """
    info = _read_any_info(username)
    if info["format"] != OLD_ACCOUNT_FORMAT:
        raise ValueError(f"The account “{username}” is already converted.")
    folder = account_dir(username)
    if secret_key_text:
        secret = account_crypto.parse_secret_key(secret_key_text)
    else:
        try:
            secret = secret_store.unprotect(info.get("secret_key"), username,
                                            password)
        except secret_store.Unavailable:
            raise SecretKeyNeeded(username) from None
    made = account_crypto.convert_keyset(
        username, password, secret,
        _read_text(os.path.join(folder, legacy_names.KEYSET_FILE)))
    account = _rewrite_old_account(username, info, made["keyset"], secret,
                                   password, made["sealed_keyset"])
    account.login_key = made["login_key"]
    account.login_seed = made["login_seed"]
    if info.get("server"):
        account.old_login_key = made["old_login_key"]
    return account


def _rewrite_old_account(username: str, info: dict, keyset: dict, secret: bytes,
                         password: str, sealed_keyset: str,
                         sealed_recovery: str = None) -> Account:
    """
    Steps 2 to 5 of :func:`convert`, for an old account whose keyset is
    already open: the conversion itself, and also a recovery or a sign-in
    from a server on a device that still holds the account the old way
    (they bring ``sealed_keyset`` -- and a new ``sealed_recovery`` -- with
    them). The account comes back without login keys; the caller has them.
    """
    folder = account_dir(username)
    public = account_crypto.public_key_of(keyset)

    # Every vault, opened with its key as the old account holds it.
    extra = dict(info.get("vaults") or {})
    keys = {info["personal_vault"]: account_crypto._unb64(
        keyset["personal_vault_key"], "vault key")}
    for vault_id, record in extra.items():
        keys[vault_id] = account_crypto.unwrap_key(
            keyset, record["wrapped_key"], bytes.fromhex(vault_id), username)

    written = []
    try:
        for vault_id, key in keys.items():
            raw_id = bytes.fromhex(vault_id)
            on_server = bool(extra.get(vault_id, {}).get("on_server")) or (
                vault_id == info["personal_vault"] and bool(info.get("server")))
            for suffix in ("", vault.BASE_SUFFIX):
                source = _old_vault_path(username, vault_id) + suffix
                if not os.path.isfile(source):
                    continue
                try:
                    blob = _read_text(source)
                    data = account_crypto.decrypt_vault(key, blob, raw_id)
                except (CryptoError, OSError, ValueError):
                    # A sync base is only an aid to merging, and a vault the
                    # server has is fetched again; anything else must not be
                    # lost by converting.
                    if suffix or on_server:
                        continue
                    raise CryptoError(
                        "A vault of this account could not be read, so "
                        "nothing was converted. Open the account with "
                        "SecretSpace 3 and check its vaults.") from None
                generation = account_crypto.vault_header(blob)["key_generation"]
                origin = data.get(vault.BASE_ORIGIN_KEY) if suffix else None
                if isinstance(origin, dict):
                    # The server's copy is still in the old format: the next
                    # sync must fetch it (and upload it again), never skip it
                    # as unchanged (account_sync.AccountSync). Its own base
                    # replaces this one.
                    data[vault.BASE_ORIGIN_KEY] = dict(origin, converted=True)
                target = _new_vault_path(username, vault_id) + suffix
                _write_text(target, account_crypto.encrypt_vault(
                    key, raw_id, generation, data))
                written.append(target)

        fresh = dict(info)
        fresh["format"] = ACCOUNT_FORMAT
        fresh["converted_at"] = vault.utc_now()
        fresh["secret_key"] = secret_store.protect(secret, username, password)
        vaults = {}
        for vault_id, record in extra.items():
            record = dict(record)
            if not record.get("on_server"):
                # No server and nobody else holds this key the old way.
                record["wrapped_key"] = account_crypto.wrap_key(
                    public, keys[vault_id], bytes.fromhex(vault_id), username)
            vaults[vault_id] = record
        if extra:
            fresh["vaults"] = vaults
        if info.get("server"):
            fresh["convert"] = {"server": True}

        recovery = os.path.join(folder, legacy_names.RECOVERY_FILE)
        if sealed_recovery is not None or os.path.isfile(recovery):
            target = os.path.join(folder, RECOVERY_FILE)
            _write_text(target, sealed_recovery if sealed_recovery is not None
                        else _read_text(recovery))
            written.append(target)
        target = os.path.join(folder, KEYSET_FILE)
        _write_text(target, sealed_keyset)
        written.append(target)
        # From here on it is converted:
        fresh = _write_info(username, fresh, keyset)
    except BaseException:
        for path in written:
            try:
                os.remove(path)
            except OSError:
                pass
        raise
    _remove_old_files(username)
    return Account(username, fresh, keyset, secret)


# ---------------------------------------------------------------------------
# An account that came from a server
# ---------------------------------------------------------------------------
def stored_secret(username: str, password: str) -> bytes:
    """
    The Secret Key this device keeps for an account, or SecretKeyNeeded --
    also when it is sealed under a password that is no longer the account's
    (changed on another device), since then only the Emergency Kit helps.
    """
    info = _read_any_info(username)
    try:
        return secret_store.unprotect(info.get("secret_key"), username, password)
    except (secret_store.Unavailable, CryptoError):
        raise SecretKeyNeeded(username) from None


def server_of(username: str):
    """{"url", "ca_file"} of the server an account of this PC is on, or None;
    also while it is locked."""
    try:
        found = _read_any_info(username).get("server")
    except (ValueError, OSError):
        return None
    return found if isinstance(found, dict) and found.get("url") else None


#: How this device can get at an account's stored Secret Key while the
#: account is locked (:func:`secret_needs`).
NOTHING, OLD_PASSWORD, KIT = "nothing", "old password", "kit"


def secret_needs(username: str) -> str:
    """NOTHING: this Windows user can read it. OLD_PASSWORD: it is sealed
    under the master password that opened the account here last. KIT: it cannot
    be read at all, so it must be typed from the Emergency Kit."""
    try:
        record = _read_any_info(username).get("secret_key")
    except (ValueError, OSError):
        return KIT
    scheme = record.get("scheme") if isinstance(record, dict) else None
    if scheme == secret_store.SCHEME_PASSWORD:
        return OLD_PASSWORD
    if scheme != secret_store.SCHEME_DPAPI:
        return KIT
    try:
        secret_store.unprotect(record, username, "")
        return NOTHING
    except (secret_store.Unavailable, CryptoError):
        return KIT


def adopt_from_server(username: str, me: dict, keyset: dict, secret: bytes,
                      login_key: bytes, password: str, server: dict,
                      login_seed: bytes = None) -> Account:
    """
    Write what a server holds for an account onto this device: a new device
    signing in, or this device catching up with a password changed on
    another. ``keyset`` is ``me["keyset"]`` already opened by the caller, so
    a wrong password or Secret Key never gets this far.

    An account already here keeps its vault files (the next sync merges
    them); only its keys and the Secret Key's protection are replaced. One
    with the same name but another personal vault is someone else's, and is
    left alone.

    The server holds the account in the current format by now (account_sync
    converts it during the sign-in if no device had). A copy of it on this
    PC that is still as SecretSpace 3 left it is converted here.
    """
    vault_id = me["personal_vault"]
    if not valid_vault_id(vault_id):
        raise ValueError("The server's answer about this account cannot be "
                         "used. Nothing was changed.")
    folder = account_dir(username)
    damaged = None
    if account_exists(username):
        info = _read_any_info(username)
        if info.get("personal_vault") != vault_id:
            raise FileExistsError(
                f"This PC already has a different account called "
                f"\u201c{username}\u201d. Delete or rename it first.")
        if info["format"] == OLD_ACCOUNT_FORMAT:
            # This PC still holds it as SecretSpace 3 left it: its vault
            # files are converted with the keys that just came.
            _rewrite_old_account(username, info, keyset, secret, password,
                                 me["keyset"])
            info = _read_any_info(username)
        try:
            info = _open_info(username, info, keyset)
        except SealedInfoDamaged as e:
            damaged = e
    elif os.path.exists(folder):
        raise FileExistsError(
            f"A folder for \u201c{username}\u201d is already there ({folder}) "
            "but holds no account. Move it away to use this name.")
    else:
        os.makedirs(accounts_dir(), mode=0o700, exist_ok=True)
        os.mkdir(folder, 0o700)
        info = {"format": ACCOUNT_FORMAT, "username": username,
                "mode": MODE_PERSONAL, "created_at": vault.utc_now(),
                "personal_vault": vault_id, "fingerprints_seen": {},
                "vaults": {}}
    record = secret_store.protect(secret, username, password)
    if damaged is not None:
        # The keys that came are taken, so that the new password opens the
        # account here; the rest is for the user to decide, at the unlock.
        _write_text(os.path.join(folder, KEYSET_FILE), me["keyset"])
        _receive_recovery(username, keyset, {}, me.get("recovery"),
                          me.get("recovery_sig"))
        _write_raw(username, dict(info, server=server, secret_key=record))
        raise damaged
    info.update({"public_key": me["public_key"], "server": server,
                 "secret_key": record})
    info.pop("convert", None)       # the server is in step: nothing to tell
    _write_text(os.path.join(folder, KEYSET_FILE), me["keyset"])
    info = _receive_recovery(username, keyset, info, me.get("recovery"),
                             me.get("recovery_sig"))
    account = Account(username, info, keyset, secret, login_key,
                      login_seed=login_seed)
    account.save_info(info)                     # last: it makes it an account
    return account


def replace_keys(username: str, sealed_keyset: str, sealed_recovery: str,
                 secret: bytes, password: str, keyset: dict) -> None:
    """
    After a recovery on a PC that has the account and no server: the same
    keys under the new password and the new phrase, and the Secret Key
    stored for the new password. The vault files are not touched -- the
    keys that open them have not changed. (An account still as SecretSpace 3
    left it is converted on the way.) ``keyset`` is the open one.
    """
    info = _read_any_info(username)
    if info["format"] == OLD_ACCOUNT_FORMAT:
        _rewrite_old_account(username, info, keyset, secret, password,
                             sealed_keyset, sealed_recovery)
        return
    record = secret_store.protect(secret, username, password)
    try:
        whole = _open_info(username, info, keyset)
    except SealedInfoDamaged:
        whole = None            # said at the unlock that follows
    _write_text(_path(username, KEYSET_FILE), sealed_keyset)
    kept = _replace_recovery(
        username, whole or {}, sealed_recovery,
        account_crypto.sign_recovery(keyset, username, sealed_recovery))
    if whole is None:
        _write_raw(username, dict(info, secret_key=record))
    else:
        _write_info(username, dict(kept, secret_key=record), keyset)


def check_recovery_phrase(username: str, phrase: str) -> bool:
    """Does this phrase open the account's recovery copy? (Phase 5 recovers.)"""
    try:
        recover_here(username, phrase)
        return True
    except (CryptoError, OSError):
        return False


def read_recovery_copy(username: str) -> str:
    """The recovery copy on this device, whichever format the account is in."""
    name = legacy_names.RECOVERY_FILE \
        if account_format(username) == OLD_ACCOUNT_FORMAT else RECOVERY_FILE
    return _read_optional(_path(username, name))


def delete_account(username: str) -> None:
    """Remove the account folder. The caller has checked the password."""
    folder = account_dir(username)
    if not os.path.isfile(os.path.join(folder, ACCOUNT_FILE)):
        raise FileNotFoundError(f"There is no account “{username}” on this PC.")
    shutil.rmtree(folder)


# ---------------------------------------------------------------------------
# Emergency Kit
# ---------------------------------------------------------------------------
def write_emergency_kit(path: str, username: str, secret_key_text: str) -> None:
    """Save the kit readable by this user only: it holds the Secret Key."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(path, 0o600)             # an existing file keeps its mode
    except OSError:
        pass
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(emergency_kit_text(username, secret_key_text))


def emergency_kit_text(username: str, secret_key_text: str, created: str = "") -> str:
    """The Emergency Kit as a text file (Save Emergency Kit…)."""
    return "\n".join([
        "SecretSpace Emergency Kit",
        "=====================",
        "",
        f"Account:      {username}",
        f"Secret Key:   {secret_key_text}",
        "Server:       (none - this account is on this PC only)",
        "Master password: ______________________________",
        "",
        f"Made: {created or vault.utc_now()}",
        "",
        "You need the Secret Key and your master password to open this",
        "account on another PC, or on this one after Windows is reinstalled.",
        "Print this page or keep the file somewhere safe and offline. Do not",
        "keep it in the same place as your master password.",
        "",
        "Your 12-word recovery phrase is NOT on this page, on purpose: it",
        "opens the account on its own. Keep it apart from this kit.",
        "",
    ])
