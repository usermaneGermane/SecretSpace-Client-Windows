"""
The cryptography of SecretSpace accounts (design: DESIGN-3.0.md, and
DESIGN-RENAME.md for the two formats).

Every function is pure -- bytes and dicts in, bytes and dicts out, no files --
so the format can be pinned by tests before any screen depends on it.

The pieces, from what the user types to what opens a vault::

    master password --Argon2id(salt)--+
                                      +--HKDF--> AUK (Account Unlock Key)
    Secret Key (128 bits) ------------+   |----> Login Key (for the server)
                                          \\----> login seed (signs the login;
                                                  it never leaves the device)

    AUK            --AES-GCM--> keyset {X25519 private key, personal vault key,
                                        Ed25519 seed, recovery proof}
    personal vault key --HKDF--> ML-KEM-768 and ML-DSA-65 seeds
    X25519 + ML-KEM keys --unwrap--> the key of each further vault
    vault key      --AES-GCM--> the vault's entries

The four secrets of a keyset are random, each on its own. (In an account that
began in SecretSpace 3 the last two were once derived from the X25519 key,
and stay what they were: :func:`complete_keyset`.)

Recovery (personal accounts): a 12-word BIP39 phrase carries 128 random bits;
they make a Recovery Key that seals a second copy of the keyset.

Libraries: ``cryptography`` for AES-GCM, HKDF and X25519 (all present in the
old 3.4 that Ubuntu 22.04 ships); Argon2id from ``cryptography`` >= 44 where it
exists (Windows), else from argon2-cffi (Ubuntu's python3-argon2). Both give
the same bytes for the same inputs -- the tests hold them to it. ML-KEM-768
and ML-DSA-65 come from ``cryptography`` >= 49.

Two formats. Format 2 is what this version writes. Format 1 is what
SecretSpace 3 wrote, when the project was still called PassMan and that name
was inside every label and marker: it is read here so an account can be
converted, and written only for a vault that is still shared with someone
whose app has not been updated. What differs between them is in ``Format``;
the old names themselves are in legacy_names.py.
"""

import base64
import hashlib
import hmac
import json
import os
import struct
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                              X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import legacy_names
from bip39_words import WORDS

KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
SECRET_KEY_LEN = 16
VAULT_ID_LEN = 16

#: Argon2id cost for a new account: 64 MiB, 3 passes, 1 lane -- 0.12 s on the
#: development PC (2026), a few times that on an old laptop. Memory is what
#: makes guessing on graphics cards expensive. Stored in each keyset header, so it
#: can be raised later without breaking older files.
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PASSES = 3
ARGON2_LANES = 1
#: Refuse headers outside these: a damaged or hostile file must not make the
#: app allocate gigabytes or spin for minutes before saying "wrong password".
ARGON2_MAX_MEMORY_KIB = 1024 * 1024
ARGON2_MAX_PASSES = 20
ARGON2_MAX_LANES = 16


class CryptoError(ValueError):
    """A sentence the user can be shown: wrong password, damaged file, typo."""


class Format:
    """
    What differs between the account formats: the word every label starts
    with (a label keeps two keys made from the same secret apart), the
    markers at the start of the files, and how a Secret Key is spelled.
    The algorithms and the layouts are the same in both.
    """

    def __init__(self, number: int, prefix: str, keyset_magic: bytes,
                 keyset_version: int, vault_magic: bytes, secret_prefix: str,
                 wrap_version: int):
        self.number = number
        self.prefix = prefix
        self.keyset_magic = keyset_magic
        self.keyset_version = keyset_version
        self.vault_magic = vault_magic
        self.secret_prefix = secret_prefix
        self.wrap_version = wrap_version

    def label(self, what: str) -> bytes:
        return (self.prefix + " " + what).encode("ascii")

    def __repr__(self):
        return f"<Format {self.number}>"


#: What this version writes.
NOW = Format(2, "SecretSpace4", b"SSK4", 2, b"SSV4", "A4", 2)
#: What SecretSpace 3 wrote (see the module docstring).
OLD = Format(1, legacy_names.LABEL_PREFIX, legacy_names.KEYSET_MAGIC, 1,
             legacy_names.VAULT_MAGIC, legacy_names.SECRET_KEY_PREFIX, 1)
FORMATS = {OLD.number: OLD, NOW.number: NOW}


def format_of(number) -> Format:
    """The Format for a stored number; an unknown or missing one is OLD
    (accounts and vaults from before formats were numbered)."""
    try:
        return FORMATS.get(int(number or OLD.number), OLD)
    except (TypeError, ValueError):
        return OLD


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text, what: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except Exception:
        raise CryptoError(f"The {what} is damaged (not valid base64).") from None


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=info).derive(ikm)


# ===========================================================================
# Argon2id
# ===========================================================================
def _argon2_cryptography(secret, salt, passes, memory_kib, lanes, length):
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    return Argon2id(salt=salt, length=length, iterations=passes, lanes=lanes,
                    memory_cost=memory_kib).derive(secret)


def _argon2_cffi(secret, salt, passes, memory_kib, lanes, length):
    from argon2.low_level import Type, hash_secret_raw
    return hash_secret_raw(secret=secret, salt=salt, time_cost=passes,
                           memory_cost=memory_kib, parallelism=lanes,
                           hash_len=length, type=Type.ID)


def argon2_backends() -> dict:
    """The Argon2id implementations importable here, by name."""
    found = {}
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: F401
        found["cryptography"] = _argon2_cryptography
    except ImportError:
        pass
    try:
        from argon2.low_level import hash_secret_raw  # noqa: F401
        found["argon2-cffi"] = _argon2_cffi
    except ImportError:
        pass
    return found


def argon2id(secret: bytes, salt: bytes, passes: int = ARGON2_PASSES,
             memory_kib: int = ARGON2_MEMORY_KIB, lanes: int = ARGON2_LANES,
             length: int = KEY_LEN) -> bytes:
    backends = argon2_backends()
    if not backends:
        raise CryptoError("Argon2id is not available: install cryptography 44 "
                          "or newer, or argon2-cffi (python3-argon2).")
    return next(iter(backends.values()))(secret, salt, passes, memory_kib,
                                         lanes, length)


def _check_cost(passes, memory_kib, lanes):
    if not (1 <= passes <= ARGON2_MAX_PASSES
            and 8 * lanes <= memory_kib <= ARGON2_MAX_MEMORY_KIB
            and 1 <= lanes <= ARGON2_MAX_LANES):
        raise CryptoError("The account file asks for an unreasonable key "
                          "derivation cost; it is damaged or not SecretSpace's.")


# ===========================================================================
# Secret Key
# ===========================================================================
SECRET_KEY_PREFIX = NOW.secret_prefix
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _secret_check_char(raw: bytes, fmt: Format = NOW) -> str:
    return _B32[hashlib.sha256(fmt.label("secret key") + raw).digest()[0] % 32]


def new_secret_key() -> bytes:
    return os.urandom(SECRET_KEY_LEN)


def format_secret_key(raw: bytes) -> str:
    """
    ``A4-XXXXX-XXXXX-XXXXX-XXXXXX-XXXXXX``: 26 base32 characters for the 128
    bits plus one check character, so a mistyped character is caught as a
    typo instead of reported as a wrong password.
    """
    if len(raw) != SECRET_KEY_LEN:
        raise ValueError("a Secret Key is 16 bytes")
    body = base64.b32encode(raw).decode("ascii").rstrip("=") + _secret_check_char(raw)
    groups = [body[0:5], body[5:10], body[10:15], body[15:21], body[21:27]]
    return SECRET_KEY_PREFIX + "-" + "-".join(groups)


def parse_secret_key(text: str) -> bytes:
    """The 16 bytes of a typed Secret Key, or CryptoError saying what is wrong."""
    cleaned = "".join((text or "").split()).replace("-", "").upper()
    if not cleaned:
        raise CryptoError("Enter your Secret Key (it starts with A4-).")
    # An Emergency Kit printed by SecretSpace 3 spells the same 128 bits
    # with A3- and another check character. It stays valid.
    fmt = next((f for f in (NOW, OLD) if cleaned.startswith(f.secret_prefix)),
               None)
    if fmt is None:
        raise CryptoError("A Secret Key starts with A4- (A3- on an Emergency "
                          "Kit from SecretSpace 3); check your Emergency Kit.")
    start = fmt.secret_prefix + "-"
    body = cleaned[len(fmt.secret_prefix):]
    if len(body) != 27:
        raise CryptoError(f"A Secret Key has 27 characters after {start}; "
                          f"this one has {len(body)}.")
    bad = sorted({c for c in body if c not in _B32})
    if bad:
        hint = " (0 and 1 are never used: did you mean O or I?)" \
            if set(bad) & set("01") else ""
        raise CryptoError("A Secret Key uses only A-Z and 2-7; this one also "
                          "has " + " ".join(bad) + hint + ".")
    try:
        raw = base64.b32decode(body[:26] + "=" * 6)
    except Exception:
        raise CryptoError("That Secret Key is not valid; check it against your "
                          "Emergency Kit.") from None
    # The 26th character carries only 3 of the 128 bits; decoding ignores the
    # rest, so compare against the canonical spelling to catch a typo there.
    canonical = base64.b32encode(raw).decode("ascii")[:26]
    if canonical != body[:26] or _secret_check_char(raw, fmt) != body[26]:
        raise CryptoError("That Secret Key has a typo; check it against your "
                          "Emergency Kit.")
    return raw


# ===========================================================================
# Master password + Secret Key -> AUK, Login Key and login seed
# ===========================================================================
def _normalise(password: str) -> bytes:
    # The same password typed on Windows and on Linux (or pasted) can arrive
    # in different Unicode forms; NFKC makes them one.
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def derive_account_keys(master_password: str, secret_key: bytes, username: str,
                        salt: bytes, passes: int = ARGON2_PASSES,
                        memory_kib: int = ARGON2_MEMORY_KIB,
                        lanes: int = ARGON2_LANES, fmt: Format = NOW):
    """
    (AUK, Login Key, login seed). All need the password AND the Secret Key;
    the HKDF labels keep them independent, so a server that sees the Login
    Key learns nothing about the other two. The username is mixed in so two
    accounts with the same password and (impossibly) the same salt still
    differ.

    The login seed (6.0) is the private half of the key pair that signs a
    login. Its label is always the current format's: SecretSpace 3 had none.
    """
    if not master_password:
        raise CryptoError("Enter the master password.")
    if len(secret_key) != SECRET_KEY_LEN or len(salt) != SALT_LEN:
        raise ValueError("bad Secret Key or salt length")
    _check_cost(passes, memory_kib, lanes)
    stretched = argon2id(_normalise(master_password), salt, passes, memory_kib,
                         lanes)
    who = unicodedata.normalize("NFKC", username).encode("utf-8")
    auk = _hkdf(stretched, secret_key, fmt.label("account unlock key|") + who)
    login = _hkdf(stretched, secret_key, fmt.label("login key|") + who)
    seed = _hkdf(stretched, secret_key, NOW.label("login signature|") + who)
    return auk, login, seed


# ===========================================================================
# Sealed containers (keyset, recovery copy)
# ===========================================================================
KEYSET_MAGIC = NOW.keyset_magic
KEYSET_VERSION = NOW.keyset_version
KDF_ARGON2ID = 1        # sealed under the AUK (master password + Secret Key)
KDF_NONE = 0            # sealed under a full-strength key (the Recovery Key)
_KEYSET_HEADER = struct.Struct(">4sBBIBB16s")   # magic ver kdf mem passes lanes salt


def seal_keyset(key: bytes, keyset: dict, salt: bytes, kdf: int = KDF_ARGON2ID,
                passes: int = ARGON2_PASSES, memory_kib: int = ARGON2_MEMORY_KIB,
                lanes: int = ARGON2_LANES) -> str:
    # Always the current format: a keyset is only ever sealed again by the
    # account's own device, which has converted it.
    """
    The keyset as base64 text: a header (how to get the key back from the
    password: KDF, cost, salt) authenticated as AES-GCM associated data, so
    lowering the cost or swapping the salt in a file breaks decryption.
    """
    header = _KEYSET_HEADER.pack(KEYSET_MAGIC, KEYSET_VERSION, kdf, memory_kib,
                                 passes, lanes, salt)
    nonce = os.urandom(NONCE_LEN)
    body = json.dumps(complete_keyset(keyset), separators=(",", ":"),
                      sort_keys=True).encode()
    return _b64(header + nonce + AESGCM(key).encrypt(nonce, body, header))


def keyset_header(blob: str) -> dict:
    """What a sealed keyset says about its own key derivation -- read before
    the password is stretched, so the stored cost is the one used."""
    raw = _unb64(blob, "account file")
    if len(raw) < _KEYSET_HEADER.size + NONCE_LEN + 16:
        raise CryptoError("The account file is too short to be SecretSpace's.")
    magic, version, kdf, memory_kib, passes, lanes, salt = \
        _KEYSET_HEADER.unpack(raw[:_KEYSET_HEADER.size])
    fmt = next((f for f in (NOW, OLD) if f.keyset_magic == magic), None)
    if fmt is None:
        raise CryptoError("That is not a SecretSpace account file.")
    if version != fmt.keyset_version:
        raise CryptoError("The account file was written by a newer SecretSpace; "
                          "update this one.")
    if kdf not in (KDF_ARGON2ID, KDF_NONE):
        raise CryptoError("The account file uses an unknown key derivation.")
    if kdf == KDF_ARGON2ID:
        _check_cost(passes, memory_kib, lanes)
    return {"kdf": kdf, "memory_kib": memory_kib, "passes": passes,
            "lanes": lanes, "salt": salt, "format": fmt.number}


def keyset_format(blob: str) -> Format:
    """Which format a sealed keyset (or recovery copy) is in."""
    return format_of(keyset_header(blob)["format"])


def open_keyset(key: bytes, blob: str) -> dict:
    keyset_header(blob)                      # format errors before key errors
    raw = _unb64(blob, "account file")
    header = raw[:_KEYSET_HEADER.size]
    nonce = raw[_KEYSET_HEADER.size:_KEYSET_HEADER.size + NONCE_LEN]
    try:
        body = AESGCM(key).decrypt(nonce, raw[_KEYSET_HEADER.size + NONCE_LEN:],
                                   header)
    except Exception:
        raise CryptoError("Wrong master password or Secret Key.") from None
    return complete_keyset(json.loads(body))


def new_keyset() -> dict:
    """
    A fresh account: an X25519 key pair, the personal vault's key, the seed
    of its signing key and the secret it proves a recovery with.
    """
    private = X25519PrivateKey.generate()
    return {"x25519_private": _b64(private.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                serialization.NoEncryption())),
            "personal_vault_key": _b64(os.urandom(KEY_LEN)),
            "ed25519_seed": _b64(os.urandom(KEY_LEN)),
            "recovery_proof": _b64(os.urandom(KEY_LEN))}


def complete_keyset(keyset: dict) -> dict:
    """
    A keyset with all four secrets. One from SecretSpace 3 holds two: its
    signing key and its recovery proof were not stored but *derived* from
    the account's private key, with labels that carried the project's old
    name. Here they are derived that one last time and from then on kept in
    the keyset -- so the account's signing key, and with it everything it
    ever signed and everyone's record of it, stays what it was.
    """
    if ("ed25519_seed" in keyset and "recovery_proof" in keyset) \
            or "x25519_private" not in keyset:
        return keyset
    private = _unb64(keyset["x25519_private"], "account key")
    done = dict(keyset)
    done.setdefault("ed25519_seed", _b64(_hkdf(
        private, OLD.label("signing"), OLD.label("signing key"))))
    done.setdefault("recovery_proof", _b64(_hkdf(
        private, OLD.label("recovery proof"), OLD.label("recovery proof|v1"))))
    return done


def public_key_of(keyset: dict) -> bytes:
    private = X25519PrivateKey.from_private_bytes(
        _unb64(keyset["x25519_private"], "account key"))
    return private.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)


# ===========================================================================
# Wrapping a vault key to a member (sealed box)
# ===========================================================================
WRAP_VERSION = NOW.wrap_version


def _wrap_context(vault_id: bytes, member: str, fmt: Format = NOW) -> bytes:
    return (fmt.label("wrap|") + vault_id + b"|" +
            unicodedata.normalize("NFKC", member).encode("utf-8"))


def wrap_key(recipient_public: bytes, vault_key: bytes, vault_id: bytes,
             member: str, fmt: Format = NOW) -> str:
    """
    ``vault_key`` sealed so only ``recipient_public``'s owner can open it:
    a one-off X25519 key, HKDF over the shared secret, AES-GCM. The vault id
    and member name are associated data, so a wrapped key cannot be passed
    off as another vault's or another person's.

    ``fmt`` is the vault's format: a member whose app is still SecretSpace 3
    can only open a key wrapped the old way.
    """
    ephemeral = X25519PrivateKey.generate()
    eph_pub = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_public))
    key = _hkdf(shared, eph_pub + recipient_public, fmt.label("wrap key"))
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, vault_key,
                             _wrap_context(vault_id, member, fmt))
    return _b64(bytes([fmt.wrap_version]) + eph_pub + nonce + ct)


def wrap_format(wrapped: str) -> Format:
    """Which format a wrapped key is in (by its first byte). A hybrid wrap
    (version 3) is only ever written in the current format."""
    raw = _unb64(wrapped, "shared vault key")
    if raw[:1] == bytes([WRAP_VERSION_PQ]):
        return NOW
    return next((f for f in (NOW, OLD) if raw[:1] == bytes([f.wrap_version])),
                OLD)


def wrap_kind(wrapped: str) -> str:
    """"pq" for a hybrid (X25519 + ML-KEM-768) wrap, else "classic"."""
    try:
        raw = _unb64(wrapped, "shared vault key")
    except CryptoError:
        return "classic"
    return "pq" if raw[:1] == bytes([WRAP_VERSION_PQ]) else "classic"


def unwrap_key(keyset: dict, wrapped: str, vault_id: bytes, member: str) -> bytes:
    raw = _unb64(wrapped, "shared vault key")
    if raw[:1] == bytes([WRAP_VERSION_PQ]):
        return _unwrap_key_pq(keyset, raw, vault_id, member)
    fmt = next((f for f in (NOW, OLD) if raw[:1] == bytes([f.wrap_version])),
               None)
    if len(raw) != WRAPPED_CLASSIC_LEN or fmt is None:
        raise CryptoError("A shared vault key is damaged or from a newer SecretSpace.")
    eph_pub, nonce, ct = raw[1:33], raw[33:33 + NONCE_LEN], raw[33 + NONCE_LEN:]
    private = X25519PrivateKey.from_private_bytes(
        _unb64(keyset["x25519_private"], "account key"))
    shared = private.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = _hkdf(shared, eph_pub + public_key_of(keyset), fmt.label("wrap key"))
    try:
        return AESGCM(key).decrypt(nonce, ct,
                                   _wrap_context(vault_id, member, fmt))
    except Exception:
        raise CryptoError("This shared vault key was not made for this account "
                          "and vault.") from None


# ===========================================================================
# Post-quantum (DESIGN-PQC.md): the account's ML-KEM-768 / ML-DSA-65 keys
# and the hybrid wrap (version 3)
# ===========================================================================
#: Wrap version of a hybrid X25519 + ML-KEM-768 wrap (current format only).
WRAP_VERSION_PQ = 3
WRAPPED_CLASSIC_LEN = 1 + 32 + NONCE_LEN + KEY_LEN + 16          # 93
MLKEM_PUBLIC_LEN = 1184
MLKEM_CT_LEN = 1088
MLDSA_PUBLIC_LEN = 1952
MLDSA_SIG_LEN = 3309
ED25519_SIG_LEN = 64
WRAPPED_PQ_LEN = 1 + 32 + MLKEM_CT_LEN + NONCE_LEN + KEY_LEN + 16  # 1181


def pq_available() -> bool:
    """Does this ``cryptography`` have ML-KEM and ML-DSA (49 or newer)?"""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem  # noqa: F401
        return True
    except ImportError:
        return False


def _pq():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    except ImportError:
        raise CryptoError("Post-quantum protection needs cryptography 49 or "
                          "newer.") from None
    return mlkem, mldsa


def pq_seeds(keyset: dict):
    """
    (ML-KEM-768 seed, 64 bytes; ML-DSA-65 seed, 32 bytes), derived from the
    keyset's personal vault key -- so every device of the account has the
    same post-quantum keys without the keyset changing (DESIGN-PQC.md §3).
    """
    pvk = _unb64(keyset["personal_vault_key"], "vault key")
    salt = NOW.label("pq seed")
    return (_hkdf(pvk, salt, NOW.label("ml-kem-768"), 64),
            _hkdf(pvk, salt, NOW.label("ml-dsa-65"), 32))


def _mlkem_private(keyset: dict):
    mlkem, _ = _pq()
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(pq_seeds(keyset)[0])


def _mldsa_private(keyset: dict):
    _, mldsa = _pq()
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seeds(keyset)[1])


def mlkem_public_of(keyset: dict) -> bytes:
    """The account's ML-KEM-768 public key (1184 bytes)."""
    return _mlkem_private(keyset).public_key().public_bytes_raw()


def mldsa_public_of(keyset: dict) -> bytes:
    """The account's ML-DSA-65 public key (1952 bytes)."""
    return _mldsa_private(keyset).public_key().public_bytes_raw()


def pq_keys_message(username: str, mlkem_public: bytes, mldsa_public: bytes) -> bytes:
    """What both signatures on an account's PQ keys cover."""
    return (NOW.label("pq keys|") +
            unicodedata.normalize("NFKC", username).encode("utf-8") +
            mlkem_public + mldsa_public)


def sign_pq_keys(keyset: dict, username: str) -> dict:
    """The body of PUT /v2/me/pq-keys: both public keys, vouched for by the
    account's Ed25519 signing key (``pq_sig``) and by the new ML-DSA key
    itself (``pq_sig_mldsa``, proof of possession)."""
    mlkem_pub, mldsa_pub = mlkem_public_of(keyset), mldsa_public_of(keyset)
    message = pq_keys_message(username, mlkem_pub, mldsa_pub)
    return {"mlkem_public": _b64(mlkem_pub), "mldsa_public": _b64(mldsa_pub),
            "pq_sig": sign(keyset, message),
            "pq_sig_mldsa": _b64(_mldsa_private(keyset).sign(message))}


def verify_pq_keys(signing_key: bytes, username: str, fields: dict):
    """
    (ML-KEM public, ML-DSA public) from another account's published fields,
    or CryptoError. Both signatures must hold: Ed25519 by ``signing_key``
    (the account's key this device already has) and ML-DSA-65 by the
    published ML-DSA key.
    """
    _, mldsa = _pq()
    try:
        mlkem_pub = base64.b64decode(fields.get("mlkem_public") or "", validate=True)
        mldsa_pub = base64.b64decode(fields.get("mldsa_public") or "", validate=True)
        sig = base64.b64decode(fields.get("pq_sig") or "", validate=True)
        sig_mldsa = base64.b64decode(fields.get("pq_sig_mldsa") or "", validate=True)
    except Exception:
        raise CryptoError("The post-quantum keys are damaged.") from None
    if (len(mlkem_pub), len(mldsa_pub), len(sig), len(sig_mldsa)) != \
            (MLKEM_PUBLIC_LEN, MLDSA_PUBLIC_LEN, ED25519_SIG_LEN, MLDSA_SIG_LEN):
        raise CryptoError("The post-quantum keys have the wrong length.")
    message = pq_keys_message(username, mlkem_pub, mldsa_pub)
    if not verify(signing_key, message, _b64(sig)):
        raise CryptoError("The post-quantum keys are not signed by the "
                          "account's signing key.")
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(mldsa_pub).verify(sig_mldsa, message)
    except Exception:
        raise CryptoError("The post-quantum keys' ML-DSA signature does not "
                          "hold.") from None
    return mlkem_pub, mldsa_pub


def sign_pq(keyset: dict, message: bytes) -> str:
    """ML-DSA-65 signature (3309 bytes, base64) by the account's PQ key --
    step 2a: ``key_sig_pq`` next to the Ed25519 ``key_sig``. ML-DSA signing
    is randomised, so two signatures over one message differ; both verify."""
    return _b64(_mldsa_private(keyset).sign(message))


def verify_pq(mldsa_public: bytes, message: bytes, signature: str) -> bool:
    """Did the owner of ``mldsa_public`` (ML-DSA-65) sign ``message``?
    Never raises: junk, a wrong length or no PQ library is simply no."""
    try:
        _, mldsa = _pq()
        raw = base64.b64decode(signature, validate=True)
        if len(raw) != MLDSA_SIG_LEN or len(mldsa_public) != MLDSA_PUBLIC_LEN:
            return False
        mldsa.MLDSA65PublicKey.from_public_bytes(mldsa_public).verify(raw, message)
        return True
    except Exception:
        return False


def _pq_wrap_key(ss_k: bytes, ss_x: bytes, eph_pub: bytes, ct: bytes,
                 x_pub: bytes, mlkem_pub: bytes) -> bytes:
    return _hkdf(ss_k + ss_x,
                 eph_pub + ct + x_pub + hashlib.sha256(mlkem_pub).digest(),
                 NOW.label("wrap key pq"))


def wrap_key_pq(recipient_x_pub: bytes, recipient_mlkem_pub: bytes,
                vault_key: bytes, vault_id: bytes, member: str,
                fmt: Format = NOW) -> str:
    """
    ``vault_key`` sealed with a hybrid X25519 + ML-KEM-768 wrap (version 3,
    1181 bytes): it stays secret while either algorithm stands. Only in the
    current format; the wrap context (vault id + member) is the classic one.
    """
    if fmt is not NOW:
        raise ValueError("A post-quantum wrap is only written in the current "
                         "format.")
    if len(recipient_mlkem_pub) != MLKEM_PUBLIC_LEN or len(recipient_x_pub) != 32:
        raise CryptoError("The member's keys have the wrong length.")
    mlkem, _ = _pq()
    ephemeral = X25519PrivateKey.generate()
    eph_pub = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_x_pub))
    ss_k, ct = mlkem.MLKEM768PublicKey.from_public_bytes(
        recipient_mlkem_pub).encapsulate()
    key = _pq_wrap_key(ss_k, ss_x, eph_pub, ct, recipient_x_pub,
                       recipient_mlkem_pub)
    nonce = os.urandom(NONCE_LEN)
    sealed = AESGCM(key).encrypt(nonce, vault_key,
                                 _wrap_context(vault_id, member, NOW))
    return _b64(bytes([WRAP_VERSION_PQ]) + eph_pub + ct + nonce + sealed)


def _unwrap_key_pq(keyset: dict, raw: bytes, vault_id: bytes, member: str) -> bytes:
    if len(raw) != WRAPPED_PQ_LEN:
        raise CryptoError("A shared vault key is damaged or from a newer SecretSpace.")
    eph_pub = raw[1:33]
    ct = raw[33:33 + MLKEM_CT_LEN]
    nonce = raw[33 + MLKEM_CT_LEN:33 + MLKEM_CT_LEN + NONCE_LEN]
    sealed = raw[33 + MLKEM_CT_LEN + NONCE_LEN:]
    private = X25519PrivateKey.from_private_bytes(
        _unb64(keyset["x25519_private"], "account key"))
    ss_x = private.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    kem = _mlkem_private(keyset)
    try:
        ss_k = kem.decapsulate(ct)
    except Exception:
        raise CryptoError("A shared vault key is damaged.") from None
    key = _pq_wrap_key(ss_k, ss_x, eph_pub, ct, public_key_of(keyset),
                       kem.public_key().public_bytes_raw())
    try:
        return AESGCM(key).decrypt(nonce, sealed,
                                   _wrap_context(vault_id, member, NOW))
    except Exception:
        raise CryptoError("This shared vault key was not made for this account "
                          "and vault.") from None


def _digits(digest: bytes) -> str:
    digits = str(int.from_bytes(digest[:12], "big") % 10 ** 24).zfill(24)
    return " ".join(digits[i:i + 4] for i in range(0, 24, 4))


def fingerprint(public_key: bytes) -> str:
    """Six groups of four digits, read aloud before the first share."""
    return _digits(hashlib.sha256(NOW.label("fingerprint") + public_key).digest())


def fingerprint_v2(public_key: bytes, signing_key: bytes, mlkem_public: bytes,
                   mldsa_public: bytes) -> str:
    """
    SecretSpace 5.0 (DESIGN-PQC.md §14 item 6): SHA-256 over
    label("fingerprint v2") + X25519 + Ed25519 + ML-KEM-768 + ML-DSA-65
    public keys, in the same 6 x 4 digits.
    """
    return _digits(hashlib.sha256(
        NOW.label("fingerprint v2") + bytes(public_key) + bytes(signing_key)
        + bytes(mlkem_public) + bytes(mldsa_public)).digest())


def account_fingerprint(public_key: bytes, signing_key: bytes,
                        mlkem_public: bytes = None,
                        mldsa_public: bytes = None) -> str:
    """
    The fingerprint two people compare before the first share: it covers
    all of an account's public keys, so one check vouches for the keys a
    vault key is wrapped to *and* the keys the account signs with.

    From 5.0 on it is :func:`fingerprint_v2`, over the post-quantum keys
    too. An account without post-quantum keys (an app older than 4.15 that
    never published them) still has the first one, over X25519 + Ed25519,
    which is also what that older app shows.
    """
    if mlkem_public and mldsa_public:
        return fingerprint_v2(public_key, signing_key, mlkem_public,
                              mldsa_public)
    return fingerprint(public_key + signing_key)


def own_fingerprint(keyset: dict) -> str:
    """This account's fingerprint as its owner reads it out: version 2 (with
    the post-quantum keys, which are derived from the keyset)."""
    if not pq_available():
        return account_fingerprint(public_key_of(keyset), signing_key_of(keyset))
    return account_fingerprint(public_key_of(keyset), signing_key_of(keyset),
                               mlkem_public_of(keyset), mldsa_public_of(keyset))


# ===========================================================================
# Signing (the change log, phase 4)
# ===========================================================================
def _signing_private(keyset: dict) -> Ed25519PrivateKey:
    seed = _unb64(complete_keyset(keyset)["ed25519_seed"], "signing key")
    return Ed25519PrivateKey.from_private_bytes(seed)


def signing_key_of(keyset: dict) -> bytes:
    """The public half of the account's signing key (32 bytes)."""
    return _signing_private(keyset).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(keyset: dict, message: bytes) -> str:
    return _b64(_signing_private(keyset).sign(message))


def verify(signing_key: bytes, message: bytes, signature: str) -> bool:
    """Did the owner of ``signing_key`` sign ``message``? Never raises."""
    try:
        Ed25519PublicKey.from_public_bytes(signing_key).verify(
            base64.b64decode(signature, validate=True), message)
        return True
    except Exception:
        return False


# ===========================================================================
# What a login, a new password and a recovery sign (6.0, DESIGN-SEC-6.0.md)
# ===========================================================================
#: What is signed for. LOGIN by the login seed's key; the other two, which
#: change how the account logs in, by the account's signing key.
LOGIN, LOGIN_KEY, RECOVER = "login", "login key", "recover"


def login_message(what: str, username: str, nonce: str, certificate: str,
                  origin: str, extra: str = "-") -> bytes:
    """
    The bytes a server checks: they name the account, a one-time number and
    the server this device is really connected to (the SHA-256 of the
    certificate it sees there, and its address), so that a signature given
    to one server is worth nothing at another. No field may hold a line end:
    it could pass for the next one.
    """
    fields = (f"SecretSpace 6 {what}", username, nonce, certificate, origin,
              extra)
    if any(c in field for field in fields for c in "\r\n"):
        raise CryptoError("The login cannot be signed: one of its details has "
                          "a line end in it.")
    return "\n".join(fields).encode("utf-8")


def login_public_of(login_seed: bytes) -> str:
    """The public half of the login's key pair, as a server gets it."""
    return _b64(Ed25519PrivateKey.from_private_bytes(login_seed).public_key()
                .public_bytes(serialization.Encoding.Raw,
                              serialization.PublicFormat.Raw))


def sign_login(login_seed: bytes, message: bytes) -> str:
    return _b64(Ed25519PrivateKey.from_private_bytes(login_seed).sign(message))


def recover_extra(login_public: str, sealed_keyset: str,
                  sealed_recovery: str) -> str:
    """The last field of a recovery's message: all that it replaces."""
    return " ".join((login_public, *(
        hashlib.sha256(text.encode("utf-8")).hexdigest()
        for text in (sealed_keyset, sealed_recovery))))


# ===========================================================================
# A vault's entries under its own key
# ===========================================================================
VAULT_MAGIC = NOW.vault_magic
VAULT_VERSION = 1
_VAULT_HEADER = struct.Struct(">4sB16sI")        # magic ver vault-id key-generation


def new_vault_id() -> bytes:
    return os.urandom(VAULT_ID_LEN)


def encrypt_vault(vault_key: bytes, vault_id: bytes, key_generation: int,
                  data: dict, fmt: Format = NOW) -> str:
    header = _VAULT_HEADER.pack(fmt.vault_magic, VAULT_VERSION, vault_id,
                                key_generation)
    nonce = os.urandom(NONCE_LEN)
    body = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return _b64(header + nonce + AESGCM(vault_key).encrypt(nonce, body, header))


def vault_header(blob: str) -> dict:
    raw = _unb64(blob, "vault")
    if len(raw) < _VAULT_HEADER.size + NONCE_LEN + 16:
        raise CryptoError("The vault file is too short to be a SecretSpace vault.")
    magic, version, vault_id, generation = _VAULT_HEADER.unpack(
        raw[:_VAULT_HEADER.size])
    fmt = next((f for f in (NOW, OLD) if f.vault_magic == magic), None)
    if fmt is None:
        raise CryptoError("That is not a SecretSpace vault.")
    if version != VAULT_VERSION:
        raise CryptoError("The vault was written by a newer SecretSpace; update "
                          "this one.")
    return {"vault_id": vault_id, "key_generation": generation,
            "format": fmt.number}


def decrypt_vault(vault_key: bytes, blob: str, expect_vault_id: bytes = None) -> dict:
    """
    The vault's data. ``expect_vault_id`` refuses a file that decrypts but
    belongs to another vault -- the header is authenticated, so it cannot be
    edited to pass.
    """
    head = vault_header(blob)
    if expect_vault_id is not None and not hmac.compare_digest(
            head["vault_id"], expect_vault_id):
        raise CryptoError("That file belongs to a different vault.")
    raw = _unb64(blob, "vault")
    header = raw[:_VAULT_HEADER.size]
    nonce = raw[_VAULT_HEADER.size:_VAULT_HEADER.size + NONCE_LEN]
    try:
        body = AESGCM(vault_key).decrypt(
            nonce, raw[_VAULT_HEADER.size + NONCE_LEN:], header)
    except Exception:
        raise CryptoError("The vault could not be decrypted: wrong key, or the "
                          "file is damaged.") from None
    return json.loads(body)


# ===========================================================================
# A vault's name, as the server keeps it
# ===========================================================================
#: Longest vault name, in characters and in UTF-8 bytes (the server's limit).
VAULT_NAME_CHARS = 60
VAULT_NAME_BYTES = 200


def new_vault_key() -> bytes:
    return os.urandom(KEY_LEN)


def _name_key(vault_key: bytes, vault_id: bytes, fmt: Format = NOW) -> bytes:
    # Its own key, so a name and the vault's entries never share one.
    return _hkdf(vault_key, vault_id, fmt.label("vault name"))


def seal_vault_name(vault_key: bytes, vault_id: bytes, name: str,
                    fmt: Format = NOW) -> str:
    """
    ``name`` under the vault's key, for the server: it lists an account's
    vaults without learning what they are called. Bound to the vault id, so
    one vault's name cannot be shown as another's.
    """
    raw = name.encode("utf-8")
    if not raw or len(raw) > VAULT_NAME_BYTES:
        raise CryptoError("A vault name must be 1 to 200 bytes long.")
    nonce = os.urandom(NONCE_LEN)
    return _b64(nonce + AESGCM(_name_key(vault_key, vault_id, fmt)).encrypt(
        nonce, raw, vault_id))


def open_vault_name(vault_key: bytes, vault_id: bytes, sealed: str) -> str:
    raw = _unb64(sealed, "vault name")
    if len(raw) < NONCE_LEN + 1 + 16:
        raise CryptoError("The vault's name is damaged.")
    # A sealed name carries no marker of its format; the vault's key opens
    # it under exactly one of the two labels.
    for fmt in (NOW, OLD):
        try:
            return AESGCM(_name_key(vault_key, vault_id, fmt)).decrypt(
                raw[:NONCE_LEN], raw[NONCE_LEN:], vault_id).decode("utf-8")
        except Exception:
            continue
    raise CryptoError("The vault's name could not be read: wrong key, or "
                      "it is damaged.")


# ===========================================================================
# The sealed part of account.json (accounts.py, SEC-48)
# ===========================================================================
#: How the part is sealed; stored beside it and bound into it.
ACCOUNT_INFO_VERSION = 1


def _account_info_context(username: str) -> bytes:
    # A sealed part put into another account's file does not open there.
    return b"SecretSpace4 account file\x00v%d\x00" % ACCOUNT_INFO_VERSION \
        + unicodedata.normalize("NFKC", username).encode("utf-8")


def _account_info_key(keyset: dict) -> bytes:
    """From the personal vault's key, which only an unlocked account has and
    which stays the same when the password or the phrase changes."""
    return _hkdf(_unb64(keyset["personal_vault_key"], "vault key"), b"",
                 b"SecretSpace4 account file key|v1")


def seal_account_info(keyset: dict, username: str, info: dict) -> dict:
    """What account.json keeps about vaults, contacts and settings, as
    {"v", "nonce", "ciphertext"}."""
    nonce = os.urandom(NONCE_LEN)
    plain = json.dumps(info, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")).encode("utf-8")
    return {"v": ACCOUNT_INFO_VERSION, "nonce": _b64(nonce),
            "ciphertext": _b64(AESGCM(_account_info_key(keyset)).encrypt(
                nonce, plain, _account_info_context(username)))}


def open_account_info(keyset: dict, username: str, sealed) -> dict:
    """CryptoError for anything but what :func:`seal_account_info` made for
    this account."""
    damaged = CryptoError("The sealed part of the account file is damaged.")
    if not isinstance(sealed, dict) or sealed.get("v") != ACCOUNT_INFO_VERSION:
        raise damaged
    try:
        plain = AESGCM(_account_info_key(keyset)).decrypt(
            _unb64(sealed.get("nonce"), "account file"),
            _unb64(sealed.get("ciphertext"), "account file"),
            _account_info_context(username))
        info = json.loads(plain.decode("utf-8"))
    except (InvalidTag, ValueError, TypeError):
        raise damaged from None
    if not isinstance(info, dict):
        raise damaged
    return info


# ===========================================================================
# The 12-word recovery phrase (BIP39, English)
# ===========================================================================
PHRASE_WORDS = 12
_INDEX = {w: i for i, w in enumerate(WORDS)}


def entropy_to_phrase(entropy: bytes) -> str:
    """BIP39: 128 bits + the first 4 bits of their SHA-256 -> 12 words."""
    if len(entropy) != 16:
        raise ValueError("a 12-word phrase holds 16 bytes")
    bits = int.from_bytes(entropy, "big") << 4 | hashlib.sha256(entropy).digest()[0] >> 4
    return " ".join(WORDS[(bits >> (11 * (PHRASE_WORDS - 1 - i))) & 0x7FF]
                    for i in range(PHRASE_WORDS))


def new_recovery_phrase() -> str:
    return entropy_to_phrase(os.urandom(16))


def phrase_to_entropy(phrase: str) -> bytes:
    """The 16 bytes behind a typed phrase, or CryptoError naming the problem."""
    words = (phrase or "").lower().split()
    if len(words) != PHRASE_WORDS:
        raise CryptoError(f"The recovery phrase has {PHRASE_WORDS} words; "
                          f"{len(words)} were entered.")
    unknown = [f"{n}. \u201c{w}\u201d" for n, w in enumerate(words, 1)
               if w not in _INDEX]
    if unknown:
        raise CryptoError("Not in the word list: " + ", ".join(unknown) +
                          ". Check the spelling against your paper.")
    bits = 0
    for w in words:
        bits = bits << 11 | _INDEX[w]
    entropy = (bits >> 4).to_bytes(16, "big")
    if hashlib.sha256(entropy).digest()[0] >> 4 != bits & 0xF:
        raise CryptoError("Those words are all in the list, but not in this "
                          "order: two may be swapped or one replaced.")
    return entropy


def recovery_key(phrase: str, username: str, fmt: Format = NOW) -> bytes:
    """
    The key that seals the recovery copy of the keyset. No slow KDF: the
    phrase is 128 random bits, already beyond guessing.
    """
    who = unicodedata.normalize("NFKC", username).encode("utf-8")
    return _hkdf(phrase_to_entropy(phrase), fmt.label("recovery"),
                 fmt.label("recovery key|") + who)


# ===========================================================================
# One account, end to end
# ===========================================================================
def create_account(username: str, master_password: str,
                   passes: int = ARGON2_PASSES,
                   memory_kib: int = ARGON2_MEMORY_KIB,
                   lanes: int = ARGON2_LANES) -> dict:
    """
    Everything a new account needs, made on this device. The caller shows
    ``secret_key_text`` (Emergency Kit) and ``recovery_phrase`` once, stores
    the sealed blobs, and keeps ``login_key`` and ``login_seed`` only to
    register with a server.
    """
    secret = new_secret_key()
    salt = os.urandom(SALT_LEN)
    auk, login, seed = derive_account_keys(master_password, secret, username,
                                           salt, passes, memory_kib, lanes)
    keyset = new_keyset()
    phrase = new_recovery_phrase()
    return {
        "keyset": keyset,
        "public_key": public_key_of(keyset),
        "secret_key": secret,
        "secret_key_text": format_secret_key(secret),
        "recovery_phrase": phrase,
        "login_key": login,
        "login_seed": seed,
        "sealed_keyset": seal_keyset(auk, keyset, salt, KDF_ARGON2ID, passes,
                                     memory_kib, lanes),
        "sealed_recovery": seal_recovery(phrase, username, keyset),
    }


def unlock_account(username: str, master_password: str, secret_key: bytes,
                   sealed_keyset: str):
    """
    (keyset, login key, login seed) from the master password and the Secret
    Key, in whichever format the keyset is sealed. The login key is the one
    of that format -- what a server that holds this keyset expects.
    """
    head = keyset_header(sealed_keyset)
    if head["kdf"] != KDF_ARGON2ID:
        raise CryptoError("That is a recovery copy, not the account file.")
    auk, login, seed = derive_account_keys(
        master_password, secret_key, username, head["salt"], head["passes"],
        head["memory_kib"], head["lanes"], format_of(head["format"]))
    return open_keyset(auk, sealed_keyset), login, seed


def convert_keyset(username: str, master_password: str, secret_key: bytes,
                   sealed_keyset: str) -> dict:
    """
    A keyset from SecretSpace 3 (format 1), sealed again in the current
    format. The salt and the cost are KEPT: with the same password and Secret
    Key every device of the account then arrives at the same new login key
    on its own, so whichever converts first can tell the server, and the
    others find it already done.

    Returns {"keyset", "sealed_keyset", "login_key" (the new one),
    "old_login_key" (what the server still expects until it is told),
    "login_seed"}.
    """
    head = keyset_header(sealed_keyset)
    if head["kdf"] != KDF_ARGON2ID:
        raise CryptoError("That is a recovery copy, not the account file.")
    cost = (head["passes"], head["memory_kib"], head["lanes"])
    keyset, old_login, _ = unlock_account(username, master_password,
                                          secret_key, sealed_keyset)
    auk, login, seed = derive_account_keys(master_password, secret_key,
                                           username, head["salt"], *cost)
    return {"keyset": keyset,
            "sealed_keyset": seal_keyset(auk, keyset, head["salt"],
                                         KDF_ARGON2ID, *cost),
            "login_key": login, "old_login_key": old_login,
            "login_seed": seed}


def login_key_for(username: str, master_password: str, secret_key: bytes,
                  sealed_keyset: str, fmt: Format) -> bytes:
    """The login key this keyset's password and salt give in ``fmt``."""
    head = keyset_header(sealed_keyset)
    return derive_account_keys(master_password, secret_key, username,
                               head["salt"], head["passes"],
                               head["memory_kib"], head["lanes"], fmt)[1]


def seal_recovery(phrase: str, username: str, keyset: dict) -> str:
    """The keyset under a recovery phrase: the account's recovery copy."""
    return seal_keyset(recovery_key(phrase, username), keyset, bytes(SALT_LEN),
                       KDF_NONE, 0, 0, 0)


def recovery_message(username: str, sealed_recovery: str) -> bytes:
    """What ``recovery_sig`` covers: whose recovery copy, and which one."""
    return json.dumps([NOW.label("recovery copy").decode("ascii"), username,
                       hashlib.sha256(sealed_recovery.encode("utf-8")).hexdigest()],
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign_recovery(keyset: dict, username: str, sealed_recovery: str) -> str:
    """
    ``recovery_sig``: the account vouches for a recovery copy it just made,
    so its other devices know it from junk a server made up. Ed25519 only,
    so that every device can check it (an iPhone before iOS 26 has no
    ML-DSA): it protects no secret, the copy opens with the phrase alone.
    """
    return sign(keyset, recovery_message(username, sealed_recovery))


def recovery_signed(keyset: dict, username: str, sealed_recovery: str,
                    signature: str) -> bool:
    """Is ``signature`` this account's own over this recovery copy?"""
    return verify(signing_key_of(keyset),
                  recovery_message(username, sealed_recovery), signature)


#: No recovery copy is near this long (one is under 1 KB).
MAX_RECOVERY_CHARS = 16 * 1024


def is_recovery_copy(sealed) -> bool:
    """Does this look like a recovery copy? (Whether it opens, only the 12
    words can tell.)"""
    if not isinstance(sealed, str) or len(sealed) > MAX_RECOVERY_CHARS:
        return False
    try:
        return keyset_header(sealed)["kdf"] == KDF_NONE
    except CryptoError:
        return False


def vault_key_id(vault_id: str, vault_key: bytes) -> str:
    """A vault key's name in the list of keys a vault has had
    (accounts.Account.key_is_old). It says nothing about the key."""
    return hashlib.sha256(NOW.label("vault key id|") + vault_id.encode("ascii")
                          + vault_key).hexdigest()[:32]


def recovery_proof(keyset: dict) -> bytes:
    """
    What a device shows the server to prove it opened the account's keyset
    (with the recovery phrase) before it may set a new password there: a
    random secret of its own in the keyset, so it reveals nothing about the
    other keys. The server keeps only its hash. (For an account from
    SecretSpace 3 it is the value that version derived from the private key,
    so the server's check still holds after a conversion.)
    """
    return _unb64(complete_keyset(keyset)["recovery_proof"], "recovery proof")


def recover_account(username: str, phrase: str, sealed_recovery: str) -> dict:
    """The keyset from the recovery phrase alone (personal accounts)."""
    head = keyset_header(sealed_recovery)
    if head["kdf"] != KDF_NONE:
        raise CryptoError("That is the account file, not its recovery copy.")
    try:
        return open_keyset(recovery_key(phrase, username,
                                        format_of(head["format"])),
                           sealed_recovery)
    except CryptoError as e:
        if "Wrong master password" in str(e):
            raise CryptoError("That recovery phrase is not the one for this "
                              "account.") from None
        raise


def reseal_with_new_password(username: str, keyset: dict, new_password: str,
                             secret_key: bytes, passes: int = ARGON2_PASSES,
                             memory_kib: int = ARGON2_MEMORY_KIB,
                             lanes: int = ARGON2_LANES):
    """
    After a recovery or a password change: the same keyset (so every wrapped
    vault key still opens) under a new password, with a fresh salt.
    Returns (sealed keyset, new login key, new login seed).
    """
    salt = os.urandom(SALT_LEN)
    auk, login, seed = derive_account_keys(new_password, secret_key, username,
                                           salt, passes, memory_kib, lanes)
    return seal_keyset(auk, keyset, salt, KDF_ARGON2ID, passes, memory_kib,
                       lanes), login, seed
