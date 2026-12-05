"""
Post-quantum protection, step 1 (DESIGN-PQC.md): the account's ML-KEM-768 /
ML-DSA-65 keys derived from its keyset, their signed publication, the hybrid
wrap (version 3), and the sync rules for when a hybrid wrap is written --
the crypto on its own, then end to end through the test copy of the server.
"""

import base64
import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                              X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import account_crypto as ac
import account_sync
import accounts
from account_crypto import CryptoError
from sync_client import SyncError

from test_account_sync import (PW, TOKEN, alice, cheap_argon2, device,  # noqa: F401
                               new_account, secretspace_server, server)
from test_account_vaults import reconcile, sync_all, sync_vault
from test_account_sharing import (add_entry, bob, rotate, share,  # noqa: F401
                                  team, with_server)

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                       "pq-vectors.json")


def hkdf(ikm, salt, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=info).derive(ikm)


def unb64(text):
    return base64.b64decode(text)


# ===========================================================================
# A. The account's PQ keys
# ===========================================================================
def test_the_seeds_are_hkdf_of_the_personal_vault_key_as_designed():
    ks = ac.new_keyset()
    pvk = unb64(ks["personal_vault_key"])
    kem, dsa = ac.pq_seeds(ks)
    assert kem == hkdf(pvk, b"SecretSpace4 pq seed", b"SecretSpace4 ml-kem-768", 64)
    assert dsa == hkdf(pvk, b"SecretSpace4 pq seed", b"SecretSpace4 ml-dsa-65", 32)


def test_the_public_keys_come_from_the_seeds_and_only_from_the_vault_key():
    ks = ac.new_keyset()
    kem, dsa = ac.pq_seeds(ks)
    assert ac.mlkem_public_of(ks) == mlkem.MLKEM768PrivateKey.from_seed_bytes(
        kem).public_key().public_bytes_raw()
    assert ac.mldsa_public_of(ks) == mldsa.MLDSA65PrivateKey.from_seed_bytes(
        dsa).public_key().public_bytes_raw()
    assert len(ac.mlkem_public_of(ks)) == 1184
    assert len(ac.mldsa_public_of(ks)) == 1952
    # Every device of the account computes the same keys ...
    assert ac.mlkem_public_of(json.loads(json.dumps(ks))) == ac.mlkem_public_of(ks)
    # ... from the personal vault key, never from the X25519 key (Shor).
    other_x = dict(ks, x25519_private=ac.new_keyset()["x25519_private"])
    assert ac.mlkem_public_of(other_x) == ac.mlkem_public_of(ks)
    other_v = dict(ks, personal_vault_key=ac.new_keyset()["personal_vault_key"])
    assert ac.mlkem_public_of(other_v) != ac.mlkem_public_of(ks)
    assert ac.mldsa_public_of(other_v) != ac.mldsa_public_of(ks)


def test_published_keys_verify_and_every_tampering_is_refused():
    ks, other = ac.new_keyset(), ac.new_keyset()
    fields = ac.sign_pq_keys(ks, "alex")
    signing = ac.signing_key_of(ks)
    assert ac.verify_pq_keys(signing, "alex", fields) == (
        ac.mlkem_public_of(ks), ac.mldsa_public_of(ks))
    # NFKC: the same name in another Unicode form is the same name
    fields_n = ac.sign_pq_keys(ks, "ﬁancé")
    ac.verify_pq_keys(signing, "fiancé", fields_n)

    def flipped(name, at=3):
        raw = bytearray(unb64(fields[name]))
        raw[at] ^= 1
        return dict(fields, **{name: base64.b64encode(bytes(raw)).decode()})

    for bad in (flipped("mlkem_public"), flipped("mldsa_public"),
                flipped("pq_sig"), flipped("pq_sig_mldsa", 200),
                dict(fields, mlkem_public=ac.sign_pq_keys(other, "alex")["mlkem_public"]),
                dict(fields, pq_sig=""), {}):
        with pytest.raises(CryptoError):
            ac.verify_pq_keys(signing, "alex", bad)
    with pytest.raises(CryptoError):
        ac.verify_pq_keys(signing, "alexa", fields)
    with pytest.raises(CryptoError):
        ac.verify_pq_keys(ac.signing_key_of(other), "alex", fields)


def test_the_ed25519_signature_is_over_the_designed_message():
    ks = ac.new_keyset()
    fields = ac.sign_pq_keys(ks, "alex")
    message = (b"SecretSpace4 pq keys|alex" + ac.mlkem_public_of(ks) +
               ac.mldsa_public_of(ks))
    assert ac.pq_keys_message("alex", ac.mlkem_public_of(ks),
                              ac.mldsa_public_of(ks)) == message
    assert ac.verify(ac.signing_key_of(ks), message, fields["pq_sig"])
    mldsa.MLDSA65PublicKey.from_public_bytes(ac.mldsa_public_of(ks)).verify(
        unb64(fields["pq_sig_mldsa"]), message)


# ===========================================================================
# B. The hybrid wrap
# ===========================================================================
def _wrap(ks, member="alex", vault_id=None, key=None):
    vault_id = vault_id or ac.new_vault_id()
    key = key or ac.new_vault_key()
    return ac.wrap_key_pq(ac.public_key_of(ks), ac.mlkem_public_of(ks), key,
                          vault_id, member), vault_id, key


def test_a_hybrid_wrap_round_trips_and_is_version_3_of_1181_bytes():
    ks = ac.new_keyset()
    wrapped, vault_id, key = _wrap(ks)
    raw = unb64(wrapped)
    assert len(raw) == 1181 == ac.WRAPPED_PQ_LEN and raw[0] == 3
    assert ac.unwrap_key(ks, wrapped, vault_id, "alex") == key
    assert ac.wrap_kind(wrapped) == "pq"
    assert ac.wrap_format(wrapped) is ac.NOW


def test_the_hybrid_key_is_derived_exactly_as_designed():
    """An independent unwrap from the layout in DESIGN-PQC.md §4."""
    ks = ac.new_keyset()
    wrapped, vault_id, key = _wrap(ks, "Mária")
    raw = unb64(wrapped)
    eph, ct, nonce, sealed = raw[1:33], raw[33:1121], raw[1121:1133], raw[1133:]
    x_pub = ac.public_key_of(ks)
    kem_pub = ac.mlkem_public_of(ks)
    ss_x = X25519PrivateKey.from_private_bytes(unb64(ks["x25519_private"])) \
        .exchange(X25519PublicKey.from_public_bytes(eph))
    ss_k = mlkem.MLKEM768PrivateKey.from_seed_bytes(ac.pq_seeds(ks)[0]).decapsulate(ct)
    k = hkdf(ss_k + ss_x, eph + ct + x_pub + hashlib.sha256(kem_pub).digest(),
             b"SecretSpace4 wrap key pq")
    aad = b"SecretSpace4 wrap|" + vault_id + "|Mária".encode()
    assert AESGCM(k).decrypt(nonce, sealed, aad) == key


def test_a_hybrid_wrap_opens_only_for_its_account_vault_and_member():
    ks = ac.new_keyset()
    wrapped, vault_id, key = _wrap(ks)
    with pytest.raises(CryptoError):
        ac.unwrap_key(ks, wrapped, vault_id, "alexa")
    with pytest.raises(CryptoError):
        ac.unwrap_key(ks, wrapped, ac.new_vault_id(), "alex")
    with pytest.raises(CryptoError):
        ac.unwrap_key(ac.new_keyset(), wrapped, vault_id, "alex")
    # A keyset with the same X25519 key but another vault key (so other
    # ML-KEM keys): the X25519 half alone opens nothing.
    half = dict(ks, personal_vault_key=ac.new_keyset()["personal_vault_key"])
    with pytest.raises(CryptoError):
        ac.unwrap_key(half, wrapped, vault_id, "alex")


@pytest.mark.parametrize("at", [0, 1, 32, 33, 600, 1120, 1121, 1132, 1133, 1180])
def test_any_changed_byte_of_a_hybrid_wrap_is_refused(at):
    ks = ac.new_keyset()
    wrapped, vault_id, _ = _wrap(ks)
    raw = bytearray(unb64(wrapped))
    raw[at] ^= 0x40
    with pytest.raises(CryptoError):
        ac.unwrap_key(ks, base64.b64encode(bytes(raw)).decode(), vault_id, "alex")
    with pytest.raises(CryptoError):
        ac.unwrap_key(ks, base64.b64encode(bytes(raw[:-1])).decode(), vault_id, "alex")


def test_hybrid_is_only_written_in_the_current_format():
    ks = ac.new_keyset()
    with pytest.raises(ValueError):
        ac.wrap_key_pq(ac.public_key_of(ks), ac.mlkem_public_of(ks),
                       ac.new_vault_key(), ac.new_vault_id(), "alex", ac.OLD)


def test_classic_wraps_are_unchanged_in_both_formats():
    ks = ac.new_keyset()
    for fmt, version in ((ac.NOW, 2), (ac.OLD, 1)):
        vault_id, key = ac.new_vault_id(), ac.new_vault_key()
        wrapped = ac.wrap_key(ac.public_key_of(ks), key, vault_id, "alex", fmt)
        raw = unb64(wrapped)
        assert len(raw) == 93 and raw[0] == version
        assert ac.wrap_kind(wrapped) == "classic"
        assert ac.wrap_format(wrapped) is fmt
        assert ac.unwrap_key(ks, wrapped, vault_id, "alex") == key


# ===========================================================================
# C. The vectors every port is held to
# ===========================================================================
@pytest.fixture(scope="module")
def vectors():
    with open(VECTORS, encoding="utf-8") as f:
        return json.load(f)


def test_the_deterministic_vectors_are_what_this_code_makes(vectors):
    assert vectors["pq_keys"]
    for v in vectors["pq_keys"]:
        ks = v["keyset"]
        kem, dsa = ac.pq_seeds(ks)
        assert (base64.b64encode(kem).decode(), base64.b64encode(dsa).decode()) \
            == (v["mlkem_seed"], v["mldsa_seed"])
        fields = ac.sign_pq_keys(ks, v["username"])
        assert fields["mlkem_public"] == v["mlkem_public"]
        assert fields["mldsa_public"] == v["mldsa_public"]
        assert fields["pq_sig"] == v["pq_sig"]          # Ed25519: deterministic
        assert base64.b64encode(ac.pq_keys_message(
            v["username"], unb64(v["mlkem_public"]),
            unb64(v["mldsa_public"]))).decode() == v["message"]
        ac.verify_pq_keys(unb64(v["signing_key"]), v["username"], v)
    for v in vectors["pq_key_messages"]:
        message = account_sync.key_message(v["vault_hex"], v["generation"],
                                           v["member"], v["wrapped"], v["signer"])
        assert base64.b64encode(message).decode() == v["message"]
        assert ac.sign(vectors["pq_keys"][0]["keyset"], message) == v["signature"]


def test_every_vector_wrap_opens_and_every_bad_one_is_refused(vectors):
    assert len(vectors["pq_wraps"]) >= 6
    for v in vectors["pq_wraps"]:
        assert ac.unwrap_key(v["keyset"], v["wrapped"], unb64(v["vault_id"]),
                             v["member"]) == unb64(v["vault_key"])
    for v in vectors["pq_wrap_errors"]:
        with pytest.raises(CryptoError):
            ac.unwrap_key(v["keyset"], v["wrapped"], unb64(v["vault_id"]),
                          v["member"])
    for v in vectors["pq_keys_bad"]:
        with pytest.raises(CryptoError):
            ac.verify_pq_keys(unb64(v["signing_key"]), v["username"], v["fields"])


# ===========================================================================
# D. Sync: the switch, publishing, contacts
# ===========================================================================
def server_record(server, name):
    path = server.accounts._account_path(name)
    with open(path, encoding="utf-8") as f:
        return json.load(f), path


def wraps_on_server(server, vault_id):
    path = os.path.join(server.accounts.vaults.root, vault_id, "members.json")
    with open(path, encoding="utf-8") as f:
        members = json.load(f)["members"]
    return {name: unb64(m["wrapped_key"]) for name, m in members.items()}


def without_pq1(monkeypatch):
    real = account_sync.AccountServer.health

    def health(self):
        found = dict(real(self))
        found["features"] = [f for f in found.get("features", []) if f != "pq1"]
        return found
    monkeypatch.setattr(account_sync.AccountServer, "health", health)


def pq_on(device, account, where):
    device(where)
    assert account_sync.set_pq_protection(account, True) == "published"
    device("a")


@pytest.fixture
def carol(server, device, alice):                       # noqa: F811
    """Device c: carol, an account that stays classic."""
    device("c")
    account = new_account("carol").save()
    assert account_sync.connect(account, server.url, "", TOKEN) == "created"
    sync_all(account)
    device("a")
    return account


def test_the_switch_is_off_by_default_and_nothing_is_published(server, alice):
    assert not alice.pq_enabled and not alice.pq_ready
    sync_all(alice)
    assert server_record(server, "alice")[0].get("mlkem_public", "") == ""
    assert with_server(alice, lambda s: s.me())["mlkem_public"] == ""


def test_turning_it_on_publishes_once(server, alice, monkeypatch):
    assert account_sync.set_pq_protection(alice, True) == "published"
    assert alice.pq_enabled and alice.pq_published and alice.pq_ready
    record = server_record(server, "alice")[0]
    assert record["mlkem_public"] == base64.b64encode(
        ac.mlkem_public_of(alice.keyset)).decode()
    puts = []
    real = account_sync.AccountServer.put_pq_keys
    monkeypatch.setattr(account_sync.AccountServer, "put_pq_keys",
                        lambda self, f: (puts.append(1), real(self, f)))
    sync_all(alice)
    sync_all(alice)
    assert puts == []                         # the server has them: not again
    # ... and the server refuses other keys for the account
    with pytest.raises(SyncError):
        with_server(alice, lambda s: s.put_pq_keys(
            ac.sign_pq_keys(ac.new_keyset(), "alice")))
    # Turning it off only stops new hybrid wraps to oneself; the keys stay.
    assert account_sync.set_pq_protection(alice, False) == "off"
    assert not alice.pq_ready and alice.pq_published


def test_a_server_without_pq1_keeps_the_switch_off(server, alice, monkeypatch):
    without_pq1(monkeypatch)
    with pytest.raises(SyncError, match="post-quantum"):
        account_sync.set_pq_protection(alice, True)
    assert not alice.pq_enabled
    assert server_record(server, "alice")[0].get("mlkem_public", "") == ""


def test_an_account_on_no_server_just_stores_the_choice(device):
    account = new_account("solo").save()
    assert account_sync.set_pq_protection(account, True) == "stored"
    assert accounts.unlock("solo", PW).pq_enabled
    assert not account.pq_published


def test_the_switch_on_publishes_at_the_next_sync_when_set_offline(server, alice):
    alice.set_pq_enabled(True)               # e.g. turned on, then a sync
    assert not alice.pq_published
    sync_all(alice)
    assert alice.pq_published
    assert server_record(server, "alice")[0]["mlkem_public"]


def test_a_contacts_pq_keys_are_checked_and_remembered(server, device, alice,
                                                         bob, carol):
    pq_on(device, bob, "b")
    keys = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    assert keys["mlkem_public"] == ac.mlkem_public_of(bob.keyset)
    assert keys["mldsa_public"] == ac.mldsa_public_of(bob.keyset)
    account_sync.trust_contact(alice, keys, True)
    assert alice.contact("bob")["mlkem_public"] == ac.mlkem_public_of(bob.keyset)
    plain = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "carol"))
    assert plain["mlkem_public"] is None and not plain["pq_warning"]


def test_a_forged_pq_signature_means_no_pq_keys(server, device, alice, bob):
    pq_on(device, bob, "b")
    record, path = server_record(server, "bob")
    # A server that swaps in its own ML-KEM key (and signs with its own
    # ML-DSA key) cannot make bob's Ed25519 key vouch for it.
    fake = ac.new_keyset()
    forged = ac.sign_pq_keys(fake, "bob")
    record.update(mlkem_public=forged["mlkem_public"],
                  mldsa_public=forged["mldsa_public"],
                  pq_sig_mldsa=forged["pq_sig_mldsa"])
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    keys = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    assert keys["mlkem_public"] is None and keys["pq_warning"]
    account_sync.trust_contact(alice, keys, True)
    assert alice.contact("bob")["mlkem_public"] is None


def test_changed_pq_keys_of_a_known_contact_are_a_change(server, device, alice, bob):
    pq_on(device, bob, "b")
    keys = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    account_sync.trust_contact(alice, keys, True)
    record, path = server_record(server, "bob")
    for k in ("mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"):
        record[k] = ""                      # PQ keys gone: a downgrade
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f)
    again = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    assert again["status"] == "changed" and not again["verified"]


# ===========================================================================
# E. Sync: which wraps are written
# ===========================================================================
def test_own_vaults_are_hybrid_only_when_the_switch_is_on(server, alice):
    classic = alice.create_vault("Before").hex
    sync_all(alice)
    assert wraps_on_server(server, classic)["alice"][0] == 2
    account_sync.set_pq_protection(alice, True)
    made = alice.create_vault("After").hex
    assert ac.wrap_kind(alice.vault_record(made)["wrapped_key"]) == "pq"
    sync_all(alice)
    raw = wraps_on_server(server, made)["alice"]
    assert raw[0] == 3 and len(raw) == 1181
    assert ac.wrap_kind(alice.vault_record(classic)["wrapped_key"]) == "classic"
    # both still open and sync
    for vault_id in (classic, made):
        add_entry(alice, vault_id, "Site " + vault_id[:4])
        sync_vault(alice, vault_id)


def test_a_vault_made_here_goes_classic_to_a_server_without_pq1(
        server, alice, monkeypatch):
    account_sync.set_pq_protection(alice, True)
    made = alice.create_vault("Box").hex
    assert ac.wrap_kind(alice.vault_record(made)["wrapped_key"]) == "pq"
    without_pq1(monkeypatch)
    sync_all(alice)
    assert wraps_on_server(server, made)["alice"][0] == 2
    assert alice.vault_file(made).load() == {"accounts": []}


def test_share_writes_hybrid_to_a_pq_contact_and_classic_to_others(
        server, device, alice, bob, carol):
    pq_on(device, bob, "b")
    vault_id = alice.create_vault("Team").hex
    add_entry(alice, vault_id, "Router")
    sync_all(alice)
    share(alice, vault_id, "bob")
    share(alice, vault_id, "carol")
    wraps = wraps_on_server(server, vault_id)
    assert wraps["bob"][0] == 3 and len(wraps["bob"]) == 1181
    assert wraps["carol"][0] == 2 and len(wraps["carol"]) == 93
    for who, account in (("b", bob), ("c", carol)):
        device(who)
        sync_all(account)
        assert [e["site"] for e in account.vault_file(vault_id).load()["accounts"]] \
            == ["Router"]
    device("a")
    shown = {m["username"]: m["wrap"] for m in with_server(
        alice, lambda s: account_sync.list_members(alice, s, vault_id))}
    assert shown == {"alice": "classic", "bob": "pq", "carol": "classic"}


def test_a_server_without_pq1_gets_classic_wraps(server, device, alice, bob,
                                                monkeypatch):
    pq_on(device, bob, "b")
    vault_id = alice.create_vault("Team").hex
    sync_all(alice)
    alice_seen = with_server(alice, lambda s: account_sync.lookup_contact(alice, s, "bob"))
    assert alice_seen["mlkem_public"]
    without_pq1(monkeypatch)
    share(alice, vault_id, "bob")
    assert wraps_on_server(server, vault_id)["bob"][0] == 2


def test_upgrade_is_offered_only_when_everyone_is_ready_and_rotates_hybrid(
        server, device, team):
    alice, bob, vault_id = team
    offered = lambda: with_server(alice, lambda s: account_sync.pq_upgrade_offered(  # noqa: E731
        alice, s, vault_id))
    assert not offered()                    # nobody has PQ keys
    account_sync.set_pq_protection(alice, True)
    assert not offered()                    # bob has none
    pq_on(device, bob, "b")
    assert offered()
    # Not for bob (an editor), and not once alice's switch is off.
    device("b")
    assert not with_server(bob, lambda s: account_sync.pq_upgrade_offered(
        bob, s, vault_id))
    device("a")
    alice.set_pq_enabled(False)
    assert not offered()
    alice.set_pq_enabled(True)
    # Old classic wraps still open meanwhile.
    assert ac.wrap_kind(alice.vault_record(vault_id)["wrapped_key"]) == "classic"
    add_entry(alice, vault_id, "Printer")
    sync_vault(alice, vault_id)
    # Pressing it is Change key, which now writes hybrid wraps for everyone.
    rotate(alice, vault_id)
    wraps = wraps_on_server(server, vault_id)
    assert {n: (w[0], len(w)) for n, w in wraps.items()} == \
        {"alice": (3, 1181), "bob": (3, 1181)}
    assert not offered()
    device("b")
    sync_all(bob)
    assert sorted(e["site"] for e in bob.vault_file(vault_id).load()["accounts"]) \
        == ["Printer", "Router"]
    assert ac.wrap_kind(bob.vault_record(vault_id)["wrapped_key"]) == "pq"


def test_rotate_stays_classic_for_a_member_without_pq_keys(server, device, team,
                                                          carol):
    alice, bob, vault_id = team
    account_sync.set_pq_protection(alice, True)
    share(alice, vault_id, "carol")
    pq_on(device, bob, "b")
    assert not with_server(alice, lambda s: account_sync.pq_upgrade_offered(
        alice, s, vault_id))
    rotate(alice, vault_id)
    wraps = wraps_on_server(server, vault_id)
    assert (wraps["alice"][0], wraps["bob"][0], wraps["carol"][0]) == (3, 3, 2)
    device("c")
    sync_all(carol)
    assert [e["site"] for e in carol.vault_file(vault_id).load()["accounts"]] \
        == ["Router"]


def test_the_members_window_marks(server, device, team):
    import sharing_ui
    alice, bob, vault_id = team
    assert sharing_ui.member_detail({"role": "owner", "me": True, "verified": False,
                                     "wrap": "pq"}) == "Owner  ·  post-quantum"
    assert sharing_ui.member_detail({"role": "editor", "me": False, "verified": True,
                                     "wrap": ""}) == \
        "Editor  ·  fingerprint checked on this PC"
    members, offered = with_server(alice, lambda s: sharing_ui._listing(
        alice, s, vault_id))
    assert {m["username"]: m["wrap"] for m in members} == \
        {"alice": "classic", "bob": "classic"}
    assert offered is False


def test_the_settings_line_says_what_the_switch_does(server, alice):
    import dialogs
    assert dialogs.pq_hint(alice).startswith("Off.")
    account_sync.set_pq_protection(alice, True)
    assert "protected against quantum" in dialogs.pq_hint(alice)


def test_an_old_format_vault_never_gets_a_hybrid_wrap(device):
    """A vault still in the SecretSpace 3 format keeps classic wraps in that
    format, even with the switch on (a member may still run SecretSpace 3)."""
    account = new_account("olda").save()
    account.set_pq_enabled(True)
    account.set_pq_published(True)
    assert account.pq_ready
    key, vault_id = ac.new_vault_key(), ac.new_vault_id()
    wrapped = account.wrap_for_self(key, vault_id, fmt=ac.OLD)
    assert unb64(wrapped)[0] == 1 and ac.wrap_format(wrapped) is ac.OLD
    assert unb64(account.wrap_for_self(key, vault_id))[0] == 3
    assert ac.unwrap_key(account.keyset, wrapped, vault_id, "olda") == key


# ===========================================================================
# F. The server's "wrap" per member (/members), and the fallback without it
# ===========================================================================
def without_wrap_field(monkeypatch):
    """The server answers /members as one from before it listed "wrap"."""
    real = account_sync.AccountServer.members

    def members(self, vault_id):
        found = dict(real(self, vault_id))
        found["members"] = [{k: v for k, v in m.items() if k != "wrap"}
                            for m in found.get("members") or []]
        return found
    monkeypatch.setattr(account_sync.AccountServer, "members", members)


def marks(account, vault_id):
    return {m["username"]: m["wrap"] for m in with_server(
        account, lambda s: account_sync.list_members(account, s, vault_id))}


def offered_to(account, vault_id):
    return with_server(account, lambda s: account_sync.pq_upgrade_offered(
        account, s, vault_id))


def test_the_servers_wrap_field_marks_every_member(server, device, team, carol):
    alice, bob, vault_id = team
    account_sync.set_pq_protection(alice, True)
    pq_on(device, bob, "b")
    share(alice, vault_id, "carol")
    rotate(alice, vault_id)                 # alice + bob hybrid, carol classic
    alice.mark_vault(vault_id, wrap_kinds={})       # forget what this PC wrote
    assert marks(alice, vault_id) == {"alice": "pq", "bob": "pq",
                                      "carol": "classic"}
    # bob's device wrapped nothing, and still sees everyone's
    device("b")
    sync_all(bob)
    assert marks(bob, vault_id) == {"alice": "pq", "bob": "pq",
                                    "carol": "classic"}


def test_after_the_upgrade_every_member_shows_pq(server, device, team):
    alice, bob, vault_id = team
    account_sync.set_pq_protection(alice, True)
    pq_on(device, bob, "b")
    assert marks(alice, vault_id) == {"alice": "classic", "bob": "classic"}
    assert offered_to(alice, vault_id)
    rotate(alice, vault_id)
    alice.mark_vault(vault_id, wrap_kinds={})       # the server's word only
    assert marks(alice, vault_id) == {"alice": "pq", "bob": "pq"}
    assert not offered_to(alice, vault_id)
    device("b")
    sync_all(bob)
    assert marks(bob, vault_id) == {"alice": "pq", "bob": "pq"}


def test_the_server_field_wins_over_what_this_pc_remembers(server, device, team):
    alice, bob, vault_id = team
    account_sync.set_pq_protection(alice, True)
    pq_on(device, bob, "b")
    # A stale local note says bob is pq; the server says classic.
    alice.mark_vault(vault_id, wrap_kinds={"bob": "pq"})
    assert marks(alice, vault_id)["bob"] == "classic"
    assert offered_to(alice, vault_id)


def test_without_the_field_only_this_pcs_knowledge_counts(server, device, team,
                                                           monkeypatch):
    alice, bob, vault_id = team
    account_sync.set_pq_protection(alice, True)
    pq_on(device, bob, "b")
    rotate(alice, vault_id)
    without_wrap_field(monkeypatch)
    assert marks(alice, vault_id) == {"alice": "pq", "bob": "pq"}   # wrote them
    assert not offered_to(alice, vault_id)
    alice.mark_vault(vault_id, wrap_kinds={})
    assert marks(alice, vault_id) == {"alice": "pq", "bob": ""}     # unknown
    assert offered_to(alice, vault_id)          # unknown counts as not pq
    device("b")
    sync_all(bob)
    assert marks(bob, vault_id) == {"alice": "", "bob": "pq"}


def test_an_empty_server_wrap_is_unknown_not_this_pcs_guess(server, device, team,
                                                             monkeypatch):
    alice, bob, vault_id = team
    account_sync.set_pq_protection(alice, True)
    pq_on(device, bob, "b")
    rotate(alice, vault_id)
    real = account_sync.AccountServer.members

    def members(self, vid):
        found = dict(real(self, vid))
        found["members"] = [dict(m, wrap="") if m["username"] == "bob" else m
                            for m in found["members"]]
        return found
    monkeypatch.setattr(account_sync.AccountServer, "members", members)
    assert alice.vault_record(vault_id)["wrap_kinds"]["bob"] == "pq"
    assert marks(alice, vault_id)["bob"] == ""
    assert offered_to(alice, vault_id)
