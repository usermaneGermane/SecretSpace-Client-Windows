"""
SEC-48: account.json keeps vault names, contacts and settings sealed; what a
damaged file, a failed migration and an older file do.
"""

import base64
import json
import os

import pytest

import account_crypto
import account_sync
import accounts
import ai_access
import browser_access
import cli
import cli_agent
import vault
from account_crypto import CryptoError
from test_account_sharing import bob, share                         # noqa: F401
from test_account_sync import (PW, alice, cheap_argon2, device,     # noqa: F401
                               server)
from test_account_vaults import sync_all

NEW_PW = "another long password"
#: Every readable key of the file.
READABLE = {"format", "username", "personal_vault", "secret_key", "server",
            "sealed"}


def path(username="alice"):
    return accounts._path(username, accounts.ACCOUNT_FILE)


def raw(username="alice"):
    with open(path(username), encoding="utf-8") as f:
        return json.load(f)


def content(username="alice"):
    with open(path(username), "rb") as f:
        return f.read()


def put(info, username="alice"):
    with open(path(username), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2, sort_keys=True)


def as_5_3_6(account):
    """account.json as 5.3.6 wrote it: everything readable, format 2."""
    put(dict(account.info, format=2), account.username)


@pytest.fixture
def acc():
    """An account with a further vault, a contact and settings."""
    new = accounts.prepare_account("alice", PW)
    account = new.save()
    account.kit = new.secret_key_text
    account.phrase = new.recovery_phrase
    account.box = account.create_vault("Divorce papers").hex
    account.remember_contact("bob-the-lawyer", b"P" * 32, b"S" * 32, True)
    ai_access.allow_vault(account, account.box, True)
    ai_access.set_enabled(account, True)
    browser_access.set_enabled(account, True)
    return account


SECRETS = ("Divorce", "bob", "fingerprint", "verified", "ai_", "browser",
           "wrapped", "public_key", "mode")


def assert_hidden(text, box):
    """No secret in the file's ``text``. Encrypted data is random letters, and
    those spell "bob" now and then: in them, decoded, only whole secrets are
    looked for, which chance does not write."""
    info = json.loads(text)
    for data in (info["sealed"]["nonce"], info["sealed"]["ciphertext"],
                 info["secret_key"].get("blob")):
        if data:
            assert data in text
            text = text.replace(data, "")
            plain = base64.b64decode(data, validate=True)
            for whole in ("Divorce papers", "bob-the-lawyer", "fingerprint", box):
                assert whole.encode() not in plain, whole
    for word in SECRETS + (box,):
        assert word not in text, word


# --- what the file shows -------------------------------------------------------
def test_only_what_the_unlock_needs_is_readable(acc):
    info = raw()
    assert set(info) == READABLE and info["format"] == 3
    assert set(info["sealed"]) == {"v", "nonce", "ciphertext"}
    assert_hidden(content().decode(), acc.box)
    again = accounts.unlock("alice", PW)
    assert again.info == acc.info
    assert again.vault_file(acc.box).name == "Divorce papers"
    assert again.contact("bob-the-lawyer")["verified"]


def test_what_counts_as_hidden(acc):
    """Random letters that spell a short word do; a secret that is only
    encoded, or stands beside the encrypted data, does not."""
    info = raw()
    lucky = base64.b64encode(base64.b64decode("xbob") * 9).decode()
    assert "bob" in lucky
    assert_hidden(json.dumps(
        dict(info, sealed=dict(info["sealed"], ciphertext=lucky))), acc.box)
    encoded = base64.b64encode(json.dumps(acc.info).encode()).decode()
    for bad in (dict(info, sealed=dict(info["sealed"], ciphertext=encoded)),
                dict(info, server="bob")):
        with pytest.raises(AssertionError):
            assert_hidden(json.dumps(bad), acc.box)


def test_a_field_nobody_thought_of_is_sealed(acc):
    acc.save_info(dict(acc.info, made_up_later={"who": "bob"}))
    assert set(raw()) == READABLE
    assert accounts.unlock("alice", PW).info["made_up_later"] == {"who": "bob"}


def test_every_write_has_a_nonce_of_its_own(acc):
    seen = set()
    for _ in range(3):
        acc.save_info(acc.info)
        seen.add(raw()["sealed"]["nonce"])
    assert len(seen) == 3


def test_the_seal_is_this_accounts_and_this_labels(acc):
    sealed = raw()["sealed"]
    opened = account_crypto.open_account_info(acc.keyset, "alice", sealed)
    assert "Divorce papers" in json.dumps(opened)
    assert not set(opened) & READABLE                   # nothing twice
    other = accounts.prepare_account("mallory", PW).save()
    for keyset, name in ((other.keyset, "alice"), (acc.keyset, "mallory")):
        with pytest.raises(CryptoError):
            account_crypto.open_account_info(keyset, name, sealed)
    # The key is the vault key's child, not the vault key or the logs' key.
    assert account_crypto._account_info_key(acc.keyset) not in (
        acc._vault_key, account_crypto._hkdf(acc._vault_key, b"",
                                             b"SecretSpace AI log"))


def test_a_password_change_and_a_recovery_keep_it(acc):
    acc.change_password(NEW_PW)
    again = accounts.unlock("alice", NEW_PW)
    assert again.contact("bob-the-lawyer")["verified"]
    import recovery
    account, _ = recovery.prepare(
        recovery.open_with_phrase("alice", acc.phrase), PW).save()
    assert account.contact("bob-the-lawyer")["verified"]
    assert account.vault_file(acc.box).name == "Divorce papers"
    assert set(raw()) == READABLE


# --- the file of 5.3.6 and older -------------------------------------------------
def test_an_old_file_is_sealed_at_the_next_unlock(acc):
    as_5_3_6(acc)
    assert b"Divorce" in content()
    account = accounts.unlock("alice", PW)
    assert set(raw()) == READABLE and b"Divorce" not in content()
    assert dict(account.info) == dict(acc.info)
    assert accounts.unlock("alice", PW).info == acc.info
    # No copy of the readable file is left anywhere.
    for folder, _, names in os.walk(accounts.accounts_dir()):
        for name in names:
            with open(os.path.join(folder, name), "rb") as f:
                assert b"Divorce" not in f.read(), name


def test_a_sealed_file_is_not_written_again(acc):
    before = content()
    accounts.unlock("alice", PW)
    assert content() == before


@pytest.mark.parametrize("failure", ["write", "seal", "check", "raced"])
def test_a_failed_migration_keeps_the_old_file(acc, monkeypatch, failure):
    as_5_3_6(acc)
    before = content()

    def full(*a, **k):
        raise OSError("disk full")
    if failure == "write":
        monkeypatch.setattr(vault.os, "replace", full)
    elif failure == "seal":
        monkeypatch.setattr(account_crypto, "seal_account_info", full)
    elif failure == "check":        # it opens, and holds something else
        real = account_crypto.open_account_info
        monkeypatch.setattr(account_crypto, "open_account_info",
                            lambda *a: dict(real(*a), vaults={}))
    else:
        real_read, reads = accounts._read_any_info, []

        def raced(username):
            reads.append(1)
            info = real_read(username)
            return info if len(reads) == 1 else dict(info, server={"url": "x"})
        monkeypatch.setattr(accounts, "_read_any_info", raced)
    account = accounts.unlock("alice", PW)
    assert account.vault_file(acc.box).name == "Divorce papers"
    assert account.contact("bob-the-lawyer")["verified"]
    assert content() == before
    assert not [n for n in os.listdir(accounts.account_dir("alice"))
                if n.startswith(".tmp")]
    monkeypatch.undo()


def test_a_migration_that_failed_is_done_by_the_next_change(acc, monkeypatch):
    as_5_3_6(acc)
    with monkeypatch.context() as m:
        m.setattr(accounts, "_seal_old_info", lambda u, r, info, k: info)
        account = accounts.unlock("alice", PW)
    assert raw()["format"] == 2
    account.create_vault("Second")
    assert set(raw()) == READABLE
    assert accounts.unlock("alice", PW).contact("bob-the-lawyer")


def test_a_wrong_password_seals_nothing(acc):
    as_5_3_6(acc)
    before = content()
    with pytest.raises(CryptoError):
        accounts.unlock("alice", PW + "x")
    assert content() == before


def test_the_kit_typed_for_an_old_file_seals_it_too(acc):
    as_5_3_6(acc)
    put({k: v for k, v in raw().items() if k != "secret_key"})
    account = accounts.unlock("alice", PW, acc.kit)
    assert set(raw()) == READABLE
    assert account.contact("bob-the-lawyer")["verified"]


def test_an_older_version_refuses_the_file(acc):
    """5.3.6 took formats 1 and 2 and says "made by a newer SecretSpace" for
    any other: it must not open the account as one without contacts."""
    assert raw()["format"] not in (1, 2)
    assert accounts.account_format("alice") == 2        # the account's own


# --- damaged or tampered: said, never "no contacts" ------------------------------
def flip(sealed, field):
    import base64
    data = bytearray(base64.b64decode(sealed[field]))
    data[0] ^= 1
    return dict(sealed, **{field: base64.b64encode(bytes(data)).decode()})


def damage(kind, info):
    sealed = info["sealed"]
    return {
        "ciphertext": lambda: dict(info, sealed=flip(sealed, "ciphertext")),
        "nonce": lambda: dict(info, sealed=flip(sealed, "nonce")),
        "short nonce": lambda: dict(info, sealed=dict(sealed, nonce="")),
        "version": lambda: dict(info, sealed=dict(sealed, v=2)),
        "no version": lambda: dict(info, sealed={
            k: v for k, v in sealed.items() if k != "v"}),
        "not base64": lambda: dict(info, sealed=dict(sealed, ciphertext="?")),
        "a number": lambda: dict(info, sealed=dict(sealed, ciphertext=5)),
        "empty": lambda: dict(info, sealed={}),
        "null": lambda: dict(info, sealed=None),
        "gone": lambda: {k: v for k, v in info.items() if k != "sealed"},
        "gone, readable instead": lambda: dict(
            {k: v for k, v in info.items() if k != "sealed"},
            fingerprints_seen={}, vaults={}),
        "called format 2": lambda: dict(info, format=2,
                                        sealed=flip(sealed, "ciphertext"),
                                        fingerprints_seen={}, vaults={}),
    }[kind]()


KINDS = ["ciphertext", "nonce", "short nonce", "version", "no version",
         "not base64", "a number", "empty", "null", "gone",
         "gone, readable instead", "called format 2"]


@pytest.mark.parametrize("kind", KINDS)
def test_damage_is_reported_and_nothing_is_written(acc, kind):
    put(damage(kind, raw()))
    before = content()
    for more in ({}, {"secret_key_text": acc.kit}):
        with pytest.raises(accounts.SealedInfoDamaged) as e:
            accounts.unlock("alice", PW, **more)
        assert not isinstance(e.value, CryptoError)     # not a wrong password
        assert "contacts" in str(e.value)
    assert content() == before
    with pytest.raises(CryptoError):                    # that comes first
        accounts.unlock("alice", PW + "x", forget_sealed=True)
    assert content() == before


def test_the_part_of_another_account_is_damage(acc):
    accounts.prepare_account("mallory", PW).save()
    put(dict(raw(), sealed=raw("mallory")["sealed"]))
    with pytest.raises(accounts.SealedInfoDamaged):
        accounts.unlock("alice", PW)


def test_a_contact_written_beside_the_sealed_part_is_none(acc):
    put(dict(raw(), fingerprints_seen={"eve": dict(
        acc.info["fingerprints_seen"]["bob-the-lawyer"])}, ai_enabled=False,
        vaults={}))
    account = accounts.unlock("alice", PW)
    assert account.contact("eve") is None
    assert account.contact("bob-the-lawyer")["verified"]
    assert ai_access.is_enabled(account) and account.info == acc.info


def test_going_on_without_it_is_the_users_choice(acc):
    vault.add_account(data := {"accounts": []}, "Bank", "me", "pw")
    acc.save_vault(data)
    broken = damage("ciphertext", raw())
    put(broken)
    account = accounts.unlock("alice", PW, forget_sealed=True)
    assert [a["site"] for a in account.load_vault()["accounts"]] == ["Bank"]
    assert account.vault_ids() == [account.personal_id]
    assert account.contact("bob-the-lawyer") is None
    assert not ai_access.is_enabled(account)
    assert not browser_access.is_enabled(account)
    assert account.info["public_key"] == acc.info["public_key"]
    # Kept, sealed as it was: the key of a vault on no server is in it.
    assert raw()["sealed_damaged"] == broken["sealed"]
    assert os.path.exists(acc.vault_file(acc.box).path)
    # Said once: from here on the account opens as any other.
    account.create_vault("New")
    again = accounts.unlock("alice", PW)
    assert again.info["sealed_damaged"] == broken["sealed"]
    assert len(again.vault_ids()) == 2


def test_forget_does_nothing_to_a_file_that_opens(acc):
    before = content()
    assert accounts.unlock("alice", PW, forget_sealed=True).info == acc.info
    assert content() == before


# --- the other readers and writers -------------------------------------------------
def test_a_recovery_with_damage_changes_the_keys_and_then_says_so(acc):
    put(damage("ciphertext", raw()))
    broken = raw()["sealed"]
    sealed, _, _ = account_crypto.reseal_with_new_password(
        "alice", acc.keyset, NEW_PW, acc._secret, 1, 1024, 1)
    accounts.replace_keys("alice", sealed, acc.sealed_files()["recovery"],
                          acc._secret, NEW_PW, acc.keyset)
    assert raw()["sealed"] == broken                    # untouched
    with pytest.raises(accounts.SealedInfoDamaged):
        accounts.unlock("alice", NEW_PW)
    assert accounts.unlock("alice", NEW_PW, forget_sealed=True).has_vault_file


def test_a_sign_in_with_damage_takes_the_keys_and_then_says_so(
        server, device, alice):                                    # noqa: F811
    alice.remember_contact("carol", b"P" * 32, b"S" * 32, True)
    put(damage("ciphertext", raw()))
    with pytest.raises(accounts.SealedInfoDamaged):
        account_sync.sign_in(server.url, "", "alice", PW, alice.kit)
    assert set(raw()) == READABLE
    with pytest.raises(accounts.SealedInfoDamaged):
        accounts.unlock("alice", PW)
    account = accounts.unlock("alice", PW, forget_sealed=True)
    assert account.server and account.contact("carol") is None


def test_a_sign_in_over_an_old_file_keeps_its_contacts(server, device,
                                                       alice):     # noqa: F811
    alice.remember_contact("carol", b"P" * 32, b"S" * 32, True)
    as_5_3_6(alice)
    account, _ = account_sync.sign_in(server.url, "", "alice", PW,
                                      alice.kit)
    assert account.contact("carol")["verified"]
    assert set(raw()) == READABLE


def test_a_changed_key_is_noticed_after_the_migration(server, device, alice,
                                                      bob):        # noqa: F811
    """The point of it all: the pinned keys survive, and still count."""
    vault_id = alice.create_vault("Team").hex
    sync_all(alice)
    share(alice, vault_id, "bob")
    pinned = alice.contact("bob")
    as_5_3_6(alice)
    again = accounts.unlock("alice", PW)
    assert again.contact("bob") == pinned
    again.remember_contact("bob", b"X" * 32, pinned["signing_key"], True)
    fresh = accounts.unlock("alice", PW)
    one = account_sync.logged_in(fresh)
    try:
        keys = account_sync.lookup_contact(fresh, one, "bob")
    finally:
        one.logout()
    assert keys["status"] == "changed" and not keys["verified"]


def test_the_command_line(acc, monkeypatch):
    # A session: the agent holds the keyset, the file is opened with it.
    kept = {"username": "alice", "mark": cli_agent._keyset_mark("alice"),
            "keyset": acc.keyset, "until": 9e9,
            "secret": account_crypto._b64(acc._secret), "login_key": None,
            "login_seed": None}
    monkeypatch.setattr(cli_agent, "_ask",
                        lambda u, q: json.dumps(kept).encode())
    account, _ = cli_agent.opened("alice")
    assert account.vault_file(acc.box).name == "Divorce papers"
    acc.create_vault("Added since")
    account.reload_info()
    assert len(account.vault_ids()) == 3
    put(damage("nonce", raw()))
    assert cli_agent.opened("alice") is None            # not as it is
    term = type("T", (), {"ask_hidden": staticmethod(lambda text: PW)})
    with pytest.raises(accounts.SealedInfoDamaged, match="first screen"):
        cli.unlock_with_password(term, "alice")
    import lockout
    assert lockout.failures("alice") == 0


def test_the_unlock_screen_reads_the_readable_part(acc):
    import gui
    status = gui.PasswordManagerGUI.account_status
    assert status("alice") == "This PC only"
    acc.set_server("https://sync.example")
    assert status("alice") == "On a server"
    put(damage("gone", raw()))
    assert status("alice") == "On a server"


# --- the app ------------------------------------------------------------------------
class Screen:
    """What _unlock_vault uses of the app."""

    def __init__(self, gui):
        self.gui, self.opened, self.errors, self.toasts = gui, None, [], []
        self._login_user = "alice"
        self.password_entry = type("E", (), {"get": staticmethod(lambda: PW)})
        self._login_error = self.errors.append
        self.toast = lambda m, k="info": self.toasts.append(m)
        self._while_drawing = lambda work: work()
        self._offer_keyring_notice = lambda: None

    def open_account(self, account, loaded, password):
        self.opened = account


@pytest.mark.parametrize("answer", [True, False])
def test_the_app_asks_before_it_goes_on(acc, monkeypatch, answer):
    import dialogs
    import gui
    asked = []
    monkeypatch.setattr(dialogs, "ask_forget_sealed",
                        lambda app, name: asked.append(name) or answer)
    screen = Screen(gui)
    gui.PasswordManagerGUI._unlock_vault(screen)
    assert screen.opened.info == acc.info and not asked
    put(damage("ciphertext", raw()))
    before, screen.opened = content(), None
    gui.PasswordManagerGUI._unlock_vault(screen)
    assert asked == ["alice"] and not screen.errors
    if answer:
        assert screen.opened.contact("bob-the-lawyer") is None
    else:
        assert screen.opened is None and content() == before
