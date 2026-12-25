"""Browser autofill, step 1 (fill): the helper's framing, the pairing and its
sealing, what the app answers and what it never does, the registration."""

import io
import json
import os
import struct
import threading
import time
import uuid

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import accounts
import browser_access
import changelog
import browser_host
import browser_register
import cli
import local_door
import totp
import vault
from test_account_sync import PW, cheap_argon2                  # noqa: F401

SECRET = "s3cret pässwörd+/=\"x"
OTP_SECRET = "JBSWY3DPEHPK3PXP"
SITE = "https://bank.example/login?next=/"


# ---------------------------------------------------------------------------
# The helper's framing
# ---------------------------------------------------------------------------
def frame(obj) -> bytes:
    body = json.dumps(obj).encode()
    return struct.pack("<I", len(body)) + body


def test_a_message_goes_both_ways_unchanged():
    out = io.BytesIO()
    browser_host.write_message(out, {"a": "ü", "n": [1, 2]})
    raw = out.getvalue()
    assert struct.unpack("<I", raw[:4])[0] == len(raw) - 4
    assert browser_host.read_message(io.BytesIO(raw)) == {"a": "ü", "n": [1, 2]}


def test_the_end_of_the_stream_is_none():
    assert browser_host.read_message(io.BytesIO(b"")) is None


@pytest.mark.parametrize("raw", [
    b"\x05\x00",                                    # a cut-off length
    struct.pack("<I", 10) + b"{}",                   # a cut-off message
    struct.pack("<I", 3) + b"\xff\xfe\x00",          # not JSON
    struct.pack("<I", browser_host.MAX_IN + 1) + b"x",   # too long
])
def test_what_is_not_native_messaging_is_refused(raw):
    with pytest.raises(browser_host.FrameError):
        browser_host.read_message(io.BytesIO(raw))


def test_an_answer_too_long_for_the_browser_is_not_sent_whole():
    out = io.BytesIO()
    browser_host.write_message(out, {"x": "a" * (browser_host.MAX_OUT + 10)})
    assert json.loads(out.getvalue()[4:])["error"] == "too_long"


@pytest.mark.parametrize("argv,caller", [
    (["chrome-extension://jkeciohlhokpbbenpjfkdliecelbapfm/",
      "--parent-window=0"], "chrome-extension://jkeciohlhokpbbenpjfkdliecelbapfm"),
    (["/home/u/.mozilla/native-messaging-hosts/x.json", browser_access.GECKO_ID],
     "moz-extension:" + browser_access.GECKO_ID),
    (["list"], None), ([], None), (["mcp", "--account", "x"], None),
])
def test_how_it_knows_a_browser_started_it(argv, caller):
    assert browser_host.caller_of(argv) == caller
    assert browser_host.launched_by_browser(argv) == (caller is not None)


def test_the_command_line_becomes_the_helper_when_a_browser_starts_it(
        monkeypatch):
    seen = []
    monkeypatch.setattr(browser_host, "main", lambda argv: seen.append(argv) or 0)
    argv = ["chrome-extension://jkeciohlhokpbbenpjfkdliecelbapfm/"]
    assert cli.main(argv) == 0 and seen == [argv]


def test_no_app_is_a_clear_answer():
    stdin = io.BytesIO(frame({"type": "hello"}) + frame({"type": "hello"}))
    out = io.BytesIO()
    assert browser_host.main(["chrome-extension://x/"], stdin, out) == 0
    raw, replies = out.getvalue(), []
    while raw:
        size = struct.unpack("<I", raw[:4])[0]
        replies.append(json.loads(raw[4:4 + size]))
        raw = raw[4 + size:]
    assert [r["error"] for r in replies] == ["closed", "closed"]
    assert "Open SecretSpace" in replies[0]["message"]


def test_a_broken_stream_ends_the_helper():
    assert browser_host.main([], io.BytesIO(b"\x01\x00\x00\x00{"),
                             io.BytesIO()) == 1


def test_a_pipe_that_never_answers_is_refused_in_time(tmp_path):
    """A pipe that takes the connection but never answers the handshake (a
    door between its last accept() and its close()) is a refusal after the
    wait, not a hang."""
    from multiprocessing.connection import Listener
    listener = Listener(family="AF_PIPE" if os.name == "nt" else "AF_UNIX")
    try:
        session = tmp_path / "session.json"
        session.write_text(json.dumps({"address": listener.address,
                                       "key": "00" * 32}), encoding="utf-8")
        started = time.monotonic()
        with pytest.raises(local_door.Refused, match="did not answer"):
            local_door.ask(str(session), {"type": "hello"}, 1, "closed")
        assert time.monotonic() - started < 5
    finally:
        listener.close()


# ---------------------------------------------------------------------------
# The sealing
# ---------------------------------------------------------------------------
def extension_key(private, app_public):
    """What the extension derives with WebCrypto."""
    public = browser_access.public_bytes(private)
    shared = private.exchange(X25519PublicKey.from_public_bytes(app_public))
    return HKDF(hashes.SHA256(), 32, b"SecretSpace browser",
                b"SecretSpace browser v1" + app_public + public).derive(shared)


def test_both_ends_get_the_same_key_and_code():
    app, browser = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    app_pub, browser_pub = (browser_access.public_bytes(app),
                            browser_access.public_bytes(browser))
    key = browser_access.channel_key(app, browser_pub)
    assert len(key) == 32 and key == extension_key(browser, app_pub)
    code = browser_access.pairing_code(app_pub, browser_pub)
    assert len(code) == 4 and code.isdigit()
    others = {browser_access.pairing_code(
        app_pub, browser_access.public_bytes(X25519PrivateKey.generate()))
        for _ in range(5)}
    assert others != {code}


def test_a_sealed_message_opens_only_with_its_key_and_label():
    key, aad = os.urandom(32), browser_access.request_aad("p", 1)
    sealed = browser_access.seal(key, aad, {"type": "list"})
    assert browser_access.unseal(key, aad, sealed["iv"], sealed["ct"]) == \
        {"type": "list"}
    for k, a in ((os.urandom(32), aad), (key, browser_access.request_aad("p", 2)),
                 (key, browser_access.reply_aad("p", 1))):
        with pytest.raises(InvalidTag):
            browser_access.unseal(k, a, sealed["iv"], sealed["ct"])


# ---------------------------------------------------------------------------
# The app's side, with a stand-in for the app's windows
# ---------------------------------------------------------------------------
@pytest.fixture
def acc(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETSPACE_DATA_DIR", str(tmp_path / "data"))
    account = accounts.prepare_account("alice", PW).save()
    browser_access.set_enabled(account, True)
    return account


@pytest.fixture
def vaults(acc):
    work = acc.create_vault("Work")
    mine, theirs = {"accounts": []}, {"accounts": []}
    vault.add_account(mine, "Bank", "me", SECRET, url="https://bank.example",
                      totp=OTP_SECRET)
    vault.add_account(mine, "Bank old", "old-me", "old-pass",
                      url="https://bank.example")
    vault.archive_account(mine, mine["accounts"][1]["id"])
    vault.add_account(mine, "Mail", "me@mail", "mail-pass",
                      url="https://mail.example")
    vault.add_account(mine, "Router", "admin", "router-pass",
                      url="http://router.example")
    vault.add_account(theirs, "Bank (work)", "work-me", "work-pass",
                      url="www.bank.example")
    vault.add_account(theirs, "Bank sign-on", "sso-me", "sso-pass",
                      url="login.bank.example")
    out = {acc.personal_id: mine, work.hex: theirs}
    for vault_id, data in out.items():           # as the app has them on disk
        acc.vault_file(vault_id).save(data)
    return out


class UI:
    """The app's windows, scripted."""

    def __init__(self, account, vaults):
        self.account, self.vaults = account, vaults
        self.unlocked = True
        self.unlock_to = None                # who unlocks when asked
        self.pair_answers, self.passwords = [], []
        self.save_answers, self.update_answers = [], []
        self.asked = []
        self.writes = []

    def current(self):
        return (self.account, self.vaults) if self.unlocked else None

    def on_main(self, work, seconds):
        return work()

    def wait_unlocked(self, username, why, seconds):
        self.asked.append(("unlock", why))
        if self.unlock_to is not None:
            self.account = self.unlock_to
            self.unlocked = True
        return self.unlocked and self.account.username == username

    def ask_pairing(self, browser, code):
        self.asked.append(("pair", browser, code))
        return self.pair_answers.pop(0)

    def ask_master_password(self, title, text):
        self.asked.append(("password", text))
        return self.account.check_password(self.passwords.pop(0))

    def changed(self):
        pass

    def ask_save(self, browser, site, proposal):
        self.asked.append(("save", browser, site, proposal))
        answer = self.save_answers.pop(0)
        return answer(proposal) if callable(answer) else answer

    def ask_update(self, browser, site, entries, preferred):
        self.asked.append(("update", browser, site, entries, preferred))
        answer = self.update_answers.pop(0)
        return answer(entries, preferred) if callable(answer) else answer

    def write(self, vault_id):
        """As the app's _save: the change log, then the file; never a vault
        this account may only read."""
        file = self.account.vault_file(vault_id)
        if not self.account.can_write(vault_id):
            return False
        data = self.vaults[vault_id]
        before = file.load() if file.has_file else {"accounts": []}
        changelog.record(data, before, self.account.username,
                         self.account.keyset, file.hex, file.fmt)
        file.save(data)
        self.writes.append(vault_id)
        return True


@pytest.fixture
def ui(acc, vaults):
    return UI(acc, vaults)


@pytest.fixture
def gate(ui, acc):
    gate = browser_access.Gate(ui)
    gate.load(acc)
    door = local_door.Door(browser_access.session_path(), gate.answer,
                           "browser", closed_text=browser_access.GONE)
    yield gate
    door.close()


class Extension:
    """What the extension does, through the real helper and pipe."""

    def __init__(self, browser="Chrome"):
        self.private = X25519PrivateKey.generate()
        self.public = browser_access.public_bytes(self.private)
        self.browser = browser
        self.n = 0
        self.id = self.key = self.app_key = None

    def send(self, message):
        return browser_host.relay(message, "chrome-extension://test")

    def hello(self):
        reply = self.send({"type": "hello"})
        if reply.get("ok"):
            self.app_key = browser_access.unb64(reply["key"], 32)
        return reply

    def code(self):
        return browser_access.pairing_code(self.app_key, self.public)

    def pair(self):
        if self.app_key is None:
            self.hello()
        reply = self.send({"type": "pair", "pub": browser_access.b64(self.public),
                           "browser": self.browser,
                           "key": browser_access.b64(self.app_key)})
        if reply.get("paired"):
            self.id = reply["id"]
            self.key = extension_key(self.private, self.app_key)
        return reply

    def sealed(self, inner, n=None, t=None):
        """(the message as sent, its n)."""
        if n is None:
            self.n += 1
            n = self.n
        inner = dict(inner, t=int((time.time() if t is None else t) * 1000))
        sealed = browser_access.seal(self.key, browser_access.request_aad(
            self.id, n), inner)
        return dict({"type": "sealed", "id": self.id, "n": n}, **sealed), n

    def ask(self, inner, **how):
        message, n = self.sealed(inner, **how)
        return self.open(self.send(message), n)

    def open(self, reply, n):
        if reply.get("type") != "sealed":
            return reply
        return browser_access.unseal(self.key, browser_access.reply_aad(
            self.id, n), reply["iv"], reply["ct"])


@pytest.fixture
def ext(gate, ui):
    e = Extension()
    ui.pair_answers = [True]
    assert e.pair()["paired"]
    return e


def test_hello_gives_the_key_and_no_secret(gate, ui):
    reply = Extension().hello()
    assert reply["ok"] and not reply["locked"] and "alice" not in json.dumps(reply)
    ui.unlocked = False
    assert Extension().hello()["locked"]


def test_pairing_shows_the_same_code_and_needs_allow(gate, ui, acc):
    e = Extension("Edge")
    ui.pair_answers = [False, True]
    e.hello()
    refused = e.pair()
    assert refused["error"] == "refused" and "refused" in refused["message"]
    assert ui.asked[-1] == ("pair", "Edge", e.code())
    assert e.pair()["paired"]
    assert [p["browser"] for p in gate.pairings(acc)] == ["Edge"]
    # The same key again is no new pairing and asks nothing.
    asked = len(ui.asked)
    assert e.pair()["paired"] and len(ui.asked) == asked
    assert [line["what"] for line in browser_access.read_log(acc)] == \
        ["pairing refused", "paired"]


def test_a_pairing_with_another_app_key_is_refused(gate, ui):
    e = Extension()
    e.app_key = browser_access.public_bytes(X25519PrivateKey.generate())
    ui.pair_answers = [True]
    assert "key" in e.pair()["message"] and not ui.asked


def test_a_locked_app_asks_to_be_unlocked_to_pair(gate, ui, acc):
    ui.unlocked = False
    e = Extension()
    e.hello()
    assert e.pair()["error"] == "refused"                 # nobody unlocked
    assert ui.asked == [("unlock", "Chrome wants to pair with SecretSpace")]
    ui.unlock_to, ui.pair_answers = acc, [True]
    assert e.pair()["paired"]


def test_an_unpaired_browser_gets_nothing(gate):
    e = Extension()
    e.hello()
    e.id, e.key = browser_access.pairing_id(e.public), os.urandom(32)
    for kind in ("status", "list", "fill", "fill_otp"):
        reply = e.ask({"type": kind, "origin": SITE, "ref": "x:y"})
        assert reply["error"] == "not_paired"


def test_a_wrong_key_is_refused(ext):
    ext.key = os.urandom(32)
    reply = ext.ask({"type": "list", "origin": SITE})
    assert reply["error"] == "refused" and "pairing" in reply["message"]


def test_replay_is_refused(ext):
    message, n = ext.sealed({"type": "list", "origin": SITE})
    assert ext.open(ext.send(message), n)["ok"]
    again = ext.send(message)
    assert again["error"] == "refused" and "old message" in again["message"]
    older = ext.ask({"type": "list", "origin": SITE}, n=n - 1)
    assert older["error"] == "refused"
    assert ext.ask({"type": "list", "origin": SITE})["ok"]   # the next one


def test_an_old_or_future_message_is_refused(ext):
    for t in (time.time() - 600, time.time() + 600):
        reply = ext.ask({"type": "list", "origin": SITE}, t=t)
        assert reply["error"] == "refused" and "too old" in reply["message"]


def test_a_reply_is_sealed_for_its_request_only(ext):
    message, n = ext.sealed({"type": "status"})
    reply = ext.send(message)
    assert set(reply) == {"type", "iv", "ct"}
    with pytest.raises(InvalidTag):
        browser_access.unseal(ext.key, browser_access.reply_aad(ext.id, n + 1),
                              reply["iv"], reply["ct"])


def test_list_has_names_and_usernames_but_no_secret(ext):
    reply = ext.ask({"type": "list", "origin": SITE})
    assert [(e["name"], e["username"], e["otp"]) for e in reply["entries"]] == \
        [("Bank", "me", True), ("Bank (work)", "work-me", False)]
    text = json.dumps(reply, ensure_ascii=False)
    for secret in (SECRET, "work-pass", OTP_SECRET, "old-pass"):
        assert secret not in text
    assert reply["site"] == "https://bank.example"


def test_archived_entries_are_never_offered(ext):
    names = [e["name"] for e in ext.ask({"type": "list", "origin": SITE})["entries"]]
    assert "Bank old" not in names


def test_another_site_gets_nothing(ext):
    bank = ext.ask({"type": "list", "origin": SITE})["entries"][0]["ref"]
    for origin in ("https://evil.test/", "https://bank.example.evil.test/",
                   "http://bank.example/", "file:///C:/bank.html"):
        listed = ext.ask({"type": "list", "origin": origin})
        assert listed.get("entries", []) == []
        for kind in ("fill", "fill_otp"):
            reply = ext.ask({"type": kind, "origin": origin, "ref": bank})
            assert reply["error"] == "refused"
            assert SECRET not in json.dumps(reply, ensure_ascii=False)


def test_http_only_for_an_http_entry(ext):
    listed = ext.ask({"type": "list", "origin": "http://router.example/"})
    assert [e["name"] for e in listed["entries"]] == ["Router"]


def test_fill_gives_one_entry_of_this_site(ext, acc):
    entries = ext.ask({"type": "list", "origin": SITE})["entries"]
    reply = ext.ask({"type": "fill", "origin": SITE, "ref": entries[0]["ref"]})
    assert (reply["username"], reply["password"]) == ("me", SECRET)
    assert "code" not in reply
    line = browser_access.read_log(acc)[-1]
    assert (line["browser"], line["site"], line["entry"], line["what"]) == \
        ("Chrome", "https://bank.example", "Bank", "password")
    raw = open(browser_access._log_path("alice"), "rb").read()
    assert b"Bank" not in raw                               # encrypted
    assert SECRET not in json.dumps(browser_access.read_log(acc),
                                    ensure_ascii=False)


def test_a_subdomain_page_fills_from_the_frames_own_origin(ext):
    # A login frame of login.bank.example: its own origin is what counts.
    reply = ext.ask({"type": "list", "origin": "https://login.bank.example/f"})
    assert {e["name"] for e in reply["entries"]} == \
        {"Bank", "Bank (work)", "Bank sign-on"}


def test_the_parent_site_gets_nothing_of_a_subdomain(ext, ui):
    """5.3.7: a login saved for login.bank.example is not bank.example's, in
    none of the questions the extension asks."""
    sub = "https://login.bank.example/"
    ref = next(e["ref"] for e in ext.ask({"type": "list", "origin": sub})[
        "entries"] if e["name"] == "Bank sign-on")
    for page in (SITE, "https://other.bank.example/"):
        for kind in ("list", "known"):
            assert "Bank sign-on" not in [e["name"] for e in ext.ask(
                {"type": kind, "origin": page})["entries"]]
        for kind in ("fill", "fill_otp"):
            assert ext.ask({"type": kind, "origin": page, "ref": ref})[
                "error"] == "refused"
    assert ext.ask({"type": "fill", "origin": sub, "ref": ref})[
        "password"] == "sso-pass"


def test_a_made_up_ref_gets_nothing(ext, acc):
    for ref in ("x", "a:b", f"{acc.personal_id}:nope", None, 7, ":"):
        reply = ext.ask({"type": "fill", "origin": SITE, "ref": ref})
        assert reply["error"] == "refused"


def test_fill_otp_asks_the_master_password_every_time(ext, ui, acc):
    ref = ext.ask({"type": "list", "origin": SITE})["entries"][0]["ref"]
    ui.passwords = [PW, PW, "wrong"]
    for _ in range(2):
        asked_at = time.time()
        reply = ext.ask({"type": "fill_otp", "origin": SITE, "ref": ref})
        # The code may change between the question and this check.
        params = totp.parse(OTP_SECRET)
        assert reply["code"] in {totp.code(params, asked_at),
                                 totp.code(params)}
        assert "password" not in reply
    reply = ext.ask({"type": "fill_otp", "origin": SITE, "ref": ref})
    assert reply["error"] == "refused" and "code" not in reply
    assert [a[0] for a in ui.asked if a[0] == "password"] == ["password"] * 3
    assert [line["what"] for line in browser_access.read_log(acc)][-3:] == \
        ["2FA code", "2FA code", "2FA code refused"]


def test_fill_otp_of_an_entry_without_one_asks_nothing(ext, ui):
    work = ext.ask({"type": "list", "origin": SITE})["entries"][1]
    reply = ext.ask({"type": "fill_otp", "origin": SITE, "ref": work["ref"]})
    assert reply["error"] == "refused" and "no 2FA" in reply["message"]
    assert not [a for a in ui.asked if a[0] == "password"]


def test_a_locked_app_asks_to_unlock_then_fills(ext, ui, acc):
    ref = ext.ask({"type": "list", "origin": SITE})["entries"][0]["ref"]
    ui.unlocked = False
    reply = ext.ask({"type": "fill", "origin": SITE, "ref": ref})
    assert reply["error"] == "refused" and "locked" in reply["message"]
    ui.unlock_to = acc
    assert ext.ask({"type": "fill", "origin": SITE, "ref": ref})["password"] == \
        SECRET
    assert [a[0] for a in ui.asked if a[0] == "unlock"] == ["unlock", "unlock"]


def test_a_locked_app_asks_the_master_password_for_a_code_after_unlock(
        ext, ui, acc):
    ref = ext.ask({"type": "list", "origin": SITE})["entries"][0]["ref"]
    ui.unlocked, ui.unlock_to, ui.passwords = False, acc, [PW]
    assert ext.ask({"type": "fill_otp", "origin": SITE, "ref": ref})["code"]
    assert [a[0] for a in ui.asked if a[0] != "pair"] == ["unlock", "password"]


def test_an_unlock_of_another_account_answers_nothing(ext, ui):
    ref = ext.ask({"type": "list", "origin": SITE})["entries"][0]["ref"]
    bob = accounts.prepare_account("bob", PW).save()
    ui.unlocked, ui.unlock_to = False, bob
    reply = ext.ask({"type": "fill", "origin": SITE, "ref": ref})
    assert reply["error"] == "refused" and SECRET not in json.dumps(reply)


def test_a_question_it_does_not_know_is_refused(ext):
    for kind in ("save", "export", "", None):
        assert ext.ask({"type": kind, "origin": SITE})["error"] == "refused"
    for message in ({}, {"type": "sealed"}, {"type": "sealed", "id": ext.id,
                                             "n": True}, {"type": "x"}, []):
        assert browser_host.relay(message, "x")["error"] == "refused"


def test_removed_browsers_are_not_answered(ext, gate, acc):
    gate.remove(acc, ext.id)
    assert ext.ask({"type": "status"})["error"] == "not_paired"


def test_pairings_and_counters_are_kept_encrypted(ext, acc, gate):
    ext.ask({"type": "status"})
    raw = open(browser_access._ring_path("alice"), "rb").read()
    assert browser_access.b64(ext.public).encode() not in raw
    ring = browser_access.load_keyring(acc)
    assert ring.public == gate.ring.public
    assert ring.find(ext.id)["n"] == ext.n
    # A new gate (the app started again) refuses what was sent before.
    message, _ = ext.sealed({"type": "status"}, n=ext.n)
    gate.load(acc)
    assert ext.send(message)["error"] == "refused"


def test_the_key_stays_the_same(acc):
    first = browser_access.load_keyring(acc).public
    assert browser_access.load_keyring(acc).public == first


def test_a_damaged_keyring_starts_again(acc):
    browser_access.load_keyring(acc)
    open(browser_access._ring_path("alice"), "wb").write(b"broken")
    assert browser_access.load_keyring(acc).pairings == []


def test_too_many_pairings(gate, ui, monkeypatch):
    monkeypatch.setattr(browser_access, "MAX_PAIRINGS", 1)
    ui.pair_answers = [True, True]
    assert Extension().pair()["paired"]
    assert "Remove one" in Extension().pair()["message"]


def test_one_question_to_the_user_at_a_time(ext, ui):
    ref = ext.ask({"type": "list", "origin": SITE})["entries"][0]["ref"]
    go, said = threading.Event(), []

    def slow(title, text):
        go.wait(10)
        return True
    ui.ask_master_password = slow
    message, n = ext.sealed({"type": "fill_otp", "origin": SITE, "ref": ref})
    t = threading.Thread(target=lambda: said.append(ext.open(ext.send(message), n)))
    t.start()
    time.sleep(0.5)
    other = Extension()
    ui.pair_answers = [True]
    assert "another request" in other.pair()["message"]
    go.set()
    t.join(10)
    assert said[0]["code"]


# ---------------------------------------------------------------------------
# The app's Guard, without windows
# ---------------------------------------------------------------------------
class Root:
    def after(self, ms, work):
        work()

    def deiconify(self):
        pass

    lift = bell = deiconify

    def attributes(self, *a):
        pass


class App:
    def __init__(self, account, vaults):
        self.root, self.account, self.vaults = Root(), account, vaults
        self.toasts = []
        self.toast = lambda m, k="info": self.toasts.append(m)
        self.picked = []
        self._pick_login_user = self.picked.append


def test_the_guard_opens_the_door_for_an_account_with_it_on(acc, vaults):
    import browser_ui
    app = App(acc, vaults)
    guard = browser_ui.Guard(app)
    try:
        guard.opened()
        assert os.path.isfile(browser_access.session_path())
        assert Extension().hello()["ok"]
        app.account = None                                  # locked: still open
        assert Extension().hello()["locked"]
        app.account = acc
        browser_access.set_enabled(acc, False)
        guard.opened()
        assert not os.path.exists(browser_access.session_path())
        assert Extension().hello()["error"] == "closed"
    finally:
        guard.close()


def test_the_guard_asks_to_unlock_and_waits(acc, vaults):
    import browser_ui
    app = App(None, vaults)
    guard = browser_ui.Guard(app)
    guard.gate.load(acc)
    got = []
    t = threading.Thread(target=lambda: got.append(
        guard.wait_unlocked("alice", "Chrome wants to fill", 10)))
    t.start()
    time.sleep(0.3)
    assert app.picked == ["alice"] and "unlock" in app.toasts[0]
    app.account = acc
    guard.opened()
    t.join(10)
    assert got == [True]
    guard.close()


def test_the_guard_gives_no_answer_after_a_timeout(acc, vaults):
    import browser_ui
    guard = browser_ui.Guard(App(None, vaults))
    assert guard.wait_unlocked("alice", "x", 0.2) is False


def test_turned_off_or_deleted_forgets_the_account(acc, vaults):
    import browser_ui
    guard = browser_ui.Guard(App(acc, vaults))
    guard.opened()
    guard.forget("alice")
    assert guard.gate.ring is None
    assert not os.path.exists(browser_access.session_path())


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------
def test_the_two_manifests():
    chromium = browser_register.manifest("chromium", "/usr/bin/secretspace-cli")
    firefox = browser_register.manifest("firefox", "/usr/bin/secretspace-cli")
    for m in (chromium, firefox):
        assert m["name"] == "io.github.usermanegermane.secretspace"
        assert m["type"] == "stdio" and m["path"] == "/usr/bin/secretspace-cli"
    assert chromium["allowed_origins"] == \
        ["chrome-extension://jkeciohlhokpbbenpjfkdliecelbapfm/",
         "chrome-extension://nmgbfjeaalhmapaagdhcfhjodihjmohh/",
         "chrome-extension://eccjkmopnhafabfccclmionmdfmaelec/"]
    assert "allowed_extensions" not in chromium
    assert firefox["allowed_extensions"] == ["secretspace@usermanegermane.github.io"]
    assert "allowed_origins" not in firefox


def test_linux_registration_files(tmp_path, monkeypatch):
    # The test HOME's .config, not the runner's XDG_CONFIG_HOME (CI sets it).
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    home = tmp_path / "home"
    (home / ".config" / "google-chrome").mkdir(parents=True)
    (home / ".mozilla").mkdir()
    done = browser_register.register_linux(str(home), program="/usr/bin/secretspace-cli")
    assert {b for b, ok, _ in done if ok} == {"Chrome", "Firefox"}
    name = "io.github.usermanegermane.secretspace.json"
    chrome = home / ".config/google-chrome/NativeMessagingHosts" / name
    firefox = home / ".mozilla/native-messaging-hosts" / name
    assert json.loads(chrome.read_text()) == browser_register.manifest(
        "chromium", "/usr/bin/secretspace-cli")
    assert json.loads(firefox.read_text()) == browser_register.manifest(
        "firefox", "/usr/bin/secretspace-cli")
    assert not (home / ".config" / "microsoft-edge").exists()
    done = browser_register.register_linux(str(home), program="/x",
                                           everywhere=True)
    assert all(ok for _, ok, _ in done)
    for folder in ("chromium", "BraveSoftware/Brave-Browser", "microsoft-edge"):
        assert (home / ".config" / folder / "NativeMessagingHosts" / name).is_file()
    browser_register.unregister_linux(str(home))
    assert not chrome.exists() and not firefox.exists()


def test_linux_config_home_is_honoured(tmp_path):
    places = browser_register.linux_places(str(tmp_path), str(tmp_path / "cfg"))
    assert places[0][3] == os.path.join(str(tmp_path / "cfg"), "google-chrome",
                                        "NativeMessagingHosts")
    assert places[-1][3] == os.path.join(str(tmp_path), ".mozilla",
                                         "native-messaging-hosts")


def test_a_copy_that_is_not_installed_gets_a_script(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "is_installed", lambda: False)
    bat = browser_register.host_program(str(tmp_path), windows=True)
    text = open(bat).read()
    assert bat.endswith(".bat") and "cli.py" in text and "%*" in text
    assert "SECRETSPACE_DATA_DIR" in text                   # the test's data
    sh = browser_register.host_program(str(tmp_path), windows=False)
    text = open(sh).read()
    assert text.startswith("#!/bin/sh") and '"$@"' in text and "cli.py" in text


def test_an_installed_copy_uses_its_command_line(monkeypatch, tmp_path):
    monkeypatch.setattr(vault, "is_installed", lambda: True)
    monkeypatch.setattr(vault, "get_app_dir", lambda: str(tmp_path))
    assert browser_register.host_program(windows=False) == "/usr/bin/secretspace-cli"
    assert browser_register.host_program(windows=True) == \
        os.path.join(str(tmp_path), "cli", "secretspace-cli.exe")


class FakeRegistry:
    """winreg, as much as registration uses."""
    HKEY_CURRENT_USER, REG_SZ = "HKCU", 1

    def __init__(self):
        self.values = {}

    class _Key:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    def CreateKey(self, root, path):
        return self._Key(path)

    def OpenKey(self, root, path):
        if path not in self.values:
            raise OSError("no key")
        return self._Key(path)

    def SetValueEx(self, key, name, _, kind, value):
        self.values[key.path] = value

    def QueryValueEx(self, key, name):
        return self.values[key.path], 1

    def DeleteKey(self, root, path):
        if self.values.pop(path, None) is None:
            raise OSError("no key")


def test_windows_registration_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "is_installed", lambda: False)
    reg = FakeRegistry()
    done = browser_register.register_windows(str(tmp_path), reg=reg)
    assert all(ok for _, ok, _ in done)
    name = "io.github.usermanegermane.secretspace"
    chromium = os.path.join(str(tmp_path), name + ".json")
    firefox = os.path.join(str(tmp_path), name + ".firefox.json")
    assert reg.values == {
        rf"Software\Google\Chrome\NativeMessagingHosts\{name}": chromium,
        rf"Software\Microsoft\Edge\NativeMessagingHosts\{name}": chromium,
        rf"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{name}":
            chromium,
        rf"Software\Chromium\NativeMessagingHosts\{name}": chromium,
        rf"Software\Mozilla\NativeMessagingHosts\{name}": firefox,
    }
    assert json.load(open(firefox))["allowed_extensions"] == \
        [browser_access.GECKO_ID]
    assert json.load(open(chromium))["path"].endswith(".bat")
    assert all(ok for _, ok in browser_register.status_windows(reg=reg))
    browser_register.unregister_windows(reg=reg)
    assert reg.values == {}
    assert not any(ok for _, ok in browser_register.status_windows(reg=reg))


@pytest.mark.skipif(os.name != "nt", reason="the Windows registry")
def test_windows_registration_in_the_real_registry_under_a_test_key(
        tmp_path, monkeypatch):
    """The real winreg, under HKCU\\Software\\SecretSpace-test-<random>: no
    browser reads there, and it is removed again."""
    import winreg
    monkeypatch.setattr(vault, "is_installed", lambda: False)
    prefix = r"Software\SecretSpace-test-" + uuid.uuid4().hex

    def remove_tree(path):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                children = []
                while True:
                    try:
                        children.append(winreg.EnumKey(key, len(children)))
                    except OSError:
                        break
        except OSError:
            return
        for child in children:
            remove_tree(path + "\\" + child)
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
    try:
        done = browser_register.register_windows(str(tmp_path), prefix=prefix)
        assert all(ok for _, ok, _ in done)
        path = "\\".join((prefix, r"Software\Mozilla\NativeMessagingHosts",
                          browser_access.HOST_NAME))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            value = winreg.QueryValueEx(key, "")[0]
        assert value.endswith(".firefox.json") and os.path.isfile(value)
        assert all(ok for _, ok in browser_register.status_windows(prefix))
        browser_register.unregister_windows(prefix)
        assert not any(ok for _, ok in browser_register.status_windows(prefix))
    finally:
        remove_tree(prefix)
    with pytest.raises(OSError):
        winreg.OpenKey(winreg.HKEY_CURRENT_USER, prefix)


def test_the_installer_manifests_are_what_the_app_writes():
    """installer/browser holds the manifests the Windows installer registers;
    the program is beside them (relative path), in {app}\\cli."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    folder = os.path.join(root, "installer", "browser")
    for kind in ("chromium", "firefox"):
        with open(os.path.join(folder, browser_register.manifest_file_name(kind)),
                  encoding="utf-8") as f:
            assert json.load(f) == browser_register.manifest(
                kind, browser_register.CLI_EXE)


def test_the_installer_registers_every_browser_the_app_does():
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    with open(os.path.join(root, "installer", "SecretSpace.iss"),
              encoding="utf-8") as f:
        script = f.read()
    assert r'Source: "browser\*.json"; DestDir: "{app}\cli"' in script
    for browser, kind, subkey in browser_register.WINDOWS_KEYS:
        line = (f'Root: HKCU; Subkey: "{subkey}\\{browser_access.HOST_NAME}"; '
                'ValueType: string; ValueName: ""; ValueData: "{app}\\cli\\'
                + browser_register.manifest_file_name(kind)
                + '"; Flags: uninsdeletekey')
        assert line in script, browser


# ---------------------------------------------------------------------------
# Step 2: save and update
# ---------------------------------------------------------------------------
import hmac                                                    # noqa: E402

NEW_PW = "brand-new pässword"


def stored(acc, vault_id):
    """The vault as it is on disk now."""
    return acc.vault_file(vault_id).load()


def entry_named(data, name):
    return next(e for e in vault.active_accounts(data) if e["site"] == name)


def test_known_gives_a_check_never_the_password(ext, ui, acc):
    reply = ext.ask({"type": "known", "origin": SITE})
    assert not reply["locked"]
    text = json.dumps(reply, ensure_ascii=False)
    for secret in (SECRET, "work-pass", OTP_SECRET):
        assert secret not in text
    bank = next(e for e in reply["entries"] if e["name"] == "Bank")
    salt = browser_access.unb64(bank["salt"], 32)
    assert hmac.new(salt, SECRET.encode(), "sha256").hexdigest() == bank["check"]
    assert hmac.new(salt, b"other", "sha256").hexdigest() != bank["check"]
    assert all(e["writable"] for e in reply["entries"])
    assert ext.ask({"type": "known", "origin": "https://evil.test/"})["entries"] == []


def test_known_never_asks_to_unlock(ext, ui):
    ui.unlocked = False
    assert ext.ask({"type": "known", "origin": SITE}) == \
        {"ok": True, "locked": True, "entries": []}
    assert not [a for a in ui.asked if a[0] == "unlock"]


def test_save_and_update_need_a_pairing(gate):
    e = Extension()
    e.hello()
    e.id, e.key = browser_access.pairing_id(e.public), os.urandom(32)
    for kind in ("known", "save", "update"):
        reply = e.ask({"type": kind, "origin": SITE, "password": NEW_PW})
        assert reply["error"] == "not_paired"


def test_nothing_is_stored_without_the_windows_save(ext, ui, acc, vaults):
    before = {v: json.dumps(stored(acc, v), sort_keys=True) for v in vaults}
    ui.save_answers = [None]
    reply = ext.ask({"type": "save", "origin": SITE, "username": "new-me",
                     "password": NEW_PW, "name": "bank.example"})
    assert reply["error"] == "refused" and "cancelled" in reply["message"]
    assert ui.writes == []
    assert {v: json.dumps(stored(acc, v), sort_keys=True) for v in vaults} == \
        before
    assert browser_access.read_log(acc)[-1]["what"] == "save refused"


def test_save_goes_into_the_chosen_vault_the_apps_way(ext, ui, acc, vaults):
    work = next(v for v in vaults if v != acc.personal_id)

    def choose(proposal):
        assert proposal["name"] == "bank.example"          # as suggested
        assert proposal["username"] == "new-me"
        assert proposal["url"] == "https://bank.example"
        assert [v for v, _ in proposal["vaults"]] == [acc.personal_id, work]
        assert proposal["vault"] == acc.personal_id
        assert NEW_PW not in json.dumps(proposal, ensure_ascii=False)
        return {"vault": work, "name": "Bank new", "username": "new-me"}
    ui.save_answers = [choose]
    reply = ext.ask({"type": "save", "origin": SITE, "username": "new-me",
                     "password": NEW_PW, "name": "bank.example"})
    assert reply["ok"] and reply["name"] == "Bank new"
    assert ui.writes == [work]
    saved = entry_named(stored(acc, work), "Bank new")
    assert (saved["username"], saved["password"], saved["url"]) == \
        ("new-me", NEW_PW, "https://bank.example")
    assert saved.get("updated_by") == "alice"
    lines = changelog.lines_of(stored(acc, work))
    assert lines[-1]["action"] == changelog.ADDED and lines[-1]["by"] == "alice"
    assert NEW_PW not in json.dumps(lines, ensure_ascii=False)
    log = browser_access.read_log(acc)[-1]
    assert (log["what"], log["entry"], log["site"]) == \
        ("saved", "Bank new", "https://bank.example")
    assert NEW_PW not in json.dumps(browser_access.read_log(acc),
                                    ensure_ascii=False)
    # And it is offered there from now on.
    names = [e["name"] for e in ext.ask({"type": "list",
                                         "origin": SITE})["entries"]]
    assert "Bank new" in names


def test_save_on_http_keeps_http(ext, ui, acc):
    ui.save_answers = [lambda p: {"vault": p["vault"], "name": "Router 2",
                                  "username": "root"}]
    assert ext.ask({"type": "save", "origin": "http://router.example/x",
                    "username": "root", "password": NEW_PW})["ok"]
    listed = ext.ask({"type": "list", "origin": "http://router.example/"})
    assert "Router 2" in [e["name"] for e in listed["entries"]]


def test_a_read_only_vault_is_neither_offered_nor_written(ext, ui, acc,
                                                           vaults, monkeypatch):
    work = next(v for v in vaults if v != acc.personal_id)
    monkeypatch.setattr(acc, "can_write", lambda v: v != work)
    seen = []

    def choose(proposal):
        seen.append([v for v, _ in proposal["vaults"]])
        return {"vault": work, "name": "Sneaky", "username": "x"}
    ui.save_answers = [choose]
    reply = ext.ask({"type": "save", "origin": SITE, "password": NEW_PW})
    assert reply["error"] == "refused" and "cannot be changed" in reply["message"]
    assert seen == [[acc.personal_id]] and ui.writes == []
    assert "Sneaky" not in [e["site"] for e in stored(acc, work)["accounts"]]
    # Its entries are not offered for an update either.
    ui.update_answers = [lambda entries, preferred: (
        seen.append([e["name"] for e in entries]), preferred)[1]]
    ext.ask({"type": "update", "origin": SITE, "username": "work-me",
             "password": NEW_PW})
    assert seen[-1] == ["Bank"]
    assert entry_named(stored(acc, work), "Bank (work)")["password"] == \
        "work-pass"


def test_no_vault_to_write_asks_nothing(ext, ui, acc, monkeypatch):
    monkeypatch.setattr(acc, "can_write", lambda v: False)
    reply = ext.ask({"type": "save", "origin": SITE, "password": NEW_PW})
    assert reply["error"] == "refused" and not [
        a for a in ui.asked if a[0] == "save"]


def test_update_offers_the_sites_entries_and_picks_by_username(
        ext, ui, acc, vaults):
    picked = []

    def choose(entries, preferred):
        picked.append(([e["name"] for e in entries], preferred))
        return preferred
    ui.update_answers = [choose]
    reply = ext.ask({"type": "update", "origin": SITE, "username": "me",
                     "password": NEW_PW})
    assert reply["ok"] and reply["name"] == "Bank"
    names, preferred = picked[0]
    assert names == ["Bank", "Bank (work)"]                  # not Mail
    assert preferred.endswith(eid(vaults, "Bank"))
    bank = entry_named(stored(acc, acc.personal_id), "Bank")
    assert bank["password"] == NEW_PW
    assert bank["history"][-1]["password"] == SECRET          # kept, as an edit
    line = changelog.lines_of(stored(acc, acc.personal_id))[-1]
    assert line["action"] == changelog.EDITED and line["fields"] == ["password"]
    assert NEW_PW not in json.dumps(line) and SECRET not in json.dumps(line)
    assert browser_access.read_log(acc)[-1]["what"] == "password updated"


def eid(vaults, site):
    return next(a["id"] for d in vaults.values() for a in d["accounts"]
                if a["site"] == site)


def test_update_never_touches_another_sites_entry(ext, ui, acc, vaults):
    mail = f"{acc.personal_id}:{eid(vaults, 'Mail')}"
    # Asked by its ref: not offered, the site's own are.
    ui.update_answers = [lambda entries, preferred: mail]
    reply = ext.ask({"type": "update", "origin": SITE, "ref": mail,
                     "password": NEW_PW})
    assert reply["error"] == "refused"
    assert not any(e["ref"] == mail for e in ui.asked[-1][3])
    assert entry_named(stored(acc, acc.personal_id), "Mail")["password"] == \
        "mail-pass"
    # A site without entries of its own: nothing to update, no window.
    asked = len(ui.asked)
    reply = ext.ask({"type": "update", "origin": "https://evil.test/",
                     "ref": mail, "password": NEW_PW})
    assert reply["error"] == "refused" and len(ui.asked) == asked
    assert ui.writes == []


def test_update_cancelled_changes_nothing(ext, ui, acc):
    ui.update_answers = [None]
    reply = ext.ask({"type": "update", "origin": SITE, "username": "me",
                     "password": NEW_PW})
    assert reply["error"] == "refused" and ui.writes == []
    assert entry_named(stored(acc, acc.personal_id), "Bank")["password"] == \
        SECRET


def test_an_archived_entry_is_not_updated(ext, ui, acc, vaults):
    old = f"{acc.personal_id}:{eid(vaults, 'Bank old')}"
    ui.update_answers = [lambda entries, preferred: old]
    reply = ext.ask({"type": "update", "origin": SITE, "ref": old,
                     "password": NEW_PW})
    assert reply["error"] == "refused" and ui.writes == []


def test_a_locked_app_asks_to_unlock_before_the_save_window(ext, ui, acc):
    ui.unlocked, ui.save_answers = False, [None]
    ext.ask({"type": "save", "origin": SITE, "password": NEW_PW})
    assert [a[0] for a in ui.asked if a[0] != "pair"] == ["unlock"]
    ui.unlock_to = acc
    ext.ask({"type": "save", "origin": SITE, "password": NEW_PW})
    assert [a[0] for a in ui.asked if a[0] != "pair"] == \
        ["unlock", "unlock", "save"]


@pytest.mark.parametrize("bad", [
    {"password": ""}, {"password": None}, {"password": 7},
    {"password": "x" * 5000}, {"password": "a\0b"},
    {"password": "p", "username": ["x"]}, {"password": "p", "name": "n" * 300},
])
def test_what_a_page_sends_is_checked(ext, ui, bad):
    ui.save_answers = [lambda p: {"vault": p["vault"], "name": "x",
                                  "username": ""}]
    reply = ext.ask(dict({"type": "save", "origin": SITE}, **bad))
    assert reply["error"] == "refused" and ui.writes == []
    assert not [a for a in ui.asked if a[0] == "save"]


def test_the_twins_are_shown_in_the_save_window(ext, ui):
    ui.save_answers = [None]
    ext.ask({"type": "save", "origin": SITE, "username": "me",
             "password": NEW_PW})
    assert ui.asked[-1][3]["twins"] == ["Bank"]


def test_an_ssh_sftp_or_rdp_entry_is_never_offered_filled_or_updated(
        ext, ui, acc, vaults):
    # The same IP has a web login (offered) and ssh/sftp/rdp logins (never).
    page = "https://192.168.222.133/login"
    mine = vaults[acc.personal_id]
    vault.add_account(mine, "Box web", "root", "web-pass",
                      url="https://192.168.222.133")
    for scheme in ("ssh", "sftp", "rdp"):
        vault.add_account(mine, f"Box {scheme}", "root", f"{scheme}-pass",
                          url=f"{scheme}://192.168.222.133")
    acc.vault_file(acc.personal_id).save(mine)
    copy_only = [f"{acc.personal_id}:{eid(vaults, f'Box {s}')}"
                 for s in ("ssh", "sftp", "rdp")]

    listed = ext.ask({"type": "list", "origin": page})
    assert [e["name"] for e in listed["entries"]] == ["Box web"]
    known = ext.ask({"type": "known", "origin": page})
    assert [e["name"] for e in known["entries"]] == ["Box web"]
    for ref in copy_only:
        reply = ext.ask({"type": "fill", "origin": page, "ref": ref})
        assert reply["error"] == "refused"
        assert "-pass" not in json.dumps(reply)

    # An update offers only the web login; a copy-only ref is refused even
    # when the window answers with it.
    for ref in copy_only:
        ui.update_answers = [lambda entries, preferred, ref=ref: ref]
        reply = ext.ask({"type": "update", "origin": page, "ref": ref,
                         "username": "root", "password": NEW_PW})
        assert reply["error"] == "refused"
        offered = [e["ref"] for e in ui.asked[-1][3]]
        assert ref not in offered and len(offered) == 1
    assert ui.writes == []
    now = stored(acc, acc.personal_id)
    for scheme in ("ssh", "sftp", "rdp"):
        assert entry_named(now, f"Box {scheme}")["password"] == \
            f"{scheme}-pass"


def test_an_ssh_entry_alone_on_the_host_gets_no_update_window(ext, ui, acc,
                                                             vaults):
    mine = vaults[acc.personal_id]
    vault.add_account(mine, "Box", "root", "box-pass",
                      url="ssh://192.168.222.133")
    acc.vault_file(acc.personal_id).save(mine)
    ref = f"{acc.personal_id}:{eid(vaults, 'Box')}"
    asked = len(ui.asked)
    reply = ext.ask({"type": "update", "origin": "https://192.168.222.133/",
                     "ref": ref, "username": "root", "password": NEW_PW})
    assert reply["error"] == "refused" and len(ui.asked) == asked
    assert ui.writes == []
    assert entry_named(stored(acc, acc.personal_id), "Box")["password"] == \
        "box-pass"
