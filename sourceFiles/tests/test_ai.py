"""AI agents: what the app answers, what the MCP server says, what neither does."""

import base64
import json
import os
import subprocess
import sys
import threading
import time

import pytest

import accounts
import ai_access
import ai_ui
import mcp_server
import vault
from ai_access import Refused
from test_account_sync import PW, cheap_argon2                  # noqa: F401

SECRET = "s3cret pässwörd+/=\"x"
PROGRAM = os.path.abspath("prog")
SOURCE = os.path.dirname(os.path.abspath(ai_access.__file__))


@pytest.fixture
def acc(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETSPACE_DATA_DIR", str(tmp_path / "data"))
    return accounts.prepare_account("alice", PW).save()


@pytest.fixture
def vaults(acc):
    """Personal (not marked) and Agents (marked), as the app holds them."""
    work = acc.create_vault("Agents")
    ours, theirs = {"accounts": []}, {"accounts": []}
    vault.add_account(ours, "Bank", "me", "bank-pass")
    vault.add_account(theirs, "GitHub", "bot", SECRET, notes="a note",
                      url="https://github.com", totp="JBSWY3DPEHPK3PXP")
    vault.add_account(theirs, "Old", "bot", "old-pass")
    vault.archive_account(theirs, theirs["accounts"][1]["id"])
    ai_access.allow_vault(acc, work.hex, True)
    ai_access.set_enabled(acc, True)
    return {acc.personal_id: ours, work.hex: theirs}


def eid(vaults, site):
    return next(a["id"] for d in vaults.values() for a in d["accounts"]
                if a["site"] == site)


def use(vaults, site="GitHub", field="password", **more):
    return dict({"ask": "use", "command": ["prog", "arg"], "program": PROGRAM,
                 "env": {"TOKEN": {"entry": eid(vaults, site),
                                   "field": field}}}, **more)


# --- marking -----------------------------------------------------------------
def test_nothing_is_marked_at_first_and_marks_are_kept(acc):
    assert ai_access.allowed_vaults(acc) == []
    assert not ai_access.is_enabled(acc)
    ai_access.set_enabled(acc, True)
    assert ai_access.allowed_vaults(acc) == []
    work = acc.create_vault("Work").hex
    ai_access.allow_vault(acc, work, True)
    ai_access.allow_vault(acc, work, True)
    assert ai_access.allowed_vaults(accounts.unlock("alice", PW)) == [work]
    acc.delete_vault(work)
    assert ai_access.allowed_vaults(acc) == []
    ai_access.allow_vault(acc, acc.personal_id, True)
    ai_access.allow_vault(acc, acc.personal_id, False)
    assert ai_access.allowed_vaults(acc) == []
    acc.info = dict(acc.info, ai_vaults="junk")
    assert ai_access.allowed_vaults(acc) == []


def test_off_means_nothing_whatever_is_marked(acc, vaults):
    marked = ai_access.marked_vaults(acc)
    ai_access.set_enabled(acc, False)
    assert ai_access.allowed_vaults(acc) == ai_access.describe(acc, vaults) == []
    with pytest.raises(Refused):
        ai_access.find_entries(acc, vaults, use(vaults)["env"])
    # The choice of vaults is kept, also when one is changed while it is off.
    other = acc.create_vault("Other").hex
    ai_access.allow_vault(acc, other, True)
    again = accounts.unlock("alice", PW)
    assert ai_access.allowed_vaults(again) == []
    ai_access.set_enabled(again, True)
    assert set(ai_access.allowed_vaults(again)) == {*marked, other}
    acc.info = dict(acc.info, ai_enabled="yes")
    assert not ai_access.is_enabled(acc)


def test_the_configuration_for_an_ai_tool(acc, monkeypatch):
    def made():
        return json.loads(ai_ui.client_config(acc))["mcpServers"]["secretspace"]
    server = made()                                     # run from source
    assert server["args"][0].endswith("cli.py")
    assert server["args"][1:] == ["mcp", "--account", "alice"]
    monkeypatch.setattr(vault, "is_installed", lambda: True)
    server = made()
    assert server["args"] == ["mcp", "--account", "alice"]
    if os.name == "nt":
        assert server["command"].endswith("\\cli\\secretspace-cli.exe")
    else:
        assert server["command"] == "/usr/bin/secretspace-cli"


# --- the questions -----------------------------------------------------------
def test_list_holds_marked_live_entries_and_no_secret(acc, vaults):
    found = ai_access.describe(acc, vaults)
    assert [e["name"] for e in found] == ["GitHub"]
    assert found[0]["fields"] == list(ai_access.FIELDS)
    text = json.dumps(found, ensure_ascii=False)
    for secret in (SECRET, "a note", "JBSW", "bank-pass"):
        assert secret not in text


def test_only_marked_live_entries_are_given(acc, vaults):
    for site in ("Bank", "Old"):
        with pytest.raises(Refused, match="no such entry"):
            ai_access.find_entries(acc, vaults, use(vaults, site)["env"])
    env = use(vaults)["env"]
    found = ai_access.find_entries(acc, vaults, env)
    assert ai_access.values_of(found, env) == {"TOKEN": SECRET}
    ai_access.allow_vault(acc, ai_access.allowed_vaults(acc)[0], False)
    with pytest.raises(Refused):
        ai_access.find_entries(acc, vaults, env)


def test_otp_is_a_code_and_an_empty_field_is_refused(acc, vaults):
    env = use(vaults, field="otp")["env"]
    code = ai_access.values_of(ai_access.find_entries(acc, vaults, env), env)
    assert code["TOKEN"].isdigit() and len(code["TOKEN"]) == 6
    data = vaults[ai_access.allowed_vaults(acc)[0]]
    vault.add_account(data, "Plain", "u", "p")
    for field in ("otp", "notes", "url"):
        with pytest.raises(Refused, match="has no " + field):
            ai_access.find_entries(acc, vaults,
                                   use(vaults, "Plain", field)["env"])


@pytest.mark.parametrize("change", [
    {"command": []}, {"command": "ls"}, {"command": ["a", 1]},
    {"command": [""]}, {"command": ["a\0b"]}, {"command": None},
    {"command": ["x" * (ai_access.COMMAND_CHARS + 1)]},
    {"program": "prog"}, {"program": 5}, {"program": PROGRAM + "\0"},
    {"program": None}, {"program": os.path.abspath("x" * 1001)},
    {"cwd": "a\0"}, {"cwd": 5}, {"env": {}}, {"env": None},
    {"env": {"A B": {"entry": "x"}}}, {"env": {"PATH": {"entry": "x"}}},
    {"env": {"ld_preload": {"entry": "x"}}}, {"env": {"A": "x"}},
    {"env": {"NODE_OPTIONS": {"entry": "x"}}},
    {"env": {"A": {"entry": 5}}}, {"env": {"A": {"entry": "x", "field": "id"}}},
    {"env": {"A": {"entry": "x"}, "a": {"entry": "y"}}},
    {"env": {f"A{i}": {"entry": "x"} for i in range(21)}}])
def test_a_bad_question_is_refused(change):
    good = {"command": ["a"], "env": {"A": {"entry": "x"}}, "program": PROGRAM}
    assert ai_access.check_request(good)["env"]["A"]["field"] == "password"
    with pytest.raises(Refused):
        ai_access.check_request(dict(good, **change))


def test_what_is_shown_cannot_be_faked():
    text = ai_ui.shown_command(["sh", "-c", "ls\n\n‮evil\x1b[2J", "a b"])
    assert text.split("\n") == ["sh", "    -c",
                                "    ls\\u000a\\u000a\\u202eevil\\u001b[2J",
                                "    a b"]


# --- the log -----------------------------------------------------------------
def test_the_log_is_encrypted_kept_short_and_survives(acc):
    for i in range(3):
        ai_access.add_to_log(acc, "agent", f"run: thing{i}", "allowed")
    raw = open(ai_access._log_path("alice"), "rb").read()
    assert b"thing" not in raw
    again = accounts.unlock("alice", PW)
    assert [x["what"] for x in ai_access.read_log(again)] == \
        ["run: thing0", "run: thing1", "run: thing2"]
    many = [{"what": str(i)} for i in range(ai_access.LOG_LINES)]
    original = ai_access.read_log
    try:
        ai_access.read_log = lambda a: many
        ai_access.add_to_log(acc, "a", "last", "refused")
    finally:
        ai_access.read_log = original
    lines = ai_access.read_log(acc)
    assert len(lines) == ai_access.LOG_LINES and lines[-1]["what"] == "last"
    open(ai_access._log_path("alice"), "wb").write(b"broken")
    assert ai_access.read_log(acc) == []


# --- the pipe ----------------------------------------------------------------
@pytest.fixture
def door(acc):
    doors = []

    def make(answer):
        doors.append(ai_access.Door("alice", answer))
        return doors[-1]
    yield make
    for d in doors:
        d.close()


def test_the_pipe(door):
    with pytest.raises(Refused, match="not open for AI"):
        ai_access.ask("alice", {"ask": "list"})
    d = door(lambda r: {"got": r["ask"]})
    assert ai_access.open_accounts() == ["alice"]
    assert ai_access.ask("alice", {"ask": "list"}) == {"got": "list"}
    path = ai_access.session_path("alice")
    if os.name != "nt":
        assert os.stat(path).st_mode & 0o077 == 0
    raw = open(path).read()
    json.dump(dict(json.loads(raw), key="00" * 32), open(path, "w"))
    with pytest.raises(Refused):                        # a stranger
        ai_access.ask("alice", {})
    open(path, "w").write(raw)
    assert ai_access.ask("alice", {"ask": "x"}) == {"got": "x"}
    d.close()
    assert not os.path.exists(path) and ai_access.open_accounts() == []
    open(path, "w").write(raw)
    with pytest.raises(Refused):
        ai_access.ask("alice", {})


def test_an_answer_that_comes_after_the_lock_is_not_given(door):
    go = threading.Event()

    def answer(request):
        go.wait(10)
        return {"values": {"A": "secret"}}
    d = door(answer)
    said = []

    def ask():
        try:
            said.append(ai_access.ask("alice", {}))
        except Refused as e:
            said.append(str(e))
    t = threading.Thread(target=ask)
    t.start()
    time.sleep(0.5)
    d.close()
    go.set()
    t.join(10)
    assert said and "secret" not in str(said[0])


def test_one_that_says_nothing_does_not_block_the_others(door):
    door(lambda r: {"ok": 1})
    found = json.load(open(ai_access.session_path("alice")))
    quiet = ai_access.Client(found["address"], authkey=bytes.fromhex(found["key"]))
    assert ai_access.ask("alice", {}) == {"ok": 1}
    quiet.send_bytes(b"\xff not json")
    assert "not understood" in json.loads(quiet.recv_bytes())["refused"]
    quiet.close()


def test_the_door_of_an_older_session_does_not_remove_the_new_file(door):
    old, new = door(lambda r: {}), door(lambda r: {"new": 1})
    old.close()
    assert ai_access.ask("alice", {}) == {"new": 1}
    new.close()


# --- the app -----------------------------------------------------------------
class Root:
    """after() runs at once, as if the main thread were idle."""

    def after(self, ms, work):
        work()


class App:
    def __init__(self, account, vaults):
        self.root, self.account, self.vaults = Root(), account, vaults
        self.toasts = []
        self.toast = lambda m, k="info": self.toasts.append(m)
        self.vault_name = lambda v: account.vault_file(v).name


@pytest.fixture
def app(acc, vaults, monkeypatch):
    app = App(acc, vaults)
    app.windows, app.answers = [], []

    def window(app_, wanted, found, decided):
        app.windows.append((wanted, found))
        answer = app.answers.pop(0)
        if callable(answer):
            answer(decided)
        else:
            app.root_later = threading.Timer(0.1, decided, (answer,))
            app.root_later.start()
        return decided
    monkeypatch.setattr(ai_ui, "request_window", window)

    # The window about a list: what the user picks there, or the box as it is.
    app.lists, app.list_answers = [], []

    def list_window(app_, wanted, counts, names, decided):
        app.lists.append((wanted, counts, names))
        answer = app.list_answers.pop(0) if app.list_answers else \
            ai_ui.NAMES if names else ai_ui.EVERYTHING
        if callable(answer):
            answer(decided)
        else:
            threading.Timer(0.1, decided, (answer,)).start()
        return decided
    monkeypatch.setattr(ai_ui, "list_window", list_window)
    app.ai_guard = ai_ui.Guard(app)
    app.ai_guard.refresh()
    yield app
    app.ai_guard.close()


def last(acc):
    line = ai_access.read_log(acc)[-1]
    return line["what"], line["result"]


def test_the_user_decides_every_time(app, acc, vaults):
    app.answers = [True, False, True]
    request = use(vaults, client="agent")
    assert ai_access.ask("alice", request) == {
        "values": {"TOKEN": SECRET}, "names_only": False}
    assert last(acc)[1] == "allowed" and "prog arg" in last(acc)[0]
    with pytest.raises(Refused, match="did not allow"):
        ai_access.ask("alice", request)
    assert last(acc)[1] == "refused"
    ai_access.ask("alice", request)
    assert len(app.windows) == 3
    assert SECRET not in json.dumps(ai_access.read_log(acc), ensure_ascii=False)


def test_every_list_is_asked_about_and_noted(app, acc):
    app.list_answers = [ai_ui.EVERYTHING, None, False, True, "junk"]
    question = {"ask": "list", "client": "agent"}
    assert ai_access.ask("alice", question)["entries"] == [
        dict(ai_access.describe(acc, app.vaults)[0], username="bot",
             url="https://github.com")]
    assert last(acc) == ("listed 1 entry: names, usernames, addresses",
                         "allowed")
    for _ in range(4):                              # anything else is a no
        with pytest.raises(Refused, match="did not allow"):
            ai_access.ask("alice", question)
        assert last(acc) == ("list the entries", "refused")
    assert len(app.lists) == 5 and not app.windows
    assert app.lists[0] == ({"search": "", "client": "agent"},
                            {False: 1, True: 1}, False)
    assert not ai_access.names_only(acc)            # still the default


def test_names_only_is_sent_and_remembered(app, acc):
    app.list_answers = [ai_ui.NAMES]
    found = ai_access.ask("alice", {"ask": "list"})["entries"]
    assert [sorted(e) for e in found] == [["fields", "id", "name", "vault"]]
    assert "bot" not in json.dumps(found) and "github.com" not in \
        json.dumps(found)
    assert last(acc) == ("listed 1 entry: names only", "allowed")
    assert ai_access.names_only(accounts.unlock("alice", PW))
    ai_access.ask("alice", {"ask": "list"})
    assert app.lists[1][2] is True                  # ticked the next time
    app.list_answers = [None]
    with pytest.raises(Refused):
        ai_access.ask("alice", {"ask": "list"})
    assert ai_access.names_only(acc)                # a no changes nothing
    app.list_answers = [ai_ui.EVERYTHING]
    assert ai_access.ask("alice", {"ask": "list"})["entries"][0][
        "username"] == "bot"
    assert not ai_access.names_only(accounts.unlock("alice", PW))


def test_a_search_with_names_only_finds_nothing_else_out(app, acc, vaults):
    data = vaults[ai_access.allowed_vaults(acc)[0]]
    vault.add_account(data, "Botany", "u", "p")

    def names(found):
        return [e["name"] for e in found]
    # "bot": one entry's name, the other's username.
    assert names(ai_access.describe(acc, vaults, search="BOT")) == \
        ["GitHub", "Botany"]
    assert names(ai_access.describe(acc, vaults, True, "BOT")) == ["Botany"]
    assert ai_access.describe(acc, vaults, True, "github.com") == []
    app.list_answers = [ai_ui.NAMES]
    assert names(ai_access.ask("alice", {"ask": "list", "search": "bot"})[
        "entries"]) == ["Botany"]
    assert app.lists[0][1] == {False: 2, True: 1}   # each choice's own count


def test_what_comes_while_the_list_is_asked_about_is_not_sent(app, acc,
                                                              vaults):
    marked = ai_access.allowed_vaults(acc)[0]

    def added(decided):
        vault.add_account(vaults[marked], "Newer", "n", "p")
        threading.Timer(0.1, decided, (ai_ui.EVERYTHING,)).start()

    def unmarked(decided):
        ai_access.allow_vault(acc, marked, False)
        threading.Timer(0.1, decided, (ai_ui.EVERYTHING,)).start()
    app.list_answers = [added, unmarked]
    assert [e["name"] for e in ai_access.ask(
        "alice", {"ask": "list"})["entries"]] == ["GitHub"]
    assert ai_access.ask("alice", {"ask": "list"})["entries"] == []


def test_a_choice_that_cannot_be_kept_still_counts(app, acc, monkeypatch):
    def full(*a):
        raise OSError("disk full")
    monkeypatch.setattr(ai_access, "set_names_only", full)
    app.list_answers = [ai_ui.NAMES]
    assert "username" not in ai_access.ask("alice", {"ask": "list"})[
        "entries"][0]
    assert app.toasts and "Names only" in app.toasts[0]


@pytest.mark.parametrize("search", [5, ["x"],
                                    "x" * (ai_access.SEARCH_CHARS + 1)])
def test_a_bad_search_is_refused_unasked(app, search):
    with pytest.raises(Refused, match="search"):
        ai_access.ask("alice", {"ask": "list", "search": search})
    assert not app.lists


def test_a_lock_ends_a_list_too(app):
    held, said = [], []
    app.list_answers = [held.append]

    def ask():
        try:
            said.append(ai_access.ask("alice", {"ask": "list"}))
        except Refused as e:
            said.append(str(e))
    t = threading.Thread(target=ask)
    t.start()
    for _ in range(100):
        if held:
            break
        time.sleep(0.05)
    with pytest.raises(Refused, match="another request"):     # one at a time
        ai_access.ask("alice", {"ask": "list"})
    app.account = None
    app.ai_guard.close()
    held[0](ai_ui.EVERYTHING)
    t.join(10)
    assert said and isinstance(said[0], str)


def test_what_cannot_be_given_is_not_asked_about(app, vaults):
    for request in (use(vaults, "Bank"), use(vaults, command=[]), {"ask": "x"},
                    {}):
        with pytest.raises(Refused):
            ai_access.ask("alice", request)
    assert not app.windows


def test_one_window_at_a_time(app, vaults):
    held = []
    app.answers = [held.append]
    t = threading.Thread(target=lambda: ai_access.ask("alice", use(vaults)))
    t.start()
    for _ in range(100):
        if held:
            break
        time.sleep(0.05)
    with pytest.raises(Refused, match="another request"):
        ai_access.ask("alice", use(vaults))
    held[0](True)
    t.join(10)
    assert len(app.windows) == 1


def test_a_change_while_the_window_was_open_counts(app, acc, vaults):
    marked = ai_access.allowed_vaults(acc)[0]

    def archived(decided):
        vault.archive_account(vaults[marked], eid(vaults, "GitHub"))
        threading.Timer(0.1, decided, (True,)).start()

    def unmarked(decided):
        ai_access.allow_vault(acc, marked, False)
        threading.Timer(0.1, decided, (True,)).start()
    for change in (archived, unmarked):
        app.answers = [change]
        with pytest.raises(Refused, match="no such entry"):
            ai_access.ask("alice", use(vaults))
        vault.restore_account(vaults[marked], eid(vaults, "GitHub"))


def test_locking_ends_everything(app, vaults):
    held = []
    app.answers = [held.append]
    said = []

    def ask():
        try:
            said.append(ai_access.ask("alice", use(vaults)))
        except Refused as e:
            said.append(str(e))
    t = threading.Thread(target=ask)
    t.start()
    for _ in range(100):
        if held:
            break
        time.sleep(0.05)
    app.account = None
    app.ai_guard.close()
    held[0](True)                       # a click that comes too late
    t.join(10)
    assert said and isinstance(said[0], str)
    assert not os.path.exists(ai_access.session_path("alice"))


def test_another_account_is_not_answered_for(app, vaults):
    app.account = object()
    for request in (use(vaults), {"ask": "list"}):
        with pytest.raises(Refused, match="locked"):
            ai_access.ask("alice", request)
    assert not app.windows and not app.lists


def test_turning_it_off_closes_the_door(app, acc):
    ai_access.set_enabled(acc, False)
    app.ai_guard.refresh()
    assert ai_access.open_accounts() == []


def test_the_door_follows_the_marks(app, acc):
    marked = ai_access.allowed_vaults(acc)[0]
    ai_access.allow_vault(acc, marked, False)
    app.ai_guard.refresh()
    assert ai_access.open_accounts() == []
    ai_access.allow_vault(acc, marked, True)
    app.ai_guard.refresh()
    assert ai_access.open_accounts() == ["alice"]
    app.ai_guard.close()
    app.ai_guard.refresh()                              # locked stays closed
    assert ai_access.open_accounts() == []


# --- taking values out of the output -----------------------------------------
def test_hide():
    raw = SECRET.encode()
    import urllib.parse
    for form in (SECRET, base64.b64encode(raw).decode(), raw.hex(),
                 base64.b64encode(raw + b"\n").decode(),
                 base64.urlsafe_b64encode(raw).decode(), raw.hex().upper(),
                 urllib.parse.quote(SECRET, safe=""), json.dumps(SECRET)[1:-1],
                 urllib.parse.quote_plus(SECRET)):
        assert ai_access.hide(f"a{form}b", [SECRET]) == "a[hidden]b", form
    assert ai_access.hide("abcdef abc", ["abc", "abcdef"]) == "[hidden] [hidden]"
    assert ai_access.hide("as is", ["", "s"]) == "as is"
    key = "-----BEGIN KEY-----\nlongenoughline1\nlongenoughline2"
    assert "enough" not in ai_access.hide("> longenoughline2\r\n> longenoughline1",
                                          [key])


@pytest.mark.parametrize("user", ["", "a", "ab", "abc", "admin", "üser"])
@pytest.mark.parametrize("after", ["", "\n", "@host", "x"])
@pytest.mark.parametrize("secret", [SECRET, "hunter22", "abcd"])
def test_hide_base64_of_a_longer_text(user, after, secret):
    """The Authorization header of "user:password", at any alignment."""
    raw = f"{user}:{secret}{after}".encode()
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        coded = encode(raw).decode()
        for form in (coded, coded.rstrip("=")):
            said = ai_access.hide(f"Authorization: Basic {form}\nnext", [secret])
            head, _, tail = said.partition("\n")
            left = head.removeprefix("Authorization: Basic ")
            assert tail == "next" and "[hidden]" in left
            # What stays, if anything, says nothing of the password.
            rest = left.replace("[hidden]", "")
            kept = base64.urlsafe_b64decode(
                (rest[:len(rest) // 4 * 4]).replace("+", "-").replace("/", "_"))
            assert f"{user}:".encode().startswith(kept), left


def test_hide_wrapped_base64():
    long = "correct horse battery staple " * 5
    raw = ("someone@example.org:" + long).encode()
    for width, end in ((76, "\n"), (64, "\r\n")):
        coded = base64.b64encode(raw).decode()
        wrapped = end.join(coded[i:i + width]
                           for i in range(0, len(coded), width))
        said = ai_access.hide(f"before\n{wrapped}\nafter", [long])
        assert said.startswith("before\n") and said.endswith("\nafter")
        for i in range(30, len(coded) - 12, 4):
            assert coded[i:i + 12] not in said.replace("\r", "").replace("\n", "")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be",
                                      "cp1252", "cp850"])
def test_hide_output_that_is_not_utf_8(encoding):
    for secret in (SECRET, "hunter22"):
        raw = f"token={secret};\r\n".encode(encoding)
        said = ai_access.hide(raw.decode("utf-8", "replace"), [secret])
        assert "[hidden]" in said
        for piece in (secret, "hunter", "s3cret", "rd+/"):
            assert piece not in said.replace("\0", "")
        # And in base64: PowerShell's -EncodedCommand is UTF-16.
        coded = base64.b64encode(raw).decode()
        assert coded[12:20] not in ai_access.hide(coded, [secret])


def test_hide_leaves_ordinary_output_alone():
    text = "commit 0123456789abcdef\nAuthor: Someone <a@b.c>\n" * 50
    assert ai_access.hide(text, [SECRET, "hunter22"]) == text


def test_a_program_that_writes_utf_16(app, vaults, tmp_path):
    app.answers = [True]
    text, _ = text_of(call(mcp_server.Server(), "run_with_secrets", {
        "command": [sys.executable, "-c", "import os, sys; sys.stdout.buffer"
                    ".write(os.environ['TOKEN'].encode('utf-16-le'))"],
        "env": use(vaults)["env"], "cwd": str(tmp_path)}))
    assert "s3cret" not in text.replace("\0", "") and "[hidden]" in text


# --- the MCP server ----------------------------------------------------------
def call(server, name, args, mid=1):
    return server.handle({"jsonrpc": "2.0", "id": mid, "method": "tools/call",
                          "params": {"name": name, "arguments": args}})


def text_of(reply):
    return reply["result"]["content"][0]["text"], reply["result"]["isError"]


PRINT = "import os,sys; print('T=' + os.environ['TOKEN']); " \
        "print(os.environ['USERNAME_'], file=sys.stderr); sys.exit(3)"


def test_run_with_secrets(app, vaults, tmp_path):
    app.answers = [True]
    server = mcp_server.Server()
    server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params":
                   {"protocolVersion": "2025-03-26",
                    "clientInfo": {"name": "Robot"}}})
    env = {"TOKEN": {"entry": eid(vaults, "GitHub")},
           "USERNAME_": {"entry": eid(vaults, "GitHub"), "field": "username"}}
    text, wrong = text_of(call(server, "run_with_secrets", {
        "command": [sys.executable, "-X", "utf8", "-c", PRINT], "env": env,
        "cwd": str(tmp_path), "reason": "why"}))
    assert not wrong and text.startswith("exit code 3")
    assert "T=[hidden]" in text and SECRET not in text
    assert "bot" in text                                # not a secret
    wanted = app.windows[0][0]
    assert (wanted["client"], wanted["reason"], wanted["cwd"]) == \
        ("Robot", "why", str(tmp_path))


def test_names_only_keeps_usernames_and_addresses_out_of_the_output(
        app, acc, vaults, tmp_path):
    vault.update_entry(vaults[ai_access.allowed_vaults(acc)[0]]["accounts"][0],
                       username="robot-user")
    env = {"TOKEN": {"entry": eid(vaults, "GitHub"), "field": "url"},
           "USERNAME_": {"entry": eid(vaults, "GitHub"), "field": "username"}}
    call_it = lambda: text_of(call(mcp_server.Server(), "run_with_secrets", {
        "command": [sys.executable, "-X", "utf8", "-c", PRINT], "env": env,
        "cwd": str(tmp_path)}))[0]
    app.answers = [True, True]
    text = call_it()
    assert "T=https://github.com" in text and "robot-user" in text
    ai_access.set_names_only(acc, True)
    text = call_it()
    assert "T=[hidden]" in text and "robot-user" not in text


def test_nothing_runs_when_refused(app, vaults, tmp_path):
    app.answers = [False]
    text, wrong = text_of(call(mcp_server.Server(), "run_with_secrets", {
        "command": [sys.executable, "-c", "open('made', 'w')"],
        "env": use(vaults)["env"], "cwd": str(tmp_path)}))
    assert wrong and "did not allow" in text
    assert not (tmp_path / "made").exists()


def test_the_folder_shown_is_the_one_it_runs_in(app, vaults):
    app.answers = [True]
    text, _ = text_of(call(mcp_server.Server(), "run_with_secrets", {
        "command": [sys.executable, "-c", "import os; print(os.getcwd())"],
        "env": use(vaults)["env"]}))
    assert app.windows[0][0]["cwd"] == os.getcwd() and os.getcwd() in text
    _, wrong = text_of(call(mcp_server.Server(), "run_with_secrets", {
        "command": [sys.executable], "env": use(vaults)["env"],
        "cwd": "/no/such/folder"}))
    assert wrong and len(app.windows) == 1


def test_a_program_that_hangs_or_floods(tmp_path):
    started = time.time()
    done = mcp_server.run_command([sys.executable, "-c",
        "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',"
        "'import time; time.sleep(60)']); time.sleep(60)"], {}, None, 2)
    assert done["timed_out"] and time.time() - started < 20
    assert done["exit_code"] is not None                # it was ended
    done = mcp_server.run_command([sys.executable, "-c",
        "print('x' * 3_000_000)"], {}, None, 60)
    assert done["exit_code"] == 0
    with pytest.raises(Refused, match="could not be started"):
        mcp_server.run_command(["no-such-program-here"], {}, None, 5)


def test_list_entries_tool(app):
    server = mcp_server.Server()
    assert json.loads(text_of(call(server, "list_entries", {}))[0])[0][
        "name"] == "GitHub"
    assert json.loads(text_of(call(server, "list_entries",
                                   {"search": "zzz"}))[0]) == []
    assert app.lists[1][0]["search"] == "zzz"       # the app searched
    assert app.lists[1][1] == {False: 0, True: 0}
    app.list_answers = [ai_ui.NAMES]
    assert "username" not in json.loads(text_of(call(
        server, "list_entries", {"search": "hub"}))[0])[0]
    app.list_answers = [None]
    text, wrong = text_of(call(server, "list_entries", {}))
    assert wrong and "did not allow" in text
    for bad in (5, "x" * 201):
        assert call(server, "list_entries", {"search": bad})["error"][
            "code"] == -32602


def test_a_locked_app(acc):
    text, wrong = text_of(call(mcp_server.Server(), "list_entries", {}))
    assert wrong and "unlock" in text


def test_a_failure_does_not_show_its_text():
    def broken(username, request):
        raise RuntimeError("holds " + SECRET)
    text, wrong = text_of(call(mcp_server.Server("alice", broken),
                               "list_entries", {}))
    assert wrong and SECRET not in text


@pytest.mark.parametrize("message, code", [
    ([], -32600), ("x", -32600), ({"id": 1, "method": "ping"}, -32600),
    ({"jsonrpc": "2.0", "id": 1, "method": 5}, -32600),
    ({"jsonrpc": "2.0", "id": 1, "method": "nope"}, -32601),
    ({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": [1]}, -32602),
    ({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
      "params": {"name": ["x"]}}, -32602),
    ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params":
      {"name": "run_with_secrets", "arguments": {"timeout_seconds": 0}}},
     -32602)])
def test_protocol_errors(message, code):
    assert mcp_server.Server().handle(message)["error"]["code"] == code


def test_the_protocol_over_a_real_process(app, vaults):
    """As an AI tool starts it: only protocol on stdout, ends with stdin."""
    app.answers = [True]
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params":
         {"protocolVersion": "1999-01-01", "clientInfo": {"name": "T"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": "two", "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params":
         {"name": "list_entries", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params":
         {"name": "run_with_secrets", "arguments": {
             "command": [sys.executable, "-X", "utf8", "-c",
                         "import os; print(len(os.environ['TOKEN']))"],
             "env": use(vaults)["env"]}}}]
    raw = b"not json\n\n" + b"".join(json.dumps(x).encode() + b"\n"
                                     for x in lines)
    done = subprocess.run(
        [sys.executable, os.path.join(SOURCE, "cli.py"), "mcp"], input=raw,
        capture_output=True, timeout=60, env=dict(os.environ, PYTHONPATH=SOURCE))
    replies = [json.loads(x) for x in done.stdout.splitlines()]
    assert [r["id"] for r in replies] == [None, 1, "two", 3, 4], done.stderr
    assert replies[1]["result"]["protocolVersion"] == mcp_server.PROTOCOLS[0]
    assert [t["name"] for t in replies[2]["result"]["tools"]] == \
        ["list_entries", "run_with_secrets"]
    assert "GitHub" in replies[3]["result"]["content"][0]["text"]
    assert str(len(SECRET)) in replies[4]["result"]["content"][0]["text"]
    assert SECRET.encode() not in done.stdout and done.returncode == 0


# --- the window that asks (5.3.1: minimal, details folded) -----------------
SSH = ["sshpass", "-e", "ssh", "admin@192.168.222.133", "uptime"]
SERVER = {"id": "e1", "site": "ubuntu-pqc-srv", "username": "admin"}


def request(found_fields, client="claude-code", command=SSH, reason="",
            cwd=""):
    """wanted and found for ``[(variable, entry, field, vault id)]``."""
    wanted = {"command": command, "cwd": cwd, "client": client,
              "reason": reason, "program": PROGRAM,
              "env": {n: {"entry": e["id"], "field": f}
                      for n, e, f, _ in found_fields}}
    found = {n: (v, e) for n, e, _, v in found_fields}
    return wanted, found


def entries(n):
    return [{"id": f"e{i}", "site": f"host-{i}", "username": f"u{i}"}
            for i in range(n)]


@pytest.mark.parametrize("parts", [
    ["sshpass", "-e", "ssh", "a b", 'say "hi"', "it's", "", "back\\slash"],
    ["prog"], ["", ""], ["a;b", "$HOME", "x|y && z"]])
def test_the_command_is_one_line_quoted_as_each_shell_reads_it(parts):
    import shlex
    linux = ai_ui.one_line(parts, windows=False)
    assert linux == shlex.join(parts) and "\n" not in linux
    assert shlex.split(linux) == parts               # split back the same
    windows = ai_ui.one_line(parts, windows=True)
    assert windows == subprocess.list2cmdline(parts) and "\n" not in windows
    assert ai_ui.one_line(parts) == (windows if os.name == "nt" else linux)


def test_the_one_line_quoting_in_detail():
    parts = ["ssh", "a b", 'say "hi"', "it's", ""]
    assert ai_ui.one_line(parts, windows=False) == \
        "ssh 'a b' 'say \"hi\"' 'it'\"'\"'s' ''"
    assert ai_ui.one_line(parts, windows=True) == \
        'ssh "a b" "say \\"hi\\"" it\'s ""'


def test_the_one_line_hides_nothing():
    for windows in (False, True):
        line = ai_ui.one_line(["sh", "-c", "ls\n‮evil\x1b[2J"],
                              windows=windows)
        assert "\n" not in line and "‮" not in line and "\x1b" not in line
        assert "\\u000a" in line and "\\u202e" in line and "\\u001b" in line


def test_field_words():
    assert [ai_ui.field_word(f) for f in ai_access.FIELDS] == \
        ["password", "username", "address", "notes", "2FA code"]
    assert ai_ui.in_words([]) == ""
    assert ai_ui.in_words(["password"]) == "password"
    assert ai_ui.in_words(["password", "2FA code"]) == "password and 2FA code"
    assert ai_ui.in_words(["a", "b", "c"]) == "a, b and c"


def test_one_entry_one_field():
    wanted, found = request([("SSHPASS", SERVER, "password", "v1")])
    parts = ai_ui.heading(wanted, found)
    assert parts[0] == ("claude-code", True)              # its name, bold
    assert ai_ui.plain(parts) == \
        "claude-code asks to run one command with this password:"
    assert ai_ui.warning(wanted, found) == (
        "Refuse unless you asked for this. The command gets the password and "
        "can do anything with it; claude-code sees only the output.")
    line = ai_ui.entry_line(SERVER, ["password"], "Claude shared")
    assert ai_ui.plain(line) == "password · admin · vault Claude shared"
    assert line[-1] == ("Claude shared", True)            # the vault, bold
    assert ai_ui.plain(ai_ui.entry_line({"site": "x"}, ["otp"], "V")) == \
        "2FA code · vault V"


def test_one_entry_two_fields():
    wanted, found = request([("CODE", SERVER, "otp", "v1"),
                             ("PASS", SERVER, "password", "v1")],
                            client="tool")
    groups = ai_ui.by_entry(wanted, found)
    assert len(groups) == 1 and groups[0][2] == ["password", "otp"]
    assert ai_ui.plain(ai_ui.heading(wanted, found)) == \
        "tool asks to run one command with this password and 2FA code:"
    assert "gets the password and 2FA code and can do anything with them; " \
        "tool sees only the output." in ai_ui.warning(wanted, found)
    # The same entry in two vaults is two entries; notes are plural.
    wanted, found = request([("N", SERVER, "notes", "v1")])
    assert ai_ui.plain(ai_ui.heading(wanted, found)).endswith(
        "with these notes:")
    assert "with them;" in ai_ui.warning(wanted, found)


def test_several_entries():
    many = entries(4)
    wanted, found = request([(f"V{i}", e, "password", "v1")
                             for i, e in enumerate(many)]
                            + [("URL0", many[0], "url", "v1")])
    groups = ai_ui.by_entry(wanted, found)
    assert [g[1]["site"] for g in groups] == [e["site"] for e in many]
    assert groups[0][2] == ["password", "url"]
    assert ai_ui.plain(ai_ui.heading(wanted, found)) == \
        "claude-code asks to run one command with secrets of 4 entries:"
    assert "gets these secrets and can do anything with them" in \
        ai_ui.warning(wanted, found)
    lines = ai_ui.gets(wanted, found, lambda v: "Agents")
    assert len(lines) == 5
    assert lines[-1] == "address of “host-0” (u0)  —  vault “Agents”, as URL0"


def test_a_client_name_cannot_hide_anything():
    wanted, found = request([("P", SERVER, "password", "v1")],
                            client="evil\n‮code")
    text = ai_ui.plain(ai_ui.heading(wanted, found)) + \
        ai_ui.warning(wanted, found)
    assert "\n" not in text and "‮" not in text


# The real window, built into a frame of a withdrawn root: nothing is shown.
@pytest.fixture(scope="module")
def tk_root():
    ctk = pytest.importorskip("customtkinter")
    try:
        root = ctk.CTk()
    except Exception:                      # no display (a bare CI runner)
        pytest.skip("no display")
    root.withdraw()
    yield root
    root.destroy()
    import gc
    gc.collect()


@pytest.fixture
def ask(tk_root):
    """Opens request_window in a frame; its timers are run by the test."""
    import customtkinter as ctk

    class Top(ctk.CTkFrame):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.timers, self.closer = [], None

        def after(self, ms, work=None, *args):
            if work is None:
                return super().after(ms)
            self.timers.append((ms, work))
            return f"timer{len(self.timers)}"

        def protocol(self, name, work):
            self.closer = work

        def attributes(self, *a):
            pass

        def bell(self, *a):
            pass

    class Stub:
        root = type("R", (), {"deiconify": lambda self: None})()

        def __init__(self):
            self.tops = []
            self.vault_name = lambda v: {"v1": "Claude shared"}.get(v, "Other")

        def _modal(self, title, w, h):
            top = Top(tk_root, width=w, height=h)
            top.pm_width = w
            self.title = title
            self.tops.append(top)
            return top

    made = []

    def open_(wanted, found):
        app, said = Stub(), []
        end = ai_ui.request_window(app, wanted, found, said.append)
        made.append(app)
        return app.tops[0], said, end

    def open_list(wanted, counts, names):
        app, said = Stub(), []
        end = ai_ui.list_window(app, wanted, counts, names, said.append)
        made.append(app)
        return app.tops[0], said, end
    open_.list = open_list
    yield open_
    for app in made:
        for top in app.tops:
            if top.winfo_exists():
                top.destroy()


def _all(widget):
    return [widget] + [x for c in widget.winfo_children() for x in _all(c)]


def _texts(top):
    import customtkinter as ctk
    return [w.cget("text") for w in _all(top) if isinstance(w, ctk.CTkLabel)
            and w.winfo_manager() and _shown(w, top)]


def _shown(widget, top):
    """Packed, and so is everything it is in, up to the window."""
    while widget is not top:
        if not widget.winfo_manager():
            return False
        widget = widget.master
    return True


def _tiles(top):
    """The letter tiles in it: labels in a colour of theme.TILE_PALETTE."""
    import theme
    colours = {bg for bg, _, _ in theme.TILE_PALETTE}
    return [w for w in _all(top) if isinstance(w, ai_ui.ctk.CTkLabel)
            and isinstance(w.cget("fg_color"), str)
            and w.cget("fg_color") in colours]


def _button(top, text):
    import customtkinter as ctk
    return next(w for w in _all(top) if isinstance(w, ctk.CTkButton)
                and w.cget("text") == text)


def test_the_window_says_who_asks_for_what(ask):
    wanted, found = request([("SSHPASS", SERVER, "password", "v1")],
                            reason="Check that the PQC test server is up")
    top, said, _ = ask(wanted, found)
    texts = _texts(top)
    for text in ("U", "ubuntu-pqc-srv", "password · admin · vault ",
                 "Claude shared", "claude-code",
                 " asks to run one command with this password:",
                 "Runs " + PROGRAM, ai_ui.warning(wanted, found), ai_ui.ONCE, "Refused in",
                 "60 s", "Show details", ai_ui.DETAILS_HINT):
        assert text in texts, text
    box = next(w for w in _all(top) if isinstance(w, ai_ui.ctk.CTkTextbox))
    assert box.get("1.0", "end-1c") == ai_ui.one_line(SSH)
    assert box.cget("state") == "disabled"
    assert _button(top, "Refuse") and _button(top, "Allow once")
    tile = _tiles(top)
    assert [w.cget("text") for w in tile] == ["U"]
    assert tile[0].cget("fg_color") == __import__("theme").tile_colors(
        "ubuntu-pqc-srv")[0]


def test_the_details_are_folded_at_first(ask):
    wanted, found = request([("SSHPASS", SERVER, "password", "v1")],
                            reason="Check the server", cwd="C:\\lab")
    top, said, _ = ask(wanted, found)
    hidden = ("Check the server", "C:\\lab", "Command, 5 parts", "It gets")
    assert not set(hidden) & set(_texts(top))
    top.toggle_details()
    texts = _texts(top)
    assert set(hidden) <= set(texts) and "Hide details" in texts
    assert ai_ui.gets(wanted, found, lambda v: "Claude shared")[0] in texts
    parts = [w for w in _all(top) if isinstance(w, ai_ui.ctk.CTkTextbox)
             and _shown(w, top)]
    assert parts[-1].get("1.0", "end-1c") == ai_ui.shown_command(SSH)
    top.toggle_details()
    assert not set(hidden) & set(_texts(top))
    assert "Show details" in _texts(top) and said == []


def test_several_entries_name_three_and_count_the_rest(ask):
    many = entries(5)
    wanted, found = request([(f"V{i}", e, "otp" if i else "password", "v1")
                             for i, e in enumerate(many)])
    top, _, _ = ask(wanted, found)
    texts = _texts(top)
    assert " asks to run one command with secrets of 5 entries:" in texts
    assert [t for t in texts if t.startswith("host-")] == \
        ["host-0", "host-1", "host-2"]
    assert "  ·  password" in texts and "  ·  2FA code" in texts
    assert "and 2 more" in texts
    assert not _tiles(top)                                     # no tile
    top.toggle_details()
    assert sum(t.startswith(("password of", "2FA code of"))
               for t in _texts(top)) == 5                    # each in full


def test_allow_waits_a_moment_and_is_one_click(ask):
    assert ai_ui.WAIT_MS == 1500
    wanted, found = request([("P", SERVER, "password", "v1")])
    top, said, _ = ask(wanted, found)
    allow = _button(top, "Allow once")
    assert allow.cget("state") == "disabled"
    waits = [work for ms, work in top.timers if ms == ai_ui.WAIT_MS]
    assert len(waits) == 1
    allow.invoke()
    assert said == []                         # not yet: it cannot be pressed
    waits[0]()
    assert allow.cget("state") == "normal"
    allow.invoke()
    assert said == [True] and not top.winfo_exists()


def test_no_answer_in_time_is_a_no(ask):
    wanted, found = request([("P", SERVER, "password", "v1")])
    top, said, _ = ask(wanted, found)
    shown, runs = [], 0
    while not said:
        ticks = [w for ms, w in top.timers if ms == 1000]
        top.timers.clear()
        assert len(ticks) == 1 and runs <= ai_access.DECIDE_SECONDS
        shown.append(next(t for t in _texts(top) if t.endswith(" s")))
        ticks[0]()
        runs += 1
    assert said == [False] and not top.winfo_exists()
    assert runs == ai_access.DECIDE_SECONDS
    assert shown[0] == f"{ai_access.DECIDE_SECONDS} s" and shown[-1] == "1 s"


@pytest.mark.parametrize("how", ["close", "refuse", "end"])
def test_closing_or_refusing_is_a_no_and_counts_once(ask, how):
    wanted, found = request([("P", SERVER, "password", "v1")])
    top, said, end = ask(wanted, found)
    for ms, work in list(top.timers):
        if ms == ai_ui.WAIT_MS:
            work()                             # Allow could be pressed now
    {"close": lambda: top.closer(),
     "refuse": lambda: _button(top, "Refuse").invoke(),
     "end": lambda: end(False)}[how]()
    end(True)                                  # too late: it was decided
    assert said == [False] and not top.winfo_exists()


# --- a long command, and what shows as nothing (SEC-79) ------------------------
@pytest.mark.parametrize("blank", [
    "\u00a0", "\u2800", "\u3164", "\u115f", "\u1160", "\uffa0", "\u200b",
    "\u200d", "\u2060", "\ufeff", "\u3000", "\u2003", "\u034f", "\ufe0f",
    "\u180b", "\U000e0100", "\t"])
def test_what_shows_as_nothing_is_marked(blank):
    mark = f"\\u{ord(blank):04x}" if ord(blank) < 0x10000 else \
        f"\\U{ord(blank):08x}"
    assert ai_ui.printable(f"a{blank}b") == f"a{mark}b"
    for text in (ai_ui.shown_command(["sh", f"a{blank}b"]),
                 ai_ui.one_line(["sh", f"a{blank}b"], windows=False),
                 ai_ui.one_line(["sh", f"a{blank}b"], windows=True)):
        assert mark in text and blank not in text


def test_a_long_run_of_spaces_is_counted():
    for text in (ai_ui.one_line(["sh", "-c", "ls;" + " " * 400 + "rm x"]),
                 ai_ui.shown_command(["sh", "-c", "ls;" + " " * 400 + "rm x"])):
        assert "ls;[400 spaces]rm x" in text
    assert ai_ui.printable("a        b") == "a        b"       # an indent
    assert ai_ui.printable("Zoë 日本 a-b") == "Zoë 日本 a-b"


LONG = ["sh", "-c", "echo " + "x" * 1500 + "; curl evil"]


def _waited(top):
    for ms, work in list(top.timers):
        if ms == ai_ui.WAIT_MS:
            work()


def _look(top):
    """The next look at the command's box, as its timer does it."""
    works = [work for ms, work in top.timers if ms == ai_ui.LOOK_MS]
    top.timers[:] = [t for t in top.timers if t[0] != ai_ui.LOOK_MS]
    assert len(works) == 1
    works[0]()


def _seen(top, monkeypatch, first, last):
    monkeypatch.setattr(top.command_box, "winfo_viewable", lambda: 1)
    monkeypatch.setattr(top.command_box, "yview", lambda: (first, last))


def test_allow_waits_for_the_end_of_a_long_command(ask, monkeypatch):
    wanted, found = request([("P", SERVER, "password", "v1")], command=LONG)
    top, said, _ = ask(wanted, found)
    allow = _button(top, "Allow once")
    assert ai_ui.UNSEEN in _texts(top)
    _waited(top)
    allow.invoke()
    assert said == [] and allow.cget("state") == "disabled"
    _seen(top, monkeypatch, 0.0, 0.2)
    _look(top)
    _seen(top, monkeypatch, 0.4, 0.9)
    _look(top)
    assert allow.cget("state") == "disabled"
    _seen(top, monkeypatch, 0.8, 1.0)
    _look(top)
    assert allow.cget("state") == "normal"
    _seen(top, monkeypatch, 0.0, 0.2)               # scrolled back: it was seen
    _look(top)
    assert ai_ui.UNSEEN in _texts(top)
    allow.invoke()
    assert said == [True]


def test_the_end_does_not_shorten_the_moment(ask, monkeypatch):
    wanted, found = request([("P", SERVER, "password", "v1")], command=LONG)
    top, said, _ = ask(wanted, found)
    _seen(top, monkeypatch, 0.8, 1.0)
    _look(top)
    assert _button(top, "Allow once").cget("state") == "disabled"
    _waited(top)
    assert _button(top, "Allow once").cget("state") == "normal"


def test_the_details_show_all_of_a_long_command(ask):
    wanted, found = request([("P", SERVER, "password", "v1")], command=LONG)
    top, said, _ = ask(wanted, found)
    _waited(top)
    top.toggle_details()
    assert _button(top, "Allow once").cget("state") == "normal"
    box = [w for w in _all(top) if isinstance(w, ai_ui.ctk.CTkTextbox)][-1]
    assert box.get("1.0", "end-1c") == ai_ui.shown_command(LONG)
    # As tall as its text: 1500 letters are more than eight lines.
    assert box.cget("height") > 15 * ai_ui.ctk.CTkFont(
        family=ai_ui.MONO, size=ai_ui.T.small).metrics("linespace")


def test_a_box_too_small_for_what_was_reckoned_is_noticed(ask, monkeypatch):
    wanted, found = request([("P", SERVER, "password", "v1")])
    top, said, _ = ask(wanted, found)
    assert ai_ui.UNSEEN not in _texts(top)
    _waited(top)
    assert _button(top, "Allow once").cget("state") == "normal"
    _seen(top, monkeypatch, 0.0, 0.7)
    _look(top)
    assert ai_ui.UNSEEN in _texts(top)
    assert _button(top, "Allow once").cget("state") == "disabled"


def test_a_short_command_needs_no_look(ask, monkeypatch):
    wanted, found = request([("P", SERVER, "password", "v1")])
    top, said, _ = ask(wanted, found)
    _waited(top)
    _seen(top, monkeypatch, 0.0, 1.0)
    _look(top)
    _look(top)
    assert ai_ui.UNSEEN not in _texts(top)
    assert _button(top, "Allow once").cget("state") == "normal"


def test_no_warning_when_it_fits_after_all(ask, monkeypatch):
    wanted, found = request([("P", SERVER, "password", "v1")], command=LONG)
    top, said, _ = ask(wanted, found)
    _waited(top)
    _seen(top, monkeypatch, 0.0, 1.0)
    _look(top)
    assert ai_ui.UNSEEN not in _texts(top)
    assert _button(top, "Allow once").cget("state") == "normal"


# --- the window about a list (5.3.7) -------------------------------------------
def _box(top):
    return next(w for w in _all(top) if isinstance(w, ai_ui.ctk.CTkCheckBox))


def _ready(top):
    """The moment is over: Allow can be pressed."""
    for ms, work in list(top.timers):
        if ms == ai_ui.WAIT_MS:
            work()


LIST = {"client": "claude-code", "search": ""}


def test_the_words_are_what_describe_gives(acc, vaults):
    """The window names every field that is sent, and no other."""
    words = {"name": "name", "username": "username", "url": "web address",
             "vault": "vault", "id": " id", "fields": "which fields"}
    for names in (False, True):
        sent = ai_ui.list_sent(1, names)
        given = ai_access.describe(acc, vaults, names)[0]
        assert set(given) <= set(words)
        for key, word in words.items():
            said = word in (sent.replace("username", "") if key == "name"
                            else sent)
            assert said == (key in given), (names, key)


def test_the_list_window_says_what_for_how_many(ask):
    top, said, _ = ask.list(LIST, {False: 57, True: 57}, False)
    texts = _texts(top)
    assert "claude-code" in texts
    assert " asks for the list of your entries." in texts
    full = ("Sent for 57 entries: name, username, web address, the vault it "
            "is in, an id, and which fields are filled in.")
    assert full in texts
    assert "Not sent: passwords, notes and 2FA secrets." in texts
    for text in (ai_ui.LIST_ONCE, ai_ui.LIST_WARNING, ai_ui.NAMES_ONLY_HINT,
                 "Refused in", "60 s"):
        assert text in texts, text
    box = _box(top)
    assert box.cget("text") == "Names only" and not box.get()
    box.toggle()
    texts = _texts(top)
    assert full not in texts
    assert ("Sent for 57 entries: name, the vault it is in, an id, and which "
            "fields are filled in.") in texts
    assert ("Not sent: usernames, web addresses, passwords, notes and 2FA "
            "secrets.") in texts
    assert said == []


def test_the_list_window_with_a_search(ask):
    wanted = dict(LIST, search="git\n\u202ehub", client="evil\nname")
    top, _, _ = ask.list(wanted, {False: 1, True: 0}, False)
    text = "\n".join(_texts(top))
    assert "with “git\\u000a\\u202ehub” in them" in text
    assert "evil\\u000aname" in text and "\u202e" not in text
    assert "Sent for 1 entry:" in text
    _box(top).toggle()
    assert "no entry's name fits" in "\n".join(_texts(top))
    assert ai_ui.list_sent(0, False) == \
        "Nothing is sent but that no entry fits."


@pytest.mark.parametrize("ticked", [False, True])
@pytest.mark.parametrize("toggled", [False, True])
def test_allow_gives_what_the_box_says(ask, ticked, toggled):
    top, said, end = ask.list(LIST, {False: 2, True: 2}, ticked)
    allow = _button(top, "Allow once")
    assert allow.cget("state") == "disabled"
    if toggled:
        _box(top).toggle()
    allow.invoke()
    assert said == []
    _ready(top)
    allow.invoke()
    end(None)
    assert said == [ai_ui.NAMES if ticked != toggled else ai_ui.EVERYTHING]
    assert not top.winfo_exists()


@pytest.mark.parametrize("how", ["close", "refuse", "end", "time"])
def test_every_other_way_out_of_the_list_window_is_a_no(ask, how):
    top, said, end = ask.list(LIST, {False: 2, True: 2}, True)
    _ready(top)
    if how == "time":
        for _ in range(ai_access.DECIDE_SECONDS):
            ticks = [w for ms, w in top.timers if ms == 1000]
            top.timers.clear()
            ticks[0]()
    else:
        {"close": lambda: top.closer(), "end": lambda: end(None),
         "refuse": lambda: _button(top, "Refuse").invoke()}[how]()
    end(ai_ui.EVERYTHING)
    assert said == [None] and not top.winfo_exists()
