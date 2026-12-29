"""
5.4: "Check the members of this vault" and "Not on the server any more", in
the real windows, built into a frame of a withdrawn root (as in
test_new_look: nothing is shown).
"""

import pytest

import account_sync
import accounts
import sharing_ui
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import theme  # noqa: E402
import vaults_ui  # noqa: E402

from test_list_speed import root, app, list_height, pump  # noqa: E402,F401
from test_account_sync import cheap_argon2  # noqa: E402,F401
from test_new_look import everything, frame_modal, labels  # noqa: E402,F401
from test_untrusted_server import someone  # noqa: E402


@pytest.fixture(params=["dark", "light"])
def look(request):
    before = gui.ctk.get_appearance_mode()
    gui.ctk.set_appearance_mode(request.param)
    yield request.param
    gui.ctk.set_appearance_mode(before)


def buttons(widget):
    return {w.cget("text"): w for w in everything(widget)
            if isinstance(w, gui.ctk.CTkButton)}


def texts(widget):
    return [w.cget("text") for w in labels(widget)]


def person(account, name, status="new", problem=""):
    keys = None
    if not problem:
        import account_crypto as ac
        reply = someone(name)[1]
        raw = [ac._unb64(reply[k], k) for k in (
            "public_key", "signing_key", "mlkem_public", "mldsa_public")]
        keys = {"username": name, "public_key": raw[0], "signing_key": raw[1],
                "mlkem_public": raw[2], "mldsa_public": raw[3],
                "fingerprint": ac.fingerprint_v2(*raw), "status": status,
                "verified": False}
    return {"username": name, "role": "editor", "keys": keys,
            "problem": problem, "confirmed": False}


@pytest.fixture
def check(app, frame_modal, monkeypatch):               # noqa: F811
    """check(people, act, **how): the dialog with those members; ``act``
    presses its buttons while it is open. Gives what it did on the server."""
    changed = []

    def at_once(app, work, done, failed):
        try:
            got = work(None)
        except Exception as e:
            return failed(e)
        done(got)

    def change_key(account, server, vault_id, data, remove=()):
        changed.append(sorted(remove))
        return data
    monkeypatch.setattr(sharing_ui, "_with_server", at_once)
    monkeypatch.setattr(account_sync, "change_key", change_key)

    def run(people, act, **how):
        monkeypatch.setattr(account_sync, "members_to_check",
                            lambda *a: people)
        monkeypatch.setattr(app.root, "wait_window", act)
        return sharing_ui.check_members_dialog(app, app.work_id, **how), changed
    return run


def test_everyone_is_shown_and_nobody_is_let_through_unasked(app, check, look):
    app.account.mark_vault(app.work_id, check_members=True)
    people = [person(app.account, "bob"), person(app.account, "eve")]

    def act(top):
        shown = " ".join(texts(top))
        for one in people:
            assert one["username"] in shown
            assert one["keys"]["fingerprint"] in shown
        assert "Not confirmed for this vault yet" in shown
        buttons(top)["Done"].invoke()
        assert top.winfo_exists()
        assert any("Confirm or remove first: bob, eve" == t for t in texts(top))
    done, changed = check(people, act)
    assert done is False and changed == []
    assert app.account.confirmed_members(app.work_id) == {}
    assert app.account.vault_record(app.work_id)["check_members"] is True


def test_confirming_everyone_clears_the_mark(app, check):
    app.account.mark_vault(app.work_id, check_members=True)
    bob = person(app.account, "bob")

    def act(top):
        buttons(top)["It matches"].invoke()
        buttons(top)["Done"].invoke()
    done, changed = check([bob], act)
    assert done and changed == []                # the next sync does the rest
    assert app.account.member_confirmed(app.work_id, "bob")
    assert not app.account.vault_record(app.work_id)["check_members"]


def test_removing_the_stranger_changes_the_key_once(app, check):
    bob, eve = person(app.account, "bob"), person(app.account, "eve")

    def act(top):
        remove = [w for w in everything(top) if isinstance(w, gui.ctk.CTkButton)
                  and w.cget("text") == "Remove"]
        remove[0].invoke()                       # eve
        match = [w for w in everything(top) if isinstance(w, gui.ctk.CTkButton)
                 and w.cget("text") == "It matches"]
        match[-1].invoke()                       # bob
        buttons(top)["Done"].invoke()
    done, changed = check([eve, bob], act)
    assert done and changed == [["eve"]]
    assert app.account.member_confirmed(app.work_id, "bob")
    assert not app.account.member_confirmed(app.work_id, "eve")


def test_the_removal_that_asked_goes_on(app, check):
    def act(top):
        assert "carol" not in " ".join(texts(top))      # she leaves anyway
        buttons(top)["It matches"].invoke()
        buttons(top)["Continue"].invoke()
    done, changed = check([person(app.account, "bob"),
                           person(app.account, "carol")], act,
                          leaving=["carol"], rekey=True)
    assert done and changed == [["carol"]]


def test_a_member_without_keys_says_why(app, check):
    def act(top):
        assert "bob has not updated" in texts(top)
        assert "It matches" not in buttons(top)
        buttons(top)["Done"].invoke()
    done, _ = check([person(app.account, "bob", problem="bob has not updated")],
                    act)
    assert done


# --- the Vaults window ------------------------------------------------------
def test_the_vaults_window_shows_the_marks(app, frame_modal, look):
    app.account.set_server("http://127.0.0.1:1")
    app.account.mark_vault(app.work_id, on_server=True, check_members=True)
    assert vaults_ui._status(app, app.work_id) == (
        "Check the members of this vault.", theme.WARN)
    vaults_ui.vaults_dialog(app)
    top = frame_modal[-1]
    assert any("Check the members of this vault." in t for t in texts(top))
    assert "Check" in buttons(top)


@pytest.mark.parametrize("taken", [False, True])
def test_a_vault_not_on_the_server_can_be_put_there_or_deleted(
        app, frame_modal, look, taken):
    account = app.account
    account.set_server("http://127.0.0.1:1")
    account_sync._keep_here(account, app.work_id, id_taken=taken)
    vaults_ui.vaults_dialog(app)
    top = frame_modal[-1]
    said = " ".join(texts(top))
    assert ("Not on this server" if taken else
            "Not on the server any more") in said
    assert "Delete" in buttons(top)
    buttons(top)["Put back"].invoke()
    pump(app)
    (vault_id,) = [v for v in account.vault_ids() if v != account.personal_id]
    assert (vault_id != app.work_id) is taken
    record = account.vault_record(vault_id)
    assert not record.get("on_server") and not record.get("gone_from_server")
    # The window has its entries, under the new id too.
    assert sorted(e["site"] for e in app.vaults[vault_id]["accounts"]) == [
        f"Work {i}" for i in range(4)]


def test_the_vaults_window_shows_your_own_fingerprint(app, frame_modal, look,
                                                      monkeypatch):
    """Also with the personal vault only: someone about to share a first
    vault with you has to compare it."""
    account = app.account
    monkeypatch.setattr(account, "vault_ids", lambda: [account.personal_id])
    copied = []
    monkeypatch.setattr(app, "_copy", lambda text, said: copied.append(text))
    vaults_ui.vaults_dialog(app)
    top = frame_modal[-1]
    assert texts(top).count(account.fingerprint) == 1
    assert "Members" not in buttons(top)
    buttons(top)["Copy"].invoke()
    assert copied == [account.fingerprint]
