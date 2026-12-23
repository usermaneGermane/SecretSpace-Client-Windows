"""
Entries without a password (SEC-44, 5.3.5), on the real main window: the
edit window saves one, the details pane shows no Password row for it (as
there is no Address row without an address), and an earlier version
without a password has nothing to show or copy.

The real window on a withdrawn Tk root, as in test_new_look: nothing is
shown.
"""

import pytest

import dialogs
import history_ui
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")

from test_list_speed import root, app, list_height, pump  # noqa: E402,F401
from test_account_sync import cheap_argon2  # noqa: E402,F401
from test_new_look import everything, labels, frame_modal  # noqa: E402,F401


def save_button(form):
    return next(w for w in everything(form.buttons)
                if isinstance(w, gui.ctk.CTkButton)
                and w.cget("text") in ("Save entry", "Save changes"))


def personal(app):
    return app.vaults[app.account.personal_id]


def texts_of(widget):
    return [w.cget("text") for w in labels(widget)]


def buttons_of(widget):
    return [w.cget("text") for w in everything(widget)
            if isinstance(w, gui.ctk.CTkButton)]


@pytest.fixture
def no_questions(app, monkeypatch):
    """Fail on any confirm window: none is expected here."""
    def confirm(*args, **kw):
        raise AssertionError(f"unexpected question: {args}")
    monkeypatch.setattr(app, "_confirm", confirm)


# ---------------------------------------------------------------------------
# The edit window
# ---------------------------------------------------------------------------
def test_a_new_entry_saves_without_a_password(app, frame_modal, no_questions):
    top = dialogs.account_dialog(app, None)
    form = top.form
    form.site.insert(0, "Forum")
    form.user.insert(0, "me@forum")
    assert form.password.get() == ""
    save_button(form).invoke()
    (entry,) = [a for a in personal(app)["accounts"] if a["site"] == "Forum"]
    assert entry["password"] == "" and entry["username"] == "me@forum"
    assert not entry.get("history")
    # Saved to disk too, not only in memory.
    on_disk = app.account.vault_file(None).load()["accounts"]
    assert [a["password"] for a in on_disk if a["site"] == "Forum"] == [""]


def test_the_name_is_still_needed(app, frame_modal, no_questions):
    before = len(personal(app)["accounts"])
    top = dialogs.account_dialog(app, None)
    save_button(top.form).invoke()
    assert len(personal(app)["accounts"]) == before
    assert "Name is required." in texts_of(top)
    assert "Password is required." not in texts_of(top)


def test_an_edit_can_remove_the_password_and_keeps_the_old_one(
        app, frame_modal, no_questions):
    entry = personal(app)["accounts"][1]
    old = entry["password"]
    assert old
    top = dialogs.account_dialog(app, entry)
    top.form.password.delete(0, "end")
    save_button(top.form).invoke()
    saved = vault.find_entry(personal(app), entry["id"])
    assert saved["password"] == ""
    assert saved["history"][-1]["password"] == old
    assert saved["history"][-1]["changed"] == ["password"]


def test_an_entry_without_a_password_opens_and_saves_unchanged(
        app, frame_modal, no_questions):
    entry = vault.add_account(personal(app), "Forum", "me@forum", "")
    top = dialogs.account_dialog(app, entry)
    assert top.form.password.get() == ""
    save_button(top.form).invoke()
    saved = vault.find_entry(personal(app), entry["id"])
    assert saved["password"] == "" and not saved.get("history")


# ---------------------------------------------------------------------------
# The details pane
# ---------------------------------------------------------------------------
def open_bare(app, **fields):
    entry = vault.add_account(personal(app), "Forum", "me@forum", "", **fields)
    app._save()
    app.refresh_account_list()
    app._select(entry["id"])
    pump(app)
    return entry


def test_no_password_row_without_a_password(app, monkeypatch):
    copied = []
    monkeypatch.setattr(app, "_copy", lambda text, message, sensitive=False:
                        copied.append((text, message)))
    open_bare(app, url="https://forum.example")
    texts = texts_of(app.detail)
    assert "Username" in texts and "Address" in texts
    assert "Password" not in texts
    assert "Strength" not in texts             # nothing to rate
    # Every Copy left copies something real, never an empty password.
    for w in everything(app.detail):
        if isinstance(w, gui.ctk.CTkButton) and w.cget("text") == "Copy":
            w.invoke()
    assert copied and all(text for text, _ in copied)
    assert "Password copied" not in [m for _, m in copied]


def test_the_password_row_is_back_with_a_password(app):
    entry = open_bare(app)
    assert "Password" not in texts_of(app.detail)
    vault.update_entry(app._selected_entry(), password="now-one")
    app._show_detail()
    pump(app)
    texts = texts_of(app.detail)
    assert "Password" in texts and "Strength" in texts


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------
def test_an_earlier_version_without_a_password_has_nothing_to_copy(app):
    # "" -> "first" -> "second": two earlier versions, one without a
    # password. (A version equal to the current one is not kept.)
    entry = vault.add_account(personal(app), "Forum", "me@forum", "")
    vault.update_entry(entry, password="first")
    vault.update_entry(entry, password="second")
    frame = history_ui.panel(app, app.root, entry, bare=True)
    try:
        rows = {}
        for w in frame.winfo_children():
            if w.grid_info():
                rows.setdefault(int(w.grid_info()["row"]), []).append(w)
        lines = [ws for r, ws in sorted(rows.items()) if r >= 1
                 and any(isinstance(w, gui.ctk.CTkButton)
                         and w.cget("text") == "Revert" for w in ws)]
        assert len(lines) == 2
        by_password = {}
        for ws in lines:
            words = [w.cget("text") for w in ws]
            by_password["empty" if history_ui.NO_PASSWORD in words
                        else "set"] = words
        assert "Show" in by_password["set"] and "Copy" in by_password["set"]
        assert "Show" not in by_password["empty"]
        assert "Copy" not in by_password["empty"]
        assert "Revert" in by_password["empty"]       # it can come back
    finally:
        frame.destroy()
