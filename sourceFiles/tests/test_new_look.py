"""
The new look of 5.3.0 (the owner's mockups A), on the real main window:

- the entry list is a dense list without letter tiles;
- the open entry's header wraps at a narrow width instead of cutting off;
- the edit window hides the 2FA secret like the password -- a saved one is
  shown only after the master password -- and has its vault picker beside
  the Name;
- Settings is a page in the main window, with its sections down the left.

The real window on a withdrawn Tk root, as in test_list_speed: nothing is
shown. The edit window is built into a frame of that root instead of a
window of its own (app._modal is replaced), so no window opens either.
"""

import pytest

import dialogs
import totp
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import theme  # noqa: E402

# The real window and its fixtures (a withdrawn root, an open account with
# a Personal and a Work vault, the list's height).
from test_list_speed import root, app, list_height, pump  # noqa: E402,F401
from test_account_sync import cheap_argon2  # noqa: E402,F401

SECRET = "JBSWY3DPEHPK3PXP"


def everything(widget):
    return [widget] + [x for c in widget.winfo_children()
                       for x in everything(c)]


def labels(widget):
    return [w for w in everything(widget) if isinstance(w, gui.ctk.CTkLabel)]


@pytest.fixture
def frame_modal(app, monkeypatch):
    """The app's dialogs built into a frame of the withdrawn root."""
    made = []

    def modal(title, w, h):
        top = gui.ctk.CTkFrame(app.root, width=w, height=h)
        top.pm_width = w
        made.append(top)
        return top
    monkeypatch.setattr(app, "_modal", modal)
    yield made
    for top in made:
        if top.winfo_exists():
            top.destroy()


def entry_with_totp(app):
    personal = app.account.personal_id
    entry = app.vaults[personal]["accounts"][1]
    vault.update_entry(entry, **{**vault.snapshot(entry), "totp": SECRET,
                                 "url": "https://bank.example/login"})
    app._save()
    app.refresh_account_list()
    return entry


# ---------------------------------------------------------------------------
# The list: no letter tiles
# ---------------------------------------------------------------------------
def test_the_list_rows_have_no_letter_tile(app):
    """No pastel letter tile; the name is bold and larger than the quiet
    line under it; a hairline closes the row."""
    lst = app.entry_list
    get = lst.canvas.itemcget
    colour = lst.view._apply_appearance_mode
    tiles = {colour(bg) for bg, _, _ in theme.TILE_PALETTE}
    shown = [row for _, _, row in lst.rows_on_screen()]
    assert shown
    for row in shown:
        items = lst.canvas.find_withtag(row.tag)
        assert not [i for i in items if i not in row.dots
                    and lst.canvas.type(i) == "text"
                    and len(get(i, "text")) == 1]
        assert not {get(i, "fill") for i in items} & tiles
        top, bottom = lst.canvas.coords(row.rule)[1::2]
        assert bottom - top == lst._scaled(1)
        assert get(row.rule, "fill") == colour(theme.HAIRLINE)
    name, line = lst._fonts["name"].actual(), lst._fonts["line"].actual()
    assert name["weight"] == "bold" and line["weight"] == "normal"
    assert (lst._fonts["name"].metrics("linespace")
            > lst._fonts["line"].metrics("linespace"))


def test_the_list_is_dense(app):
    """Rows edge to edge, no gap: a row of the list is far lower than the
    66-px cards of 5.2 plus their gaps (74 px a slot)."""
    lst = app.entry_list
    scale = lst.view._get_widget_scaling()
    assert lst._slot_height() <= 60 * scale


def test_each_row_shows_its_vaults_dot(app):
    lst = app.entry_list
    get = lst.canvas.itemcget
    for _, eid, row in lst.rows_on_screen():
        home = app._vault_id_of(eid)
        for dot in row.dots:
            assert get(dot, "state") == "normal"
            assert get(dot, "fill") == lst.view._apply_appearance_mode(
                app.vault_colour(home))
        assert get(row.where, "text") == app.vault_name(home)
    assert app.vault_colour(app.account.personal_id) == theme.VAULT_DOTS[0]


def test_the_side_bar_has_dots_and_quiet_items(app):
    nav = app.vault_menu
    assert nav.cget("values") == [gui.ALL_VAULTS, "Personal", "Work"]
    assert nav._rows[gui.ALL_VAULTS].cget("fg_color") == theme.SELECTED
    assert app.archive_btn.cget("text_color") == theme.MUTED
    assert app.archive_btn.cget("image") is None
    assert app.sync_status.cget("text") == "This PC only"   # no server


# ---------------------------------------------------------------------------
# The open entry: a compact header that wraps
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("width,where", [(1200, "beside"), (700, "beside"),
                                         (420, "below"), (300, "below")])
def test_header_layout(width, where):
    got, room = gui.header_layout(width, 180, 330, 16)
    assert got == where
    assert room == (width - 330 - 16 if where == "beside" else width)


def test_a_long_name_keeps_its_buttons_beside_while_it_has_room():
    # 900 px for a name of 1200: it wraps at 900 - 330 - 16 beside them.
    assert gui.header_layout(900, 1200, 330, 16) == ("beside", 554)
    # ... but under 240 px of room the buttons go under it.
    assert gui.header_layout(560, 1200, 330, 16) == ("below", 560)


def test_the_detail_header_wraps_at_a_narrow_width(app):
    app._select(entry_with_totp(app)["id"])
    pump(app)
    actions, title = app._header_actions, app._header_title
    scale = title._get_widget_scaling()
    app._header_relayout(round(1000 * scale))
    assert actions.grid_info()["row"] == 0 and actions.grid_info()["column"] == 1
    # Narrower than the buttons themselves (SEC-38 made them narrower: the
    # header has Edit and Archive only, so a fixed 380 px may still fit).
    narrow = round(actions.winfo_reqwidth() / scale) + theme.SP.l
    app._header_relayout(round(narrow * scale))
    info = actions.grid_info()
    assert info["row"] == 2 and info["column"] == 0          # under the name
    assert title.cget("wraplength") <= narrow                # wraps, not cut
    # The name is never shortened with "…".
    assert "…" not in title.cget("text")
    app._header_relayout(round(1000 * scale))
    assert actions.grid_info()["row"] == 0                   # and back


def test_the_detail_header_has_edit_and_archive_only(app):
    app._select(entry_with_totp(app)["id"])
    pump(app)
    buttons = [w for w in everything(app._header_actions)
               if isinstance(w, gui.ctk.CTkButton)]
    assert [b.cget("text") for b in buttons] == ["Edit", "Archive"]
    texts = [b.cget("text") for b in everything(app.detail)
             if isinstance(b, gui.ctk.CTkButton)]
    assert "Copy password" not in texts
    assert app._header_title.cget("font").cget("size") == theme.T.title


def _row_of(app, label):
    """The field row whose quiet label reads ``label``."""
    for w in labels(app.detail):
        if w.cget("text") == label and w.master is not app.detail:
            return w.master
    raise AssertionError(label + " row not found")


def _row_buttons(row):
    """The row's buttons, left to right (by their grid column)."""
    buttons = [w for w in row.winfo_children()
               if isinstance(w, gui.ctk.CTkButton) and w.grid_info()]
    return sorted(buttons, key=lambda b: int(b.grid_info()["column"]))


def test_the_password_row_has_copy_beside_show(app, monkeypatch):
    # SEC-38: Copy password moved from the header into the Password row,
    # styled like the Username and Address rows' Copy, Copy then Show.
    entry = entry_with_totp(app)
    app._select(entry["id"])
    pump(app)
    row = _row_of(app, "Password")
    buttons = _row_buttons(row)
    assert [b.cget("text") for b in buttons] == ["Copy", "Show"]
    copy = buttons[0]
    user_copy = _row_buttons(_row_of(app, "Username"))[0]
    for key in ("fg_color", "border_width", "width", "height", "text_color"):
        assert copy.cget(key) == user_copy.cget(key)
    # The same copy as before: the password, sensitive (the clearing timer).
    calls = []
    monkeypatch.setattr(app, "_copy",
                        lambda text, message, sensitive=False:
                        calls.append((text, message, sensitive)))
    copy.invoke()
    assert calls == [(entry["password"], "Password copied", True)]


def test_the_fields_are_rows_of_one_panel(app):
    app._select(entry_with_totp(app)["id"])
    pump(app)
    texts = [w.cget("text") for w in labels(app.detail)]
    for label in ("Username", "Password", "Address", "2FA code", "Strength",
                  "Notes", "History"):
        assert label in texts
    assert texts.index("Username") < texts.index("Password") < \
        texts.index("Address") < texts.index("2FA code") < \
        texts.index("Strength") < texts.index("Notes")
    buttons = [w.cget("text") for w in everything(app.detail)
               if isinstance(w, gui.ctk.CTkButton)]
    assert buttons.count("Show") == 2 and "Open" in buttons
    # Headings bold, values semi-bold.
    by_text = {w.cget("text"): w for w in labels(app.detail)}
    assert by_text["Notes"].cget("font").cget("weight") == "bold"
    assert by_text["me@example.com"].cget("font").cget("family") == theme.SEMIBOLD


# ---------------------------------------------------------------------------
# The edit window
# ---------------------------------------------------------------------------
@pytest.fixture
def asked(monkeypatch):
    """The master password prompt, answered by the test: ``asked.answer``
    is what it returns, ``asked.calls`` how often it was shown."""
    class Prompt:
        answer = True

        def __call__(self, app, title, subtitle, action="Continue"):
            self.calls.append((title, action))
            return self.answer
    prompt = Prompt()
    prompt.calls = []
    monkeypatch.setattr(dialogs, "ask_master_password", prompt)
    return prompt


def test_the_2fa_secret_is_hidden_like_the_password(app, frame_modal, asked):
    entry = entry_with_totp(app)
    top = dialogs.account_dialog(app, entry)
    form = top.form
    assert form.totp.get() == SECRET
    assert form.totp.cget("show") == "•"          # masked, not clear text
    assert form.password.cget("show") == "•"
    assert form.totp_show.cget("text") == "Show"
    # The password's own Show is a separate button, and asks nothing.
    assert form.password_show is not form.totp_show
    form.password_show.invoke()
    assert form.password.cget("show") == "" and asked.calls == []
    assert form.totp_note.cget("text") == (
        "Hidden like the password. Show asks for your master password.")


def test_show_on_a_saved_secret_asks_for_the_master_password(app, frame_modal,
                                                             asked):
    top = dialogs.account_dialog(app, entry_with_totp(app))
    form = top.form
    form.totp_show.invoke()
    assert asked.calls == [("Show 2FA secret", "Show secret")]
    assert form.totp.cget("show") == "" and form.totp_show.cget("text") == "Hide"
    form.totp_show.invoke()                       # Hide asks nothing
    assert len(asked.calls) == 1
    assert form.totp.cget("show") == "•" and form.totp_show.cget("text") == "Show"
    form.totp_show.invoke()                       # ... and it asks every time
    assert len(asked.calls) == 2 and form.totp.cget("show") == ""


@pytest.mark.parametrize("why", ["wrong password", "cancelled"])
def test_a_wrong_password_or_cancel_keeps_the_secret_masked(app, frame_modal,
                                                            asked, why):
    """ask_master_password is False for both: a wrong password is refused
    in its window, and closing it (Cancel, Esc) gives up."""
    asked.answer = False
    top = dialogs.account_dialog(app, entry_with_totp(app))
    form = top.form
    form.totp_show.invoke()
    assert len(asked.calls) == 1
    assert form.totp.cget("show") == "•" and form.totp_show.cget("text") == "Show"


def test_a_wrong_password_is_refused_by_the_prompt_itself(app, error_boxes):
    """The prompt's own check (build_master_password, the window the 2FA
    code's Show uses): a wrong password is refused and the field emptied;
    only the right one says yes. Windows Hello plays no part in it."""
    import inspect
    import crypto_utils
    frame = gui.ctk.CTkFrame(app.root)
    outcome = []
    parts = dialogs.build_master_password(
        frame, "Show 2FA secret", "", "Show secret",
        lambda typed: crypto_utils.password_matches(typed, app.master_password),
        outcome.append)
    parts.password.insert(0, "not the password")
    parts.ok.invoke()
    assert outcome == [] and parts.password.get() == ""
    assert error_boxes == ["Incorrect master password."]
    parts.password.insert(0, app.master_password)
    parts.ok.invoke()
    assert outcome == [True]
    parts.cancel.invoke()
    assert outcome == [True, False]
    frame.destroy()
    source = inspect.getsource(dialogs.ask_master_password)
    assert "password_matches(typed, app.master_password)" in source
    assert "hello" not in source.lower()
    assert "ask_master_password(" in inspect.getsource(dialogs.account_dialog)


def test_no_live_code_is_shown(app, frame_modal, asked):
    top = dialogs.account_dialog(app, entry_with_totp(app))
    code = totp.spaced(totp.code(totp.parse(SECRET)))
    texts = [w.cget("text") for w in labels(top)]
    assert not [t for t in texts if "Code now" in t or code in t]
    assert not hasattr(dialogs, "totp_hint")
    assert not hasattr(dialogs, "TOTP_HINT_MS")


def test_typing_a_new_secret_needs_no_prompt(app, frame_modal, asked):
    # A new entry: nothing saved, nothing to ask for.
    top = dialogs.account_dialog(app, None)
    form = top.form
    assert form.totp_note.cget("text") == dialogs.TOTP_HINT_NEW
    form.totp.insert(0, SECRET)
    form.totp_show.invoke()
    assert asked.calls == [] and form.totp.cget("show") == ""


def test_an_emptied_secret_is_typed_anew_without_a_prompt(app, frame_modal,
                                                          asked):
    top = dialogs.account_dialog(app, entry_with_totp(app))
    form = top.form
    form.totp.delete(0, "end")
    # The key that emptied it (a withdrawn window gets no key events).
    form.totp_emptied()
    form.totp.insert(0, "KRSXG5CTMVRXEZLU")
    form.totp_show.invoke()
    assert asked.calls == [] and form.totp.cget("show") == ""


def test_an_entry_without_a_secret_asks_nothing(app, frame_modal, asked):
    entry = app.vaults[app.account.personal_id]["accounts"][0]
    assert not entry.get("totp")
    top = dialogs.account_dialog(app, entry)
    top.form.totp_show.invoke()
    assert asked.calls == []


def test_the_vault_picker_is_beside_the_name(app, frame_modal):
    entry = app.vaults[app.account.personal_id]["accounts"][0]
    top = dialogs.account_dialog(app, entry)
    form = top.form
    assert form.vault is not None
    # In the form's first row, the column right of the Name field ...
    assert form.vault.master is form.site.master is form.head
    name_at, vault_at = form.site.grid_info(), form.vault.grid_info()
    assert name_at["row"] == vault_at["row"]
    assert vault_at["column"] == name_at["column"] + 1
    assert form.vault.get() == "Personal"
    # ... and no longer between Cancel and Save.
    in_bar = [w for w in everything(form.buttons)]
    assert form.vault not in in_bar
    footer = [w.cget("text") for w in in_bar if isinstance(w, gui.ctk.CTkButton)]
    assert sorted(footer) == ["Cancel", "Save changes"]
    assert all(w.pack_info()["side"] == "right" for w in in_bar
               if isinstance(w, gui.ctk.CTkButton))


def test_the_edit_window_labels_are_bold_with_the_address_hint(app, frame_modal):
    entry = app.vaults[app.account.personal_id]["accounts"][0]
    top = dialogs.account_dialog(app, entry)
    texts = {w.cget("text"): w for w in labels(top)}
    for name in ("Name", "Vault", "Address", "Username or email", "Password",
                 "2FA secret", "Notes"):
        assert texts[name].cget("font").cget("weight") == "bold", name
        assert texts[name].cget("text_color") == theme.TEXT
    assert texts["(optional)"].cget("text_color") == theme.MUTED
    assert dialogs.ADDRESS_HINT in texts
    assert dialogs.ADDRESS_HINT == "A web address, or ssh://, sftp:// or rdp://"
    assert texts["Edit " + entry["site"]]                 # the heading


def test_saving_from_the_new_form_still_saves(app, frame_modal):
    entry = app.vaults[app.account.personal_id]["accounts"][0]
    top = dialogs.account_dialog(app, entry)
    form = top.form
    form.totp.insert(0, SECRET)
    save = next(w for w in everything(form.buttons)
                if isinstance(w, gui.ctk.CTkButton)
                and w.cget("text") == "Save changes")
    save.invoke()
    saved = vault.find_entry(app.vaults[app.account.personal_id], entry["id"])
    assert saved["totp"] == SECRET


# ---------------------------------------------------------------------------
# Settings as a page
# ---------------------------------------------------------------------------
def test_settings_open_as_a_page_with_its_sections(app):
    before = [w for w in app.root.winfo_children()
              if isinstance(w, gui.ctk.CTkToplevel)]
    app.settings_dialog()
    pump(app)
    page = app.settings_page
    assert page is not None and page.winfo_exists()
    # In the main window, in place of its columns -- not a window of its own.
    assert page.winfo_toplevel() is app.root
    assert [w for w in app.root.winfo_children()
            if isinstance(w, gui.ctk.CTkToplevel)] == before
    assert page.grid_info() and not app.main_shell.grid_info()
    assert list(page.nav) == dialogs.settings_sections(app)
    assert list(page.nav) == ["Security", "Sync and server", "AI agents (MCP)",
                              "Browser autofill", "Look", "Backup and export",
                              "About"]
    texts = [w.cget("text") for w in everything(page)
             if isinstance(w, (gui.ctk.CTkButton, gui.ctk.CTkLabel))]
    assert "←  Back to entries" in texts
    assert texts.count("Settings") == 0               # no title said twice
    assert page.section == "Security"
    assert page.nav["Security"].cget("fg_color") == theme.SELECTED


@pytest.mark.parametrize("section,row", [
    ("Security", "Master password"), ("Security", "Lock after inactivity"),
    ("Security", "Post-quantum protection"),
    ("Sync and server", "Not on a server yet"), ("AI agents (MCP)", "Off"),
    ("Look", "Light or dark"), ("Backup and export", "Plain export"),
    ("Backup and export", "Delete archived entries"),
    ("Backup and export", "Delete this account"),
    ("About", "Check for a new version"),
    ("About", "Check when SecretSpace starts")])
def test_each_setting_is_in_its_section(app, section, row):
    app.show_settings(section)
    pump(app)
    page = app.settings_page
    assert page.section == section
    texts = {w.cget("text"): w for w in labels(page.main)}
    assert texts[section].cget("font").cget("size") == theme.T.title
    title = texts[row]
    assert title.cget("font").cget("weight") == "bold"
    app.close_settings()


def test_back_to_entries_shows_the_list_as_it_was(app):
    selected = app._selected_id
    rows = [s.row for s in app.entry_list.slots if s.row is not None]
    app.show_settings("Look")
    app.close_settings()
    pump(app)
    assert app.settings_page is None
    assert app.main_shell.grid_info()
    assert app._selected_id == selected
    assert [s.row for s in app.entry_list.slots if s.row is not None] == rows


def test_escape_goes_back_to_the_entries(app):
    app.show_settings()
    app._settings_escape()
    assert app.settings_page is None and app.main_shell.grid_info()


def test_locking_from_the_settings_page_shows_the_unlock_screen(app):
    app.show_settings("About")
    app.lock_vault()
    assert app.settings_page is None and app.account is None
    texts = [w.cget("text") for w in labels(app.root)]
    assert "Unlock SecretSpace" in texts


# ---------------------------------------------------------------------------
# The unlock screen
# ---------------------------------------------------------------------------
def test_the_unlock_screen_has_cards_and_an_add_account_card(app):
    app.lock_vault()
    texts = [w.cget("text") for w in labels(app.root)]
    assert "Unlock SecretSpace" in texts and "Welcome back" not in texts
    assert "alice" in texts and "Add account" in texts
    assert "This PC only" in texts
    assert "Master password for alice" in texts
    # Create an account and Sign in from a server are behind the card.
    buttons = [w.cget("text") for w in everything(app.root)
               if isinstance(w, gui.ctk.CTkButton)]
    assert "Create an account" not in buttons
    assert "Sign in from a server" not in buttons
    assert "Forgot your master password?" in buttons
    assert not [w for w in everything(app.root)
                if isinstance(w, gui.tk.Canvas)
                and not isinstance(w.master, gui.ctk.CTkBaseClass)]


def test_the_add_account_card_offers_both_ways(app, frame_modal, monkeypatch):
    app.lock_vault()
    opened = []
    monkeypatch.setattr(app, "create_user_dialog", lambda: opened.append("new"))
    import account_sync_ui
    monkeypatch.setattr(account_sync_ui, "sign_in_dialog",
                        lambda a: opened.append("server"))
    for way in ("Create…", "Sign in…"):
        top = dialogs.add_account_choice(app)
        button = next(w for w in everything(top)
                      if isinstance(w, gui.ctk.CTkButton)
                      and w.cget("text") == way)
        button.invoke()
    assert opened == ["new", "server"]


def test_account_status_lines(tmp_path, monkeypatch):
    import accounts
    alice = accounts.prepare_account("alice", "pw-for-the-status").save()
    assert gui.PasswordManagerGUI.account_status("alice") == "This PC only"
    alice.info = dict(alice.info, server={"url": "https://sync.example",
                                          "ca_file": ""})
    accounts._write_info("alice", alice.info, alice.keyset)
    assert gui.PasswordManagerGUI.account_status("alice") == "On a server"


def test_synced_text():
    import time
    now = time.mktime((2026, 12, 16, 9, 0, 0, 0, 0, -1))
    today = time.mktime((2026, 12, 16, 7, 31, 0, 0, 0, -1))
    before = time.mktime((2026, 12, 12, 7, 31, 0, 0, 0, -1))
    last_year = time.mktime((2025, 3, 2, 7, 31, 0, 0, 0, -1))
    assert gui.synced_text(today, now) == "Synced 07:31"
    assert gui.synced_text(before, now) == "Synced 12 Dec"
    assert gui.synced_text(last_year, now) == "Synced Mar 2025"
    assert gui.synced_text(None, now) == "Not synced yet"


def test_changed_when():
    from datetime import datetime, timezone
    import history_ui
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    stamp = datetime(2026, 12, 16, 7, 29, tzinfo=timezone.utc)
    local = stamp.astimezone().strftime("%H:%M")
    assert history_ui.changed_when("2026-12-16T07:29:00Z", now) in (
        "today " + local, "yesterday " + local)
    assert history_ui.changed_when("2026-11-02T07:29:00Z", now).startswith("2 Nov, ")
    assert history_ui.changed_when("2024-11-02T07:29:00Z", now).startswith("2 Nov 2024, ")
    assert history_ui.changed_when("nonsense", now) == ""
