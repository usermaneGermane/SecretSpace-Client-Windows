"""
The account list and the details pane do only the work a change needs
(5.1.3): a row is built again only when what it shows changed, painted again
only when its selection changed, kept (hidden) while another vault is
picked -- the same row in every view, its vault's name shown or hidden on
it; an entry's history is built when asked for.

The real window on a withdrawn Tk root: nothing is shown.
"""

import copy

import pytest

import accounts
import appconfig
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")

from test_account_sync import PW, cheap_argon2  # noqa: E402,F401


@pytest.fixture(scope="module")
def root():
    """One Tk window for the module: Tk does not like a second one."""
    import customtkinter as ctk
    try:
        root = ctk.CTk()
    except Exception:                      # no display (a bare CI runner)
        pytest.skip("no display")
    root.withdraw()
    yield root
    root.destroy()
    import gc
    gc.collect()


def fill(account, vault_id, names):
    file = account.vault_file(vault_id)
    data = file.load()
    for name in names:
        vault.add_account(data, name, "me@example.com", "pw-" + name)
    file.save(data)


@pytest.fixture
def app(root, tmp_path, monkeypatch):
    monkeypatch.setattr(appconfig, "config_file",
                        lambda: str(tmp_path / "config.json"))
    account = accounts.prepare_account("alice", PW).save()
    work = account.create_vault("Work").hex
    fill(account, None, [f"Personal {i}" for i in range(6)])
    fill(account, work, [f"Work {i}" for i in range(4)])
    # One entry with three earlier versions.
    file = account.vault_file(None)
    data = file.load()
    entry = data["accounts"][0]
    for n in range(3):
        vault.update_entry(entry, **{**vault.snapshot(entry),
                                     "password": f"changed-{n}"})
    file.save(data)

    window = gui.PasswordManagerGUI(root)
    window._sync_after_unlock = lambda: None
    window._start_idle_timer = lambda: None
    built = []
    real_add = window._add_row
    window._add_row = lambda i, acc: built.append(acc["id"]) or real_add(i, acc)
    window.open_account(account, account.load_vault(), PW)
    pump(window)
    window.built, window.work_id = built, work
    yield window
    window.lock_vault() if hasattr(window, "lock_vault") else None
    for w in root.winfo_children():
        w.destroy()


def pump(window):
    while window._row_job is not None:
        window.root.update()
    window.root.update_idletasks()


def count_paints(window):
    """Count configure() on every row there is now."""
    painted = []
    for key, cached in window._rows.items():
        frame = cached[1]
        real = frame.configure

        def counting(*a, _real=real, _key=key, **kw):
            painted.append(_key)
            return _real(*a, **kw)
        frame.configure = counting
    return painted


def refresh(window):
    window.built.clear()
    window.refresh_account_list()
    pump(window)
    return list(window.built)


# ---------------------------------------------------------------------------
# The signature
# ---------------------------------------------------------------------------
def test_a_rows_signature_survives_a_save_that_makes_new_dicts():
    data = {"accounts": []}
    for name in ("Mail", "Bank", "Shop"):
        vault.add_account(data, name, "me", "pw", notes="n" if name == "Bank" else "")
    before = [gui._row_signature(a, ("", False)) for a in data["accounts"]]
    again = vault.validate_vault(copy.deepcopy(data))
    assert [gui._row_signature(a, ("", False))
            for a in again["accounts"]] == before
    # What the row shows still counts.
    changed = again["accounts"][1]
    vault.update_entry(changed, **{**vault.snapshot(changed), "site": "Bank 2"})
    assert gui._row_signature(changed, ("", False)) != before[1]


def test_the_signature_ignores_what_a_row_does_not_show():
    a = {"id": "e1", "site": "Mail", "username": "me", "password": "one",
         "updated_at": "2026-01-01T00:00:00Z"}
    b = dict(a, password="two", history=[{"rid": "r1"}])
    assert gui._row_signature(a, ("", False)) == gui._row_signature(b, ("", False))


# ---------------------------------------------------------------------------
# The list
# ---------------------------------------------------------------------------
def test_a_refresh_with_nothing_changed_builds_and_paints_nothing(app):
    assert len(app.built) == 10
    painted = count_paints(app)
    assert refresh(app) == []
    assert painted == []


def test_picking_an_entry_paints_two_rows(app):
    painted = count_paints(app)
    shown = [k for k, c in app._rows.items() if c[2] is not None]
    other = next(eid for eid in shown if eid != app._selected_id)
    app._select(other)
    assert len(painted) == 2
    # ... and a search that keeps it listed paints nothing.
    painted.clear()
    app.search_query = "e"
    assert refresh(app) == [] and painted == []


def test_a_save_rebuilds_only_the_changed_row(app):
    personal = app.account.personal_id
    target = app.vaults[personal]["accounts"][2]
    vault.update_entry(target, **{**vault.snapshot(target), "site": "Renamed"})
    app._save()                     # writes every entry into new dicts
    assert refresh(app) == [target["id"]]


def test_a_sync_that_replaced_a_vaults_data_rebuilds_nothing_unchanged(app):
    personal = app.account.personal_id
    app.set_vault_data(personal, vault.validate_vault(
        copy.deepcopy(app.vaults[personal])), saved=True)
    assert refresh(app) == []


def where_shown(cached):
    return bool(cached[1].where_label.winfo_manager())


def test_another_vault_hides_rows_and_picking_back_reuses_them(app):
    rows_before = {k: c[1] for k, c in app._rows.items()}
    assert all(where_shown(c) for c in app._rows.values())   # All vaults
    app.built.clear()
    app._on_vault_pick("Work")
    pump(app)
    assert app.built == []                      # the same rows, nothing built
    assert {k: c[1] for k, c in app._rows.items()} == rows_before
    shown = {eid for eid, c in app._rows.items() if c[2] is not None}
    assert shown == {a["id"] for a in app.vaults[app.work_id]["accounts"]}
    assert not any(where_shown(app._rows[eid]) for eid in shown)

    app._on_vault_pick(gui.ALL_VAULTS)
    pump(app)
    assert app.built == []
    assert all(where_shown(c) for c in app._rows.values())
    app._on_vault_pick("Work")
    pump(app)
    assert app.built == []
    assert {k: c[1] for k, c in app._rows.items()} == rows_before


def test_a_renamed_vault_rebuilds_its_rows(app):
    app.account.rename_vault(app.work_id, "Job")
    assert sorted(refresh(app)) == sorted(
        a["id"] for a in app.vaults[app.work_id]["accounts"])


def test_the_order_is_right_after_a_sort_and_a_vault_switch(app):
    app._on_vault_pick("Work")
    pump(app)
    app._on_vault_pick(gui.ALL_VAULTS)
    pump(app)
    app._on_sort(gui.SORT_LABELS["name_asc"])
    pump(app)
    shown = sorted((c[2], eid) for eid, c in app._rows.items()
                   if c[2] is not None)
    sites = {a["id"]: a["site"] for d in app.vaults.values()
             for a in d["accounts"]}
    names = [sites[eid] for _, eid in shown]
    assert names == sorted(names, key=str.lower) and len(names) == 10
    assert [pos for pos, _ in shown] == list(range(10))


def test_a_hidden_row_shown_again_has_the_right_colour(app):
    app._on_vault_pick("Work")
    pump(app)
    work_entry = app.vaults[app.work_id]["accounts"][0]["id"]
    app._select(work_entry)
    app._on_vault_pick(gui.ALL_VAULTS)
    pump(app)
    for eid, cached in app._rows.items():
        if cached[2] is not None:
            assert cached[3] == (eid == app._selected_id)
            assert cached[1].cget("fg_color") == (
                gui.SELECTED if eid == app._selected_id else gui.CARD)


# ---------------------------------------------------------------------------
# The details pane
# ---------------------------------------------------------------------------
def widgets(w):
    return [w] + [x for c in w.winfo_children() for x in widgets(c)]


def history_button(window):
    return [w for w in widgets(window.detail)
            if isinstance(w, gui.ctk.CTkButton)
            and str(w.cget("text")).startswith("Show history")]


def test_history_is_folded_until_asked_for(app):
    entry = next(a for a in app.vaults[app.account.personal_id]["accounts"]
                 if a.get("history"))
    app._select(entry["id"])
    folded = len(widgets(app.detail))
    [button] = history_button(app)
    assert button.cget("text") == "Show history (3)"
    button.invoke()
    assert not history_button(app)
    assert len(widgets(app.detail)) > folded + 3 * 5
    # Stays open while this entry is shown (a Revert rebuilds the pane) ...
    app._show_detail()
    assert not history_button(app)
    # ... and is folded again for the next one.
    other = next(a["id"] for a in app.vaults[app.account.personal_id]["accounts"]
                 if a["id"] != entry["id"])
    app._select(other)
    app._select(entry["id"])
    assert history_button(app)


def test_an_entry_without_history_says_so_without_a_button(app):
    entry = next(a for a in app.vaults[app.work_id]["accounts"])
    app._select(entry["id"])
    assert not history_button(app)
