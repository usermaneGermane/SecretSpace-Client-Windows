"""
The account list builds only the rows on screen (5.1.4): a few rows are kept
and show whatever entries are scrolled to, so the list costs the same for
20 entries or 2000, and nothing fills in chunk after chunk. What 5.1.3 made
fast stays fast: a refresh changes only the rows whose entry changed, a
click paints only the two rows whose selection changed. An entry's history
is built when asked for. A scroll moves the sheet the rows lie on, not the
rows, once per frame (SEC-61: rows were drawn over each other).

The real window on a withdrawn Tk root: nothing is shown. A withdrawn
window is never laid out at its size, so the list is given the height it
would have (LIST_PX).
"""

import math
import time

import pytest

import accounts
import appconfig
import vault

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import entry_list  # noqa: E402
import theme  # noqa: E402
import widgets as widgets_module  # noqa: E402

from test_account_sync import PW, cheap_argon2  # noqa: E402,F401

#: The list's height on screen in the default 1320 x 800 window, at 100 %.
LIST_PX = 670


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
def list_height(monkeypatch):
    """The list's height, in pixels at the display's scaling; a test may
    change it (``list_height["px"] = ...``)."""
    size = {"px": LIST_PX}
    monkeypatch.setattr(
        entry_list.EntryList, "_view_height",
        lambda self: round(size["px"] * self.view._get_widget_scaling()))
    return size


@pytest.fixture
def app(root, tmp_path, monkeypatch, list_height):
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

    built = []
    real_build = entry_list.EntryList._build
    monkeypatch.setattr(entry_list.EntryList, "_build",
                        lambda self, slot, acc=None: built.append(slot)
                        or real_build(self, slot, acc))
    window = gui.PasswordManagerGUI(root)
    window._sync_after_unlock = lambda: None
    window._start_idle_timer = lambda: None
    window.open_account(account, account.load_vault(), PW)
    pump(window)
    window.built, window.work_id = built, work
    yield window
    window.lock_vault() if hasattr(window, "lock_vault") else None
    for w in root.winfo_children():
        w.destroy()


def pump(window):
    window.root.update_idletasks()


def settle(lst):
    """Run the event loop until the list has laid out the scroll steps it
    was given."""
    end = time.monotonic() + 5
    while lst._job is not None and time.monotonic() < end:
        lst.view.update()
    assert lst._job is None


#: How far one notch of the wheel scrolls.
NOTCH_PX = 20 if entry_list.WINDOWS else 30


def wheel(lst, notches):
    """Turn the mouse wheel, down for a positive number of notches."""
    for _ in range(abs(notches)):
        lst._on_wheel(type("E", (), {
            "delta": -120 if notches > 0 else 120,
            "num": 5 if notches > 0 else 4})())


def screen_y(lst, widget):
    """Where a row is in the list's view: its place on the sheet, and the
    sheet's."""
    return sum(int(w.place_info()["y"]) for w in (lst._sheet, widget))


def many(app, count):
    """``count`` entries in the personal vault (in memory only), listed."""
    personal = app.account.personal_id
    data = {"accounts": []}
    for i in range(count):
        vault.add_account(data, f"Site {i:04d}", f"user{i}", "pw",
                          notes="n" if i % 3 == 0 else "")
    app.vault_filter = personal
    app.set_vault_data(personal, data)
    app.refresh_account_list(top=True)
    pump(app)
    return app.entry_list


def rows(app):
    """Every row widget the list has built."""
    return [s.row for s in app.entry_list.slots if s.row is not None]


def on_screen(app):
    return app.entry_list.rows_on_screen()


def site_of(app, eid):
    for data in app.vaults.values():
        for a in data["accounts"]:
            if a["id"] == eid:
                return a["site"]


def check_rows_match(app):
    """Each row on screen shows the entry at its place, in its place."""
    lst = app.entry_list
    shown = on_screen(app)
    assert shown, "no row on screen"
    slot_h = lst._slot_height()
    for index, eid, row in shown:
        assert lst.items[index]["id"] == eid
        assert row.name.cget("text") == gui._clip(site_of(app, eid), 30)
        assert row.selected == (eid == app._selected_id)
        assert row.cget("fg_color") == (theme.SELECTED if row.selected
                                        else widgets_module.ROW_BG)
        assert screen_y(lst, row) == (index * slot_h + lst._slot_h[2]
                                      - lst.offset)
        assert int(row.place_info()["height"]) == lst._slot_h[1]
        # The frames behind the parts, seen while a row scrolls in.
        for part in (row, row.name.master, row.name, row.line,
                     row.dot.master, row.stamp, row.where_label):
            assert (gui.tk.Frame.cget(part, "bg")
                    == part._apply_appearance_mode(part._bg_color))
    # ... and every place on screen has its row.
    first = lst.offset // slot_h
    last = min(len(lst.items) - 1,
               (lst.offset + lst._view_height() - 1) // slot_h)
    assert [i for i, _, _ in shown] == list(range(first, last + 1))


def count_changes(app):
    """Count configure() on every part of every row there is now -- what
    a row's change of colour passes on to its parts (bg_color) aside."""
    changed = []
    for row in rows(app):
        for part in (row, row.dot, row.name, row.line, row.stamp,
                     row.where_label):
            real = part.configure

            def counting(*a, _real=real, _part=part, **kw):
                if set(kw) - {"bg_color"}:
                    changed.append(_part)
                return _real(*a, **kw)
            part.configure = counting
    return changed


def refresh(window):
    window.built.clear()
    window.refresh_account_list()
    pump(window)
    return list(window.built)


# ---------------------------------------------------------------------------
# A few rows, whatever the number of entries
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("count", [464, 2000])
def test_only_the_rows_on_screen_are_built(app, list_height, count):
    lst = many(app, count)
    assert len(lst.items) == count
    on = len(on_screen(app))
    assert len(rows(app)) <= on + entry_list.SPARE_ROWS
    assert len(rows(app)) < 40
    # A list as tall as the screen still keeps it small.
    list_height["px"] = app.root.winfo_screenheight()
    lst._layout()
    assert len(rows(app)) < 40
    check_rows_match(app)


def test_the_slices_are_gone():
    assert not hasattr(gui, "ROW_SLICE_SECONDS")
    assert not hasattr(gui.PasswordManagerGUI, "_place_rows")


def test_scrolling_shows_the_right_entries_in_the_same_rows(app):
    lst = many(app, 464)
    slot_h = lst._slot_height()
    # The spare row is built the first time rows are cut at the top and
    # at the bottom.
    for offset in range(slot_h):
        lst.scroll_to(offset)
    pool = math.ceil(lst._view_height() / slot_h) + entry_list.SPARE_ROWS
    assert len(rows(app)) <= pool
    before = rows(app)
    app.built.clear()
    for offset in (slot_h * 3, slot_h * 200 + 17, slot_h * 463, 0,
                   slot_h * 100 - 5):
        lst.scroll_to(offset)
        check_rows_match(app)
    lst.scroll_to(10 ** 9)                     # past the end: the last page
    assert on_screen(app)[-1][0] == 463
    assert lst.offset == 464 * slot_h - lst._view_height()
    check_rows_match(app)
    assert app.built == [] and rows(app) == before


def test_a_scroll_step_changes_one_row_at_most(app):
    lst = many(app, 464)
    lst.scroll_to(lst._slot_height() * 50)
    changed = count_changes(app)
    for _ in range(10):                        # ten wheel notches down
        lst._on_wheel(type("E", (), {"delta": -120, "num": 5})())
    moved = 10 * (20 if entry_list.WINDOWS else 30)
    assert lst.offset == lst._slot_height() * 50 + moved
    # Each entry that comes into view is shown in a row that left it.
    came_in = moved // lst._slot_height() + 1
    settle(lst)
    assert changed
    assert len({id(p) for p in changed}) <= came_in * 4
    check_rows_match(app)


def test_the_wheel_scrolls_as_the_scrolled_frame_did(app):
    lst = many(app, 464)
    if entry_list.WINDOWS:
        lst._on_wheel(type("E", (), {"delta": -240, "num": 0})())
        assert lst.offset == 40                    # delta / 6
        lst._on_wheel(type("E", (), {"delta": 120, "num": 0})())
        assert lst.offset == 20
    else:
        lst._on_wheel(type("E", (), {"delta": 0, "num": 5})())
        assert lst.offset == 30
        lst._on_wheel(type("E", (), {"delta": 0, "num": 4})())
        assert lst.offset == 0
    # Every part of a row, and the empty space under the rows, scrolls.
    seq = "<MouseWheel>" if entry_list.WINDOWS else "<Button-4>"
    row = rows(app)[0]
    for part in (lst.view, lst.view._canvas, lst._sheet, row._canvas, row.name._label,
                 row.dot._canvas, row.where_label._label):
        assert gui.tk.Misc.bind(part, seq), part


def test_the_scrollbar_follows_and_drives_the_list(app):
    lst = many(app, 464)
    total = 464 * lst._slot_height()
    first, last = lst.scrollbar.get()
    assert first == 0 and abs(last - lst._view_height() / total) < 1e-6
    lst._on_scrollbar("moveto", 0.5)           # dragging the scrollbar
    assert lst.offset == int(0.5 * total)
    settle(lst)
    assert abs(lst.scrollbar.get()[0] - 0.5) < 1e-3
    check_rows_match(app)
    lst._on_scrollbar("scroll", 3, "units")    # the wheel over the scrollbar
    assert lst.offset == int(0.5 * total) + 3 * entry_list.UNIT_PX
    lst._on_scrollbar("moveto", 0)
    assert lst.offset == 0


# ---------------------------------------------------------------------------
# A scroll moves the sheet, once per frame (SEC-61)
# ---------------------------------------------------------------------------
@pytest.fixture
def placed(monkeypatch):
    """Every widget the list places, in order."""
    calls = []
    real = gui.tk.Place.place_configure
    monkeypatch.setattr(
        gui.tk.Place, "place_configure",
        lambda self, *a, **kw: calls.append(self) or real(self, *a, **kw))
    return calls


def test_a_scroll_moves_the_sheet_and_not_the_rows_still_shown(app, placed):
    lst = many(app, 464)
    lst.scroll_to(lst._slot_height() * 50 + 3)
    for step in (1, 1, 4, -2, -5):
        before = {eid: row for _, eid, row in on_screen(app)}
        placed.clear()
        wheel(lst, step)
        settle(lst)
        stayed = [row for _, eid, row in on_screen(app)
                  if before.get(eid) is row]
        gone = abs(step) * NOTCH_PX // lst._slot_height() + 1
        assert len(stayed) >= len(before) - gone > 0
        assert not [row for row in stayed if row in placed]
        assert placed.count(lst._sheet) == 1
        check_rows_match(app)


@pytest.mark.parametrize("how", ["wheel", "scrollbar"])
def test_scroll_steps_that_come_together_are_laid_out_once(
        app, monkeypatch, how):
    lst = many(app, 464)
    layouts = []
    real = entry_list.EntryList._layout
    monkeypatch.setattr(entry_list.EntryList, "_layout",
                        lambda self: layouts.append(1) or real(self))
    if how == "wheel":
        wheel(lst, 40)
        wheel(lst, -10)
        want = 30 * NOTCH_PX
    else:
        for part in range(1, 41):
            lst._on_scrollbar("moveto", part / 80)
        want = int(0.5 * 464 * lst._slot_height())
    assert lst.offset == want and layouts == []
    settle(lst)
    assert lst.offset == want and layouts == [1]
    check_rows_match(app)


def test_scroll_steps_past_an_end_do_not_add_up(app):
    lst = many(app, 464)
    end = 464 * lst._slot_height() - lst._view_height()
    lst.scroll_to(end - 10)
    wheel(lst, 30)
    assert lst.offset == end
    wheel(lst, -1)                             # moves at once, not after 30
    assert lst.offset < end
    settle(lst)
    check_rows_match(app)


def test_the_first_step_after_a_pause_does_not_wait(app, monkeypatch):
    lst = many(app, 464)
    waits = []
    real = lst.view.after
    monkeypatch.setattr(lst.view, "after",
                        lambda ms, f: waits.append(ms) or real(ms, f))
    lst._laid_out = time.perf_counter() - 1
    wheel(lst, 1)
    settle(lst)
    lst._laid_out = time.perf_counter() + 0.001     # just now
    wheel(lst, 1)
    assert waits[0] == 0 and waits[1] >= entry_list.FRAME_MS


@pytest.mark.parametrize("count", [2500])
def test_the_rows_are_right_far_down_a_long_list(app, count):
    lst = many(app, count)
    slot_h = lst._slot_height()
    end = count * slot_h - lst._view_height()
    assert end > 32767 * 2                     # more than a window can be
    span = entry_list.SHEET_RANGE
    bases = set()
    for offset in (0, span - 1, span, span + 1, span + 2, span, span // 2,
                   60000, 60000 + span // 2, 60000 + span, 60000 - span,
                   end, end - 1, 40000, 1, 0, end):
        lst.scroll_to(offset)
        assert lst.offset == offset
        check_rows_match(app)
        bases.add(lst._base)
        # The sheet covers the whole view and stays within what a window's
        # coordinates can be.
        sheet = lst._sheet.place_info()
        y, height = int(sheet["y"]), int(sheet["height"])
        assert y <= 0 and y + height >= lst._view_height()
        assert -y < 32767 and height < 32767
        for _, _, row in on_screen(app):
            assert 0 <= int(row.place_info()["y"]) <= height - slot_h
    assert len(bases) > 4
    # Step by step over the end of a stretch, down and up again.
    lst.scroll_to(lst._base - 3 * slot_h)
    base = lst._base
    lst.scroll_to(base + span - 30)
    for notches in (1, 1, 1, 1, -1, -1, -1, -1):
        wheel(lst, notches)
        settle(lst)
        check_rows_match(app)
    assert lst._base != base


def test_a_list_destroyed_with_a_scroll_waiting_is_quiet(root):
    import customtkinter as ctk
    frame = ctk.CTkFrame(root)
    lst = entry_list.EntryList(frame, lambda a: (a["id"], "", "", "", False),
                               lambda eid: None)
    lst.set_items([{"id": str(i)} for i in range(500)], "0")
    errors = []
    before = root.tk.call("interp", "bgerror", "")
    root.tk.call("interp", "bgerror", "",
                 root.register(lambda *a: errors.append(a[0])))
    try:
        wheel(lst, 3)
        assert lst._job is not None
        frame.destroy()
        assert lst._job is None
        end = time.monotonic() + 0.1
        while time.monotonic() < end:
            root.update()
        assert errors == []
    finally:
        root.tk.call("interp", "bgerror", "", before)


def test_a_refresh_during_a_scroll_keeps_the_place(app, monkeypatch):
    lst = many(app, 464)
    lst.scroll_to(lst._slot_height() * 100)
    _, eid, _ = on_screen(app)[6]
    app._select(eid)
    wheel(lst, 5)
    at = lst._screen_y(eid)
    offset = lst.offset
    # Two entries less above it: its row stays where the wheel took it.
    lst.set_items(lst.items[2:], eid)
    assert lst._job is None
    assert lst.offset == offset - 2 * lst._slot_height()
    row = next(r for _, e, r in on_screen(app) if e == eid)
    assert screen_y(lst, row) == at + lst._slot_h[2]
    check_rows_match(app)
    lst.view.update()
    assert lst.offset == offset - 2 * lst._slot_height()
    # A key pressed during a scroll is answered at once, too.
    wheel(lst, 60)
    lst.move_selection(1)
    assert lst._job is None and app._selected_id in [
        e for _, e, _ in on_screen(app)]
    check_rows_match(app)


def test_a_short_list_does_not_scroll(app, list_height):
    list_height["px"] = 2000
    lst = app.entry_list
    assert len(lst.items) == 10
    lst.scroll_to(500)
    assert lst.offset == 0 and lst.scrollbar.get() == (0.0, 1.0)
    check_rows_match(app)


# ---------------------------------------------------------------------------
# Selection and the keyboard
# ---------------------------------------------------------------------------
def test_picking_an_entry_paints_two_rows(app):
    changed = count_changes(app)
    other = next(eid for _, eid, _ in on_screen(app)
                 if eid != app._selected_id)
    app._select(other)
    assert len(changed) == 2
    # ... and a search that keeps it listed changes nothing.
    changed.clear()
    app.search_query = "e"
    assert refresh(app) == [] and changed == []


def test_a_click_on_a_row_selects_its_entry(app):
    lst = app.entry_list
    index, eid, row = on_screen(app)[3]
    slot = next(s for s in lst.slots if s.row is row)
    lst._clicked(slot)
    assert app._selected_id == eid and row.selected
    assert check_rows_match(app) is None


def test_the_selection_survives_scrolling(app):
    lst = many(app, 464)
    eid = lst.items[2]["id"]
    app._select(eid)
    lst.scroll_to(lst._slot_height() * 300)
    check_rows_match(app)                      # its row now shows another
    assert all(not row.selected for _, _, row in on_screen(app))
    lst.scroll_to(0)
    check_rows_match(app)
    assert [e for _, e, row in on_screen(app) if row.selected] == [eid]
    assert app._selected_id == eid


def test_the_keyboard_moves_the_selection_and_shows_it(app):
    lst = many(app, 464)
    ids = [a["id"] for a in lst.items]
    app._select(ids[0])
    page = lst._view_height() // lst._slot_height() - 1
    lst.move_selection(1)
    assert app._selected_id == ids[1]
    lst.move_selection(-1)
    lst.move_selection(-1)                     # stays on the first
    assert app._selected_id == ids[0]
    lst.move_selection("page-down")
    assert app._selected_id == ids[page]
    lst.move_selection("end")
    assert app._selected_id == ids[-1]
    assert on_screen(app)[-1][1] == ids[-1]    # scrolled into view, whole
    assert lst.offset == 464 * lst._slot_height() - lst._view_height()
    check_rows_match(app)
    lst.move_selection("page-up")
    assert app._selected_id == ids[-1 - page]
    lst.move_selection("home")
    assert app._selected_id == ids[0] and lst.offset == 0
    # Down past the bottom of the screen scrolls one row at a time.
    for _ in range(page + 3):
        lst.move_selection(1)
    index = page + 3
    assert app._selected_id == ids[index]
    assert lst.offset == (index + 1) * lst._slot_height() - lst._view_height()
    check_rows_match(app)


def test_the_keys_are_bound_on_the_list(app):
    view = app.entry_list.view
    for seq in ("<Up>", "<Down>", "<Prior>", "<Next>", "<Home>", "<End>",
                "<KeyPress>"):
        assert gui.tk.Misc.bind(view, seq), seq


def test_a_letter_typed_in_the_list_goes_to_the_search(app):
    lst = app.entry_list
    event = type("E", (), {"char": "w", "state": 0})()
    assert lst._on_key(event) == "break"
    assert app.search_entry.get() == "w"
    ctrl = type("E", (), {"char": "\x06", "state": 0x4})()
    assert lst._on_key(ctrl) is None           # Ctrl+F stays the window's


# ---------------------------------------------------------------------------
# A refresh changes only what changed
# ---------------------------------------------------------------------------
def test_a_refresh_with_nothing_changed_builds_and_changes_nothing(app):
    assert len(app.built) == 10                # 10 entries, all on screen
    changed = count_changes(app)
    assert refresh(app) == []
    assert changed == []


def test_a_save_changes_only_the_changed_row(app):
    # By name, the first entry renamed stays first: no other row moves.
    app._on_sort(gui.SORT_LABELS["name_asc"])
    eid = app.entry_list.items[0]["id"]
    target = vault.find_entry(app.vaults[app._vault_id_of(eid)], eid)
    vault.update_entry(target, **{**vault.snapshot(target),
                                  "site": "Personal 0 renamed"})
    before = rows(app)
    changed = count_changes(app)
    app._save()                     # writes every entry into new dicts
    assert refresh(app) == [] and rows(app) == before
    row = next(r for _, eid, r in on_screen(app) if eid == target["id"])
    assert row.name.cget("text") == "Personal 0 renamed"
    assert {id(p) for p in changed} <= {id(row), id(row.name), id(row.stamp)}
    check_rows_match(app)


def test_a_sync_that_replaced_a_vaults_data_changes_nothing_unchanged(app):
    import copy
    personal = app.account.personal_id
    changed = count_changes(app)
    app.set_vault_data(personal, vault.validate_vault(
        copy.deepcopy(app.vaults[personal])), saved=True)
    assert refresh(app) == [] and changed == []


def test_the_scroll_position_is_kept_after_a_save_and_a_search(app):
    lst = many(app, 464)
    app._on_sort(gui.SORT_LABELS["name_asc"])  # an edit moves nothing
    lst.scroll_to(lst._slot_height() * 200)
    index, eid, _ = on_screen(app)[4]
    app._select(eid)
    at = index * lst._slot_height() - lst.offset
    offset = lst.offset
    target = lst.items[index]
    vault.update_entry(target, **{**vault.snapshot(target), "notes": "x"})
    app._save()
    refresh(app)
    assert lst.offset == offset
    check_rows_match(app)
    # A search that keeps the selected entry keeps its row where it was
    # (as far as the shorter list can scroll).
    app.search_query = site_of(app, eid)[:7]
    refresh(app)
    assert app._selected_id == eid
    slot_h = lst._slot_height()
    room = max(0, len(lst.items) * slot_h - lst._view_height())
    assert lst.offset == max(0, min(room, lst._index[eid] * slot_h - at))
    at = lst._index[eid] * slot_h - lst.offset
    check_rows_match(app)
    app.search_query = ""
    refresh(app)
    assert lst._index[eid] * slot_h - lst.offset == at
    check_rows_match(app)


def test_an_entry_that_moves_on_a_save_is_followed(app):
    """Newest first, a changed entry goes to the top: the list goes with it
    rather than leaving the details pane's entry out of sight."""
    lst = many(app, 464)
    lst.scroll_to(lst._slot_height() * 200)
    index, eid, _ = on_screen(app)[2]
    app._select(eid)
    target = lst.items[index]
    vault.update_entry(target, **{**vault.snapshot(target), "notes": "x"})
    target["updated_at"] = "2999-01-01T00:00:00Z"    # surely the newest
    refresh(app)
    assert lst._index[eid] == 0 and lst.offset == 0
    assert on_screen(app)[0][1] == eid
    check_rows_match(app)


def test_another_vault_starts_at_the_top(app):
    lst = many(app, 464)
    lst.scroll_to(lst._slot_height() * 200)
    app._select(on_screen(app)[0][1])
    app._on_vault_pick("Work")
    assert lst.offset == 0
    check_rows_match(app)


def test_the_selected_entry_is_shown_after_a_vault_switch(app):
    lst = many(app, 464)
    deep = lst.items[300]["id"]
    app._select(deep)
    app._on_vault_pick(gui.ALL_VAULTS)
    assert app._selected_id == deep
    assert deep in [eid for _, eid, _ in on_screen(app)]
    check_rows_match(app)


# ---------------------------------------------------------------------------
# Vaults, sorting, the empty list
# ---------------------------------------------------------------------------
def where_shown(row):
    return bool(row.where_label.winfo_manager())


def test_the_vaults_name_is_shown_under_all_vaults_only(app):
    assert app.vault_filter is None
    for _, eid, row in on_screen(app):
        assert where_shown(row)
        assert row.where_label.cget("text") == app.vault_name(
            app._vault_id_of(eid))
    before = rows(app)
    app.built.clear()
    app._on_vault_pick("Work")
    pump(app)
    assert app.built == [] and rows(app) == before
    shown = {eid for _, eid, _ in on_screen(app)}
    assert shown == {a["id"] for a in app.vaults[app.work_id]["accounts"]}
    assert not any(where_shown(row) for _, _, row in on_screen(app))
    app._on_vault_pick(gui.ALL_VAULTS)
    pump(app)
    assert app.built == []
    assert all(where_shown(row) for _, _, row in on_screen(app))


def test_one_vault_shows_no_vaults_name(app):
    personal = app.account.personal_id
    app.vaults = {personal: app.vaults[personal]}
    app.refresh_account_list()
    pump(app)
    assert not any(where_shown(row) for _, _, row in on_screen(app))


def test_a_renamed_vault_shows_its_new_name_without_new_rows(app):
    app.account.rename_vault(app.work_id, "Job")
    assert refresh(app) == []
    work = {a["id"] for a in app.vaults[app.work_id]["accounts"]}
    for _, eid, row in on_screen(app):
        assert row.where_label.cget("text") == (
            "Job" if eid in work else app.vault_name(app.account.personal_id))


def test_the_order_is_right_after_a_sort_and_a_vault_switch(app):
    app._on_vault_pick("Work")
    app._on_vault_pick(gui.ALL_VAULTS)
    app._on_sort(gui.SORT_LABELS["name_asc"])
    pump(app)
    names = [row.name.cget("text") for _, _, row in on_screen(app)]
    assert names == sorted(names, key=str.lower) and len(names) == 10
    check_rows_match(app)


def test_a_row_shown_again_after_a_vault_switch_has_the_right_colour(app):
    app._on_vault_pick("Work")
    work_entry = app.vaults[app.work_id]["accounts"][0]["id"]
    app._select(work_entry)
    app._on_vault_pick(gui.ALL_VAULTS)
    check_rows_match(app)


def test_marks_on_a_row(app):
    personal = app.account.personal_id
    target = app.vaults[personal]["accounts"][1]
    vault.update_entry(target, **{**vault.snapshot(target), "notes": "hi",
                                  "totp": "JBSWY3DPEHPK3PXP"})
    refresh(app)
    row = next(r for _, eid, r in on_screen(app) if eid == target["id"])
    assert row.line.cget("text") == "me@example.com  ·  2FA · note"


def test_an_empty_search_shows_the_empty_box_and_no_rows(app):
    app.search_query = "nothing like this"
    refresh(app)
    lst = app.entry_list
    assert on_screen(app) == [] and lst.empty_box is not None
    texts = [w.cget("text") for w in lst.empty_box.winfo_children()
             if isinstance(w, gui.ctk.CTkLabel)]
    assert texts[0] == "No matching accounts"
    # The box is above the sheet (Tk lists the lowest first).
    parts = gui.tk.Misc.winfo_children(lst.view)
    order = [str(w) for w in lst.view.tk.splitlist(
        lst.view.tk.call("winfo", "children", lst.view._w))]
    assert lst._sheet in parts
    assert order.index(str(lst._sheet)) < order.index(str(lst.empty_box))
    app.search_query = ""
    refresh(app)
    assert lst.empty_box is None
    check_rows_match(app)


# ---------------------------------------------------------------------------
# Look: the theme and the display's scaling
# ---------------------------------------------------------------------------
def fill_of(row):
    return row._canvas.itemcget("inner_parts", "fill")


def test_a_theme_switch_recolours_the_kept_rows(app):
    import customtkinter as ctk
    lst = many(app, 464)
    lst.scroll_to(lst._slot_height() * 100)
    mode = ctk.get_appearance_mode()
    try:
        for name, n in (("dark", 1), ("light", 0), ("dark", 1)):
            ctk.set_appearance_mode(name)
            pump(app)
            check_rows_match(app)
            assert (gui.tk.Frame.cget(lst._sheet, "bg").lower()
                    == lst.view._canvas.cget("bg").lower()
                    == theme.BG[n].lower())
            for row in rows(app):
                want = (theme.SELECTED if row.selected
                        else widgets_module.ROW_BG)[n]
                assert fill_of(row).lower() == want.lower()
                assert row.name._label.cget("fg") .lower() == theme.TEXT[n].lower()
            # Rows that show other entries later are filled in that mode.
            lst.scroll_to(lst.offset + 7 * lst._slot_height())
            check_rows_match(app)
    finally:
        ctk.set_appearance_mode(mode)


def test_the_rows_follow_the_displays_scaling(app):
    import customtkinter as ctk
    lst = many(app, 464)
    one = lst._slot_height()
    try:
        ctk.set_widget_scaling(1.5)
        pump(app)
        lst._layout()
        assert abs(lst._slot_height() - one * 1.5) <= 3
        check_rows_match(app)
        lst.scroll_to(lst._slot_height() * 300 + 9)
        check_rows_match(app)
        lst.scroll_to(0)
    finally:
        ctk.set_widget_scaling(1.0)
        pump(app)
        lst._layout()
    assert lst._slot_height() == one


def test_the_height_comes_from_the_window_before_it_is_laid_out(root):
    """Not laid out yet: the window's height, else the screen's."""
    import customtkinter as ctk
    frame = ctk.CTkFrame(root)
    lst = entry_list.EntryList(frame, lambda a: ("", "", "", "", False),
                               lambda eid: None)
    try:
        assert lst._view_height() > 1
    finally:
        frame.destroy()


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
