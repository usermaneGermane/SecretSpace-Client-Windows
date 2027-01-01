"""The small display helpers behind the redesigned list and login tiles."""

from datetime import datetime, timezone

import pytest

import gui
import history_ui
import theme


def test_short_when_today_shows_the_time():
    now = datetime(2026, 10, 28, 15, 0, tzinfo=timezone.utc)
    stamp = "2026-10-28T09:41:00Z"
    local = datetime(2026, 10, 28, 9, 41, tzinfo=timezone.utc).astimezone()
    assert history_ui.short_when(stamp, now=now) == local.strftime("%H:%M")


def test_short_when_this_year_shows_day_and_month():
    now = datetime(2026, 10, 28, 12, 0, tzinfo=timezone.utc)
    assert history_ui.short_when("2026-03-05T12:00:00Z", now=now) == "5 Mar"


def test_short_when_older_shows_month_and_year():
    now = datetime(2026, 10, 28, 12, 0, tzinfo=timezone.utc)
    assert history_ui.short_when("2024-07-14T12:00:00.123456Z",
                                 now=now) == "Jul 2024"


def test_short_when_bad_stamp_is_blank():
    assert history_ui.short_when("") == ""
    assert history_ui.short_when(None) == ""
    assert history_ui.short_when("yesterday") == ""


def test_initials():
    assert gui._initials("alex.morgan") == "AM"
    assert gui._initials("studio_work") == "SW"
    assert gui._initials("test") == "TE"
    assert gui._initials("x") == "X"


def test_clip():
    assert gui._clip("github.com", 30) == "github.com"
    assert gui._clip("a" * 40, 10) == "a" * 9 + "…"
    assert gui._clip(None, 5) == ""


def test_tile_colors_are_stable_and_from_the_palette():
    assert theme.tile_colors("github.com") == theme.tile_colors("github.com")
    assert theme.tile_colors("github.com") in theme.TILE_PALETTE
    assert theme.tile_colors("") == theme.TILE_PALETTE[0]


# ---- a dialog stays on the screen --------------------------------------------
def test_a_dialog_below_the_screen_is_moved_up():
    from widgets import on_screen, SCREEN_MARGIN
    # The case that hid the Save button: centred over a low main window.
    assert on_screen(700, 316, 516, 798, 1920, 1080) == (700, 1080 - SCREEN_MARGIN - 798)


def test_a_dialog_that_fits_is_left_where_it_is():
    from widgets import on_screen
    assert on_screen(700, 160, 516, 798, 1920, 1080) == (700, 160)


def test_a_dialog_is_never_pushed_off_the_top_or_left():
    from widgets import on_screen
    assert on_screen(-40, 300, 516, 1200, 1366, 768) == (0, 0)
    assert on_screen(1200, 10, 516, 400, 1366, 768) == (1366 - 516, 10)


# ---- a dialog is never taller than the screen --------------------------------
def test_a_dialog_taller_than_the_screen_is_cut_to_it():
    from widgets import dialog_height, SCREEN_MARGIN
    # The 4.5.0 entry form (830 px) on CI's 1280x800 screen: moving it to
    # y=0 still left Save below the bottom edge.
    assert dialog_height(830, 830, False, 800) == 800 - SCREEN_MARGIN
    assert dialog_height(1100, 600, True, 1080) == 1080 - SCREEN_MARGIN


def test_a_dialog_that_fits_keeps_its_height():
    from widgets import dialog_height
    assert dialog_height(500, 830, False, 1080) == 830     # keeps its size
    assert dialog_height(500, 830, True, 1080) == 500      # fit_exact shrinks
    assert dialog_height(900, 830, False, 1080) == 900     # grows to its content


def test_the_entry_form_scrolls_so_save_stays_reachable():
    import inspect
    import dialogs
    src = inspect.getsource(dialogs.account_dialog)
    assert "scroll=True" in src.split("wrap = shell.body")[0]


def test_vault_id_line_shows_the_short_id_or_nothing():
    import vaults_ui
    full = "4c7f7ed9a1b2c3d4e5f60718293a4b5c"
    assert vaults_ui.vault_id_line(full) == "Vault ID  4c7f7ed9"
    assert vaults_ui.vault_id_line("") == ""
    assert vaults_ui.vault_id_line(None) == ""


# ---- a message never ends where the window does (6.0) -----------------------
class Window:
    """What grow_modal asks a dialog."""
    pm_width = 560

    def __init__(self, height, needs, screen=1080, y=100):
        self.height, self.needs, self.screen, self.y = height, needs, screen, y

    def update_idletasks(self): pass
    def winfo_width(self): return 560
    def winfo_height(self): return self.height
    def winfo_reqheight(self): return self.needs
    def winfo_x(self): return 300
    def winfo_y(self): return self.y
    def winfo_screenwidth(self): return 1920
    def winfo_screenheight(self): return self.screen


@pytest.mark.parametrize("window, fits, now", [
    (Window(640, 720), True, ["560x720+300+100"]),          # grows where it is
    (Window(640, 720, y=400), True, ["560x720+300+296"]),   # and up, if it must
    (Window(640, 600), True, []),                           # never shrinks
    (Window(640, 900, screen=768), False, ["560x704+300+0"]),
])
def test_a_dialog_grows_with_its_message(window, fits, now, monkeypatch):
    import widgets
    asked = []
    monkeypatch.setattr(widgets.tk.Toplevel, "geometry",
                        lambda top, how: asked.append(how))
    assert widgets.grow_modal(window) is fits
    assert asked == now


def test_an_error_is_a_box_and_a_status_stays_in_the_dialog(monkeypatch):
    """SEC-104: under the last field of a long form it was missed."""
    import widgets
    written, grown, boxes = [], [], []
    monkeypatch.setattr(widgets.ctk.CTkLabel, "configure",
                        lambda self, require_redraw=False, **k: written.append(k))
    monkeypatch.setattr(widgets, "grow_modal", grown.append)
    monkeypatch.setattr(widgets, "error_box",
                        lambda form, text: boxes.append((form, text)))
    label = object.__new__(widgets.MessageLabel)
    label.winfo_toplevel = lambda: "form"
    label.cget = lambda name: widgets.DANGER
    label.configure(text="Asking…", text_color=widgets.MUTED)
    assert written[-1]["text"] == "Asking…" and grown == ["form"] and not boxes
    label.configure(text="Address: no")                 # red by default
    assert written[-1]["text"] == "" and boxes == [("form", "Address: no")]
    label.configure(text="")
    assert len(boxes) == 1 and len(grown) == 1


def test_every_dialog_that_shows_what_a_server_said_can_grow():
    import inspect
    import account_sync_ui
    import sync_ui
    import widgets
    for module in (account_sync_ui, sync_ui):
        assert "status = ctk.CTkLabel(" not in inspect.getsource(module)
    assert "MessageLabel(" in inspect.getsource(widgets.error_label)
