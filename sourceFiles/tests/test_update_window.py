"""
Check now's small window (SEC-42) and the clearer new-version box (SEC-43),
on the real main window on a withdrawn Tk root: the window is built into a
frame of that root (app._modal is replaced), so nothing is shown, and
GitHub is never asked -- the check's answer is the test's.
"""

import pytest

import update_check
from update_check import Release

gui = pytest.importorskip("gui", reason="needs tkinter (bundled with Python)")
import theme    # noqa: E402
import widgets  # noqa: E402

from test_list_speed import root, app, list_height  # noqa: E402,F401
from test_account_sync import cheap_argon2  # noqa: E402,F401


def everything(widget):
    return [widget] + [x for c in widget.winfo_children()
                       for x in everything(c)]


def texts(widget, kind):
    return [w.cget("text") for w in everything(widget)
            if isinstance(w, kind)]


@pytest.fixture
def frame_modal(app, monkeypatch):
    """The app's dialogs built into a frame of the withdrawn root."""
    made = []

    def modal(title, w, h):
        top = gui.ctk.CTkFrame(app.root, width=w, height=h)
        top.pm_width = w
        top.pm_title = title
        # What the window binds (a frame takes no keys on a withdrawn root).
        top.bound = {}
        top.bind = lambda seq, fn, add=None: top.bound.__setitem__(seq, fn)
        made.append(top)
        return top
    monkeypatch.setattr(app, "_modal", modal)
    yield made
    for top in made:
        if top.winfo_exists():
            top.destroy()


class Checks:
    """The background runner: holds each check until the test answers it."""

    def __init__(self):
        self.pending = []

    def __call__(self, work, done, on_error):
        self.pending.append((done, on_error))

    def answer(self, release, which=-1):
        self.pending[which][0](release)

    def fail(self, error, which=-1):
        self.pending[which][1](error)


@pytest.fixture
def offered(monkeypatch):
    seen = []
    monkeypatch.setattr(update_check, "offer",
                        lambda app, release: seen.append(release))
    return seen


def window(app, checks):
    return update_check.CheckWindow(app, fetch=lambda: None, run=checks)


def test_it_says_checking_while_the_check_runs(app, frame_modal, offered):
    checks = Checks()
    win = window(app, checks)
    app.root.update()
    assert frame_modal[0].pm_title == "Check for a new version"
    assert frame_modal[0].pm_width == 440
    assert win.state == "checking" and len(checks.pending) == 1
    assert "Checking for a new version…" in texts(win.top, gui.ctk.CTkLabel)
    assert texts(win.top, gui.ctk.CTkButton) == ["Close"]


def test_a_newer_version_closes_it_and_opens_the_box(app, frame_modal,
                                                     offered):
    checks = Checks()
    win = window(app, checks)
    checks.answer(Release("99.0.0", "https://github.com/x/releases/tag/v99.0.0"))
    assert win.closed and not frame_modal[0].winfo_exists()
    assert [r.version for r in offered] == ["99.0.0"]


def test_up_to_date_says_so_with_the_version(app, frame_modal, offered):
    checks = Checks()
    win = window(app, checks)
    checks.answer(Release(update_check.__version__, "https://github.com/x"))
    app.root.update()
    assert win.state == "up to date" and not win.closed
    words = texts(win.top, gui.ctk.CTkLabel)
    assert "You have the newest version" in words
    assert f"SecretSpace {update_check.__version__}" in words
    assert texts(win.top, gui.ctk.CTkButton) == ["Close"]
    assert win.buttons["Close"].cget("fg_color") == theme.GREEN
    win.buttons["Close"].invoke()
    assert win.closed and not frame_modal[0].winfo_exists()
    assert offered == []


def test_an_error_then_try_again_finds_a_newer_one(app, frame_modal,
                                                   offered):
    checks = Checks()
    win = window(app, checks)
    checks.fail(OSError("could not reach GitHub (no route)"))
    app.root.update()
    assert win.state == "failed"
    words = texts(win.top, gui.ctk.CTkLabel)
    assert "Could not reach github.com" in words
    assert "could not reach GitHub (no route)" in words
    assert win.detail.cget("text_color") == theme.MUTED
    assert win.detail.cget("font").cget("size") == theme.T.small
    assert sorted(texts(win.top, gui.ctk.CTkButton)) == ["Close", "Try again"]
    win.buttons["Try again"].invoke()            # the same window, again
    assert win.state == "checking" and len(checks.pending) == 2
    assert frame_modal[0].winfo_exists() and len(frame_modal) == 1
    checks.answer(Release("99.0.0", "https://github.com/x"))
    assert win.closed and [r.version for r in offered] == ["99.0.0"]


def test_a_result_after_close_does_nothing(app, frame_modal, offered):
    checks = Checks()
    win = window(app, checks)
    win.buttons["Close"].invoke()                # while it checks
    assert win.closed and not frame_modal[0].winfo_exists()
    checks.answer(Release("99.0.0", "https://github.com/x"))   # late
    checks.fail(OSError("late"))
    assert offered == [] and win.state == "checking"


def test_an_old_check_answering_after_try_again_is_dropped(app, frame_modal,
                                                           offered):
    checks = Checks()
    win = window(app, checks)
    checks.fail(OSError("down"))
    win.check()                                  # Try again
    checks.answer(Release("99.0.0", "https://github.com/x"), which=0)
    assert win.state == "checking" and offered == []


def test_escape_closes_it(app, frame_modal, offered):
    win = window(app, Checks())
    win.top.bound["<Escape>"](None)
    assert win.closed and not win.top.winfo_exists()


def test_check_now_opens_the_window(app, frame_modal, monkeypatch):
    monkeypatch.setattr(update_check.CheckWindow, "_in_background",
                        lambda self, work, done, on_error: None)
    win = update_check.check_now(app)
    assert isinstance(win, update_check.CheckWindow)
    assert win.state == "checking"
    win.close()


# ---------------------------------------------------------------------------
# SEC-43: the new-version box
# ---------------------------------------------------------------------------
def test_offer_names_the_buttons_and_opens_the_page_only_on_ok(monkeypatch):
    opened, asked = [], []

    class App:
        answer = False

        def _confirm(self, title, message, danger=True, ok_text=None,
                     cancel_text=None):
            asked.append((title, message, danger, ok_text, cancel_text))
            return self.answer

    monkeypatch.setattr(update_check.webbrowser, "open", opened.append)
    release = Release("9.9.9", "https://github.com/x/releases/tag/v9.9.9")
    fake = App()
    update_check.offer(fake, release)
    assert opened == []                          # Later
    fake.answer = True
    update_check.offer(fake, release)
    assert opened == [release.page]              # Open the download page
    title, message, danger, ok_text, cancel_text = asked[0]
    assert title == "A new version" and danger is False
    assert message == (f"SecretSpace 9.9.9 is available. You have "
                       f"{update_check.__version__}. Installing it keeps "
                       "your accounts and vaults.")
    assert (ok_text, cancel_text) == ("Open the download page", "Later")


@pytest.fixture
def framed_confirm(app, monkeypatch):
    """widgets.confirm built into a frame, returning at once."""
    made = []

    def modal(root, title, w, h, icon_path=None):
        top = gui.ctk.CTkFrame(root, width=w, height=h)
        top.pm_width = w
        made.append(top)
        return top
    monkeypatch.setattr(widgets, "modal", modal)
    monkeypatch.setattr(app.root, "wait_window", lambda w: None)
    yield made
    for top in made:
        if top.winfo_exists():
            top.destroy()


def buttons_of(top):
    return [w for w in everything(top) if isinstance(w, gui.ctk.CTkButton)]


def test_every_other_box_looks_the_same(app, framed_confirm):
    app._confirm("Delete it?", "Gone for good.")
    app._confirm("Sure?", "Really.", danger=False)
    (cancel, delete), (cancel2, ok) = (buttons_of(t) for t in framed_confirm)
    assert [b.cget("text") for b in (cancel, delete, cancel2, ok)] == \
        ["Cancel", "Delete", "Cancel", "Confirm"]
    assert [b.cget("width") for b in (cancel, delete, cancel2, ok)] == \
        [120, 130, 120, 130]
    assert all(t.pm_width == 440 for t in framed_confirm)


def test_the_new_version_box_fits_its_buttons(app, framed_confirm,
                                              monkeypatch):
    monkeypatch.setattr(update_check.webbrowser, "open", lambda url: None)
    update_check.offer(app, Release("9.9.9", "https://github.com/x"))
    top = framed_confirm[0]
    later, open_page = buttons_of(top)
    assert later.cget("text") == "Later"
    assert open_page.cget("text") == "Open the download page"
    assert open_page.cget("fg_color") == theme.GREEN
    font = widgets.F(theme.T.label, "bold")
    # Each name fits its button, and both fit the 440 box (not widened).
    assert open_page.cget("width") >= font.measure("Open the download page")
    room = top.pm_width - 2 * widgets.PAD
    assert later.cget("width") + open_page.cget("width") + theme.SP.l <= room
    assert top.pm_width == 440
