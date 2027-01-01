"""Browser autofill's windows, built for real but never shown: each window's
content is built into a frame of a withdrawn root, as test_look does with
its widgets, and its buttons are pressed from here."""

import time

import pytest

import browser_ui
import dialogs


@pytest.fixture(scope="module")
def window():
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


@pytest.fixture
def frame(window):
    """A stand-in for the window's Toplevel: never mapped, root withdrawn."""
    import customtkinter as ctk
    holder = ctk.CTkFrame(window)
    holder.pm_width = 520
    holder.pack()
    yield holder
    holder.destroy()
    window.update()


def answers():
    got = []
    return got, got.append


def pump(root, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        root.update()
        time.sleep(0.02)


def test_nothing_is_shown(window, frame):
    browser_ui.build_pairing(frame, "Chrome", "4821", lambda v: None)
    window.update()
    assert window.state() == "withdrawn"
    assert not frame.winfo_viewable()


def test_pairing_shows_the_code_and_allow_waits(window, frame):
    got, done = answers()
    built = browser_ui.build_pairing(frame, "Chrome", "4821", done)
    window.update()
    texts = [w.cget("text") for w in _labels(frame)]
    assert "4 8 2 1" in texts
    assert any("Chrome wants to fill from SecretSpace" in t for t in texts)
    built.allow.invoke()                     # too soon: a stray click
    assert got == []
    pump(window, browser_ui.WAIT_MS / 1000 + 0.3)
    built.allow.invoke()
    assert got == [True]


def test_pairing_refuse(window, frame):
    got, done = answers()
    browser_ui.build_pairing(frame, "Edge", "0007", done).refuse.invoke()
    assert got == [False]


def test_the_master_password_window_for_a_2fa_code(window, frame,
                                                   error_boxes):
    got, done = answers()
    built = dialogs.build_master_password(
        frame, "2FA code for the browser", "Chrome wants the 2FA code",
        "Give the code", lambda typed: typed == "right", done)
    built.password.insert(0, "wrong")
    built.ok.invoke()
    assert got == [] and "Incorrect" in error_boxes[-1]
    assert built.password.get() == ""                 # emptied for a retry
    built.password.insert(0, "right")
    built.ok.invoke()
    assert got == [True]


def test_the_master_password_window_cancel(window, frame):
    got, done = answers()
    dialogs.build_master_password(frame, "t", "s", "Go", lambda t: True,
                                  done).cancel.invoke()
    assert got == [False]


PROPOSAL = {"name": "bank.example", "username": "me",
            "url": "https://bank.example",
            "vaults": [("p1", "Personal"), ("w2", "Work")], "vault": "p1",
            "twins": []}


def test_the_save_window(window, frame, error_boxes):
    got, done = answers()
    built = browser_ui.build_save(frame, "Chrome", "https://bank.example",
                                  PROPOSAL, done)
    window.update()
    assert built.name.get() == "bank.example" and built.username.get() == "me"
    assert set(built.vaults) == {"Personal", "Work"}
    assert not any("secret" in w.cget("text") for w in _labels(frame))
    built.name.delete(0, "end")
    built.save.invoke()
    assert got == [] and "name" in error_boxes[-1]
    built.name.insert(0, "My bank")
    built.menu._dropdown_callback("Work")          # as a pick in the menu
    built.save.invoke()
    assert got == [{"vault": "w2", "name": "My bank", "username": "me"}]


def test_the_save_window_cancel_and_one_vault(window, frame):
    got, done = answers()
    one = dict(PROPOSAL, vaults=[("p1", "Personal")], twins=["Bank"])
    built = browser_ui.build_save(frame, "Chrome", "https://bank.example",
                                  one, done)
    window.update()
    assert built.menu is None
    assert any("already have a login" in w.cget("text") for w in _labels(frame))
    built.cancel.invoke()
    assert got == [None]


ENTRIES = [{"ref": "p1:a", "name": "Bank", "username": "me", "vault": "Personal"},
           {"ref": "w2:b", "name": "Bank (work)", "username": "work-me",
            "vault": "Work"}]


def test_the_update_window(window, frame):
    got, done = answers()
    built = browser_ui.build_update(frame, "Firefox", "https://bank.example",
                                    ENTRIES, "w2:b", done)
    window.update()
    assert set(built.radios) == {"p1:a", "w2:b"}
    assert built.choice.get() == "w2:b"               # picked by username
    built.radios["p1:a"].invoke()
    built.update.invoke()
    assert got == ["p1:a"]


def test_the_update_window_cancel(window, frame):
    got, done = answers()
    browser_ui.build_update(frame, "Firefox", "https://bank.example", ENTRIES,
                            "p1:a", done).cancel.invoke()
    assert got == [None]


def _labels(widget):
    import customtkinter as ctk
    out = []
    for child in widget.winfo_children():
        if isinstance(child, ctk.CTkLabel):
            out.append(child)
        out += _labels(child)
    return out
