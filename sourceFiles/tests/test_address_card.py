"""The details card's Address box (gui._web_box): an http(s) address is a
link that opens; an ssh://, sftp:// or rdp:// address is shown in full with
Copy and nothing that opens it. Drawn with stand-in widgets, so no display
is needed."""

import pytest

import gui
import weblink


class Widget:
    made = []

    def __init__(self, *args, **kw):
        self.kw, self.binds = kw, {}
        Widget.made.append(self)

    def bind(self, event, fn):
        self.binds[event] = fn

    def grid(self, **kw):
        pass


class Card:
    """The parts of the app _web_box uses."""

    def __init__(self):
        self.copied, self.toasts, self.buttons = [], [], []

    def _field_box(self, parent, label):
        self.box_label = label
        return Widget()

    def _small_button(self, parent, text, command, **kw):
        self.buttons.append((text, command))
        return Widget()

    def _copy(self, text, message, sensitive=False):
        self.copied.append((text, message))

    def toast(self, text, kind=None):
        self.toasts.append(text)

    def _open_link(self, address):
        gui.PasswordManagerGUI._open_link(self, address)


@pytest.fixture
def card(monkeypatch):
    Widget.made = []
    tips = []
    monkeypatch.setattr(gui.ctk, "CTkLabel", Widget)
    monkeypatch.setattr(gui.ctk, "CTkFont", lambda *a, **k: None)
    monkeypatch.setattr(gui, "F", lambda *a, **k: None)
    monkeypatch.setattr(gui, "Tooltip", lambda w, text: tips.append(text))
    opened = []
    monkeypatch.setattr(weblink.webbrowser, "open",
                        lambda url, *a, **k: opened.append(url) or True)
    c = Card()
    c.tips, c.opened = tips, opened
    return c


def draw(card, address):
    gui.PasswordManagerGUI._web_box(card, None, {"url": address})
    shown = [w for w in Widget.made if "text" in w.kw]
    assert len(shown) == 1
    return shown[0]


@pytest.mark.parametrize("address", ["ssh://192.168.222.133",
                                     "sftp://host/path", "rdp://10.0.0.5"])
def test_a_copy_only_address_has_copy_and_no_open(card, address):
    shown = draw(card, address)
    assert card.box_label == "Address"
    assert shown.kw["text"] == address                 # the scheme shown too
    assert shown.binds == {} and "cursor" not in shown.kw
    assert card.tips[0] == gui.COPY_ONLY_TIP
    assert [text for text, _ in card.buttons] == ["Copy"]
    card.buttons[0][1]()
    assert card.copied == [(address, "Address copied")]
    # Even asked to open it directly, nothing reaches the browser.
    card._open_link(address)
    assert card.opened == []
    assert card.toasts == ["Could not open that address"]


def test_a_web_address_is_still_a_link_that_opens(card):
    shown = draw(card, "https://github.com/login")
    assert shown.kw["text"] == "github.com/login"
    shown.binds["<Button-1>"](None)
    assert card.opened == ["https://github.com/login"]
    # 5.3.0: Copy, and Open as the row's own button too.
    assert [text for text, _ in card.buttons] == ["Copy", "Open"]
    card.buttons[0][1]()
    assert card.copied == [("https://github.com/login", "Address copied")]
    card.buttons[1][1]()
    assert card.opened == ["https://github.com/login"] * 2
