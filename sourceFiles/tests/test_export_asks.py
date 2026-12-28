"""Export unencrypted asks for the master password first (SEC-81)."""

import csv

import pytest

dialogs = pytest.importorskip("dialogs", reason="needs tkinter")


class App:
    current_user = "alice"
    root = None

    def __init__(self):
        self.account, self.asked, self.toasts = object(), [], []

    def _confirm(self, title, text, ok_text=None):
        assert ok_text == "Export"
        self.asked.append("confirm")
        return True

    def scope_data(self):
        return {"accounts": [{"site": "x", "username": "u", "password": "p"}]}

    def toast(self, text, kind="info"):
        self.toasts.append(text)


@pytest.fixture
def app(monkeypatch, tmp_path):
    app = App()
    app.path, app.typed = tmp_path / "out.csv", True

    def password(app_, title, text, action="Continue"):
        app.asked.append("password")
        if app.typed == "lock":
            app.account = None
            return True
        return app.typed

    def where(**k):
        app.asked.append("file")
        return str(app.path)
    monkeypatch.setattr(dialogs, "ask_master_password", password)
    monkeypatch.setattr(dialogs.filedialog, "asksaveasfilename", where)
    return app


def test_the_master_password_comes_first(app):
    dialogs._export_plaintext(app)
    assert app.asked == ["password", "confirm", "file"]
    with open(app.path, newline="", encoding="utf-8-sig") as f:
        assert any("p" in row for row in csv.reader(f))


@pytest.mark.parametrize("typed", [False, "lock"])
def test_without_it_nothing_is_written(app, typed):
    app.typed = typed
    dialogs._export_plaintext(app)
    assert app.asked == ["password"]
    assert not app.path.exists() and not app.toasts
