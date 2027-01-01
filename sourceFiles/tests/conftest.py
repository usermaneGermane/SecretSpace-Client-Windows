import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch):
    """Point every test at a throwaway vault directory."""
    monkeypatch.setenv("SECRETSPACE_DATA_DIR", str(tmp_path / "data"))
    return tmp_path / "data"


@pytest.fixture(autouse=True)
def error_boxes(monkeypatch):
    """What the dialogs' error boxes said (SEC-104), instead of the windows
    themselves."""
    try:
        import widgets
    except ImportError:                     # no tkinter here
        yield []
        return
    said = []
    monkeypatch.setattr(widgets, "error_box",
                        lambda form, message: said.append(message))
    yield said
