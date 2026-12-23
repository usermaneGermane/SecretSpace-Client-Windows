"""
News of a newer version as a Windows notification (SEC-46): the XML, the
PowerShell command, when it is tried, and the installer's shortcuts. No
test ever starts PowerShell: ``run`` is replaced.
"""
import base64
import os
import re
import subprocess
import xml.dom.minidom

import pytest

import win_notify

PAGE = ("https://github.com/usermaneGermane/SecretSpace-Client-Windows/"
        "releases/tag/v9.1.0")


def decoded(cmd):
    """The script an -EncodedCommand command line runs."""
    assert cmd[-2] == "-EncodedCommand"
    return base64.b64decode(cmd[-1]).decode("utf-16-le")


def inner(script, name):
    """The text a Read-Text '<base64>' line of the script gives."""
    m = re.search(rf"^\${name} = Read-Text '([A-Za-z0-9+/=]*)'$", script,
                  re.M)
    assert m, name
    return base64.b64decode(m.group(1)).decode("utf-8")


@pytest.fixture
def on_windows(monkeypatch, tmp_path):
    """A pretend Windows with powershell.exe, the installed program and
    its Start menu shortcut."""
    exe = tmp_path / "Windows" / "System32" / "WindowsPowerShell" / "v1.0"
    exe.mkdir(parents=True)
    (exe / "powershell.exe").write_bytes(b"")
    programs = (tmp_path / "AppData" / "Microsoft" / "Windows" / "Start Menu"
                / "Programs")
    programs.mkdir(parents=True)
    (programs / "SecretSpace.lnk").write_bytes(b"")
    monkeypatch.setattr(win_notify.sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "ProgramData"))
    monkeypatch.setattr(win_notify, "installed_app", lambda: True)
    return programs / "SecretSpace.lnk"


class Ran:
    def __init__(self, code=0):
        self.code, self.calls = code, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, self.code)


# The XML ---------------------------------------------------------------
def test_the_xml_is_escaped_and_opens_the_page_on_click():
    nasty = 'SecretSpace 9<&">\'1 is out'
    text = win_notify.toast_xml(nasty, "a & b <c>", PAGE + '?x="1"&y=<2>')
    doc = xml.dom.minidom.parseString(text)       # well formed
    toast = doc.documentElement
    assert toast.tagName == "toast"
    assert toast.getAttribute("activationType") == "protocol"
    assert toast.getAttribute("launch") == PAGE + '?x="1"&y=<2>'
    lines = [t.firstChild.data for t in doc.getElementsByTagName("text")]
    assert lines == [nasty, "a & b <c>"]
    assert doc.getElementsByTagName("binding")[0].getAttribute(
        "template") == "ToastGeneric"
    assert "<&" not in text and '9<' not in text


@pytest.mark.parametrize("url", [
    "https://evil.example/x",
    "http://github.com/usermaneGermane/x",
    "https://github.com/someoneelse/SecretSpace",
    "https://github.com/usermaneGermane.evil.example/x",
    "https://github.com/usermaneGermane/x y",
    "https://github.com/usermaneGermane/x\n",
    "",
    None,
])
def test_only_this_apps_github_pages_are_opened(url, on_windows):
    run = Ran()
    assert not win_notify.valid_url(url)
    assert win_notify.notify("t", "b", url, run=run) is False
    assert run.calls == []


def test_the_page_of_a_release_is_valid():
    assert win_notify.valid_url(PAGE)


# The command -----------------------------------------------------------
def test_the_encoded_command_holds_the_escaped_xml_and_the_app_id(on_windows):
    run = Ran()
    title = 'SecretSpace 9.1.0<&"> is out'
    assert win_notify.notify(title, "You have 5.3.6.", PAGE, run=run)
    (cmd, kw), = run.calls
    assert os.path.basename(cmd[0]).lower() == "powershell.exe"
    assert os.path.isabs(cmd[0])                  # never looked up on PATH
    for flag in ("-NoProfile", "-NonInteractive", "-WindowStyle"):
        assert flag in cmd
    assert cmd[cmd.index("-ExecutionPolicy") + 1] == "Bypass"
    assert cmd[cmd.index("-WindowStyle") + 1] == "Hidden"
    assert kw["creationflags"] == 0x08000000      # no console window
    assert kw["timeout"] == win_notify.TIMEOUT
    script = decoded(cmd)
    assert "Windows.UI.Notifications.ToastNotificationManager" in script
    assert "CreateToastNotifier($app).Show($toast)" in script
    shown = inner(script, "xml")
    assert shown == win_notify.toast_xml(title, "You have 5.3.6.", PAGE)
    assert 'activationType="protocol"' in shown
    assert "&lt;&amp;&quot;&gt;" in shown or "&lt;&amp;\"&gt;" in shown
    assert inner(script, "app") == win_notify.APP_ID
    # Nothing that came in is in the script as text: only as base64.
    assert "9.1.0" not in script and PAGE not in script


def test_another_app_id_for_the_manual_proof(on_windows):
    run = Ran()
    other = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\x\powershell.exe"
    assert win_notify.notify("t", "b", PAGE, app_id=other, run=run)
    assert inner(decoded(run.calls[0][0]), "app") == other


def test_a_failed_powershell_is_false(on_windows):
    assert win_notify.notify("t", "b", PAGE, run=Ran(code=1)) is False

    def hangs(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])
    assert win_notify.notify("t", "b", PAGE, run=hangs) is False

    def missing(cmd, **kw):
        raise FileNotFoundError(cmd[0])
    assert win_notify.notify("t", "b", PAGE, run=missing) is False


def test_no_powershell_no_notification(on_windows, monkeypatch, tmp_path):
    monkeypatch.setenv("SystemRoot", str(tmp_path / "nowhere"))
    run = Ran()
    assert win_notify.powershell() is None
    assert win_notify.available() is False
    assert win_notify.notify("t", "b", PAGE, run=run) is False
    assert run.calls == []


# When it is tried ------------------------------------------------------
def test_available_on_the_installed_app_with_its_shortcut(on_windows):
    assert win_notify.available() is True


def test_the_all_users_shortcut_counts_too(on_windows, monkeypatch, tmp_path):
    on_windows.unlink()
    assert win_notify.available() is False
    programs = (tmp_path / "ProgramData" / "Microsoft" / "Windows"
                / "Start Menu" / "Programs")
    programs.mkdir(parents=True)
    (programs / "SecretSpace.lnk").write_bytes(b"")
    assert win_notify.available() is True


def test_not_on_another_system(on_windows, monkeypatch):
    monkeypatch.setattr(win_notify.sys, "platform", "linux")
    run = Ran()
    assert win_notify.available() is False
    assert win_notify.notify("t", "b", PAGE, run=run) is False
    assert win_notify.use_app_id() is False
    assert run.calls == []


def test_not_from_the_source_tree(on_windows, monkeypatch):
    monkeypatch.setattr(win_notify, "installed_app", lambda: False)
    assert win_notify.available() is False
    assert win_notify.use_app_id() is False


def test_the_source_tree_is_not_the_installed_app():
    assert win_notify.installed_app() is False


def test_available_never_raises(on_windows, monkeypatch):
    def broken():
        raise OSError("no")
    monkeypatch.setattr(win_notify, "installed_app", broken)
    assert win_notify.available() is False
    assert win_notify.use_app_id() is False


# The installer ---------------------------------------------------------
def test_both_shortcuts_carry_the_apps_id():
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    with open(os.path.join(root, "installer", "SecretSpace.iss"),
              encoding="utf-8") as f:
        script = f.read()
    icons = script.split("[Icons]", 1)[1].split("\n[", 1)[0]
    lines = [line for line in icons.splitlines()
             if line.startswith("Name:")]
    assert len(lines) == 2
    assert lines[0].startswith('Name: "{autoprograms}\\SecretSpace";')
    assert lines[1].startswith('Name: "{autodesktop}\\SecretSpace";')
    for line in lines:
        assert f'AppUserModelID: "{win_notify.APP_ID}"' in line, line
    # The shortcut available() looks for is the one the installer makes.
    assert win_notify.SHORTCUT == "SecretSpace.lnk"
