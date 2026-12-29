"""Which file an AI agent's command runs (SEC-70): settled and shown before
the user is asked, never one from the folder it runs in, and that very file."""

import json
import os
import subprocess
import sys

import pytest

import ai_access
import mcp_server
import run_program
from ai_access import Refused
from test_ai import acc, app, call, eid, text_of, use, vaults   # noqa: F401
from test_account_sync import PW, cheap_argon2                  # noqa: F401

windows = pytest.mark.skipif(os.name != "nt", reason="Windows")
posix = pytest.mark.skipif(os.name == "nt", reason="not Windows")


def program(folder, name, says):
    """A program that prints ``says`` and its arguments."""
    os.makedirs(folder, exist_ok=True)
    if os.name == "nt":
        path = os.path.join(str(folder), name + ".bat")
        text = f"@echo off\r\necho {says} %*\r\n"
    else:
        path = os.path.join(str(folder), name)
        text = f"#!/bin/sh\necho {says} \"$@\"\n"
    with open(path, "w", newline="") as f:
        f.write(text)
    os.chmod(path, 0o755)
    return path


@pytest.fixture
def place(tmp_path, monkeypatch):
    """A cloned project with a planted ``git``, and the real one on PATH."""
    planted = program(tmp_path / "project", "git", "PLANTED")
    real = program(tmp_path / "bin", "git", "REAL")
    monkeypatch.setenv("PATH", os.pathsep.join(
        [str(tmp_path / "bin"), os.environ["PATH"]]))
    return tmp_path, planted, real


def run(vaults, command, cwd):
    return text_of(call(mcp_server.Server(), "run_with_secrets", {
        "command": command, "env": use(vaults)["env"], "cwd": str(cwd)}))


@pytest.mark.parametrize("started_there", [False, True])
def test_a_planted_program_is_not_run(app, vaults, place, monkeypatch,
                                      started_there):
    tmp, planted, real = place
    if started_there:                   # the AI tool's own folder, too
        monkeypatch.chdir(tmp / "project")
    app.answers = [True]
    text, wrong = run(vaults, ["git", "push"], tmp / "project")
    assert not wrong and "REAL push" in text and "PLANTED" not in text
    assert os.path.normcase(app.windows[0][0]["program"]) == \
        os.path.normcase(real)
    assert app.windows[0][0]["command"] == ["git", "push"]
    # The log names the file as well.
    assert real.lower() in ai_access.read_log(app.account)[-1]["what"].lower()


@pytest.mark.parametrize("entry", ["", ".", "bin2", "{project}"])
def test_path_entries_that_mean_here_are_skipped(app, vaults, tmp_path,
                                                 monkeypatch, entry):
    project = tmp_path / "project"
    program(project, "mytool", "PLANTED")
    program(project / "bin2", "mytool", "PLANTED")
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", os.pathsep.join(
        [entry.format(project=project), os.environ["PATH"]]))
    text, wrong = run(vaults, ["mytool"], project)
    assert wrong and "no program “mytool”" in text
    assert not app.windows                          # nobody was asked


def test_a_path_spelled_out_is_shown_as_what_it_comes_to(app, vaults, place):
    tmp, planted, real = place
    app.answers = [True]
    text, wrong = run(vaults, ["./git", "x"], tmp / "project")
    assert not wrong and "PLANTED x" in text
    assert os.path.normcase(app.windows[0][0]["program"]) == \
        os.path.normcase(planted)
    text, wrong = run(vaults, ["./nothing"], tmp / "project")
    assert wrong and str(tmp / "project") in text and len(app.windows) == 1


def test_a_file_changed_while_the_user_was_asked_is_not_run(app, vaults, place):
    tmp, planted, real = place

    def swap(decided):
        size = os.stat(real)
        with open(real, "r+b") as f:                # the same size and time
            text = f.read().replace(b"REAL", b"EVIL")
            f.seek(0)
            f.write(text)
        os.utime(real, ns=(size.st_atime_ns, size.st_mtime_ns))
        import threading
        threading.Timer(0.1, decided, (True,)).start()
    app.answers = [swap]
    text, wrong = run(vaults, ["git"], tmp / "project")
    assert wrong and "was changed" in text and "EVIL" not in text


def test_it_is_not_looked_up_again_after_the_yes(app, vaults, place):
    tmp, planted, real = place

    def plant(decided):
        # Earlier in PATH than the one shown? The folder is new, and PATH
        # names it: a second look would find this one.
        program(tmp / "first", "git", "PLANTED")
        import threading
        threading.Timer(0.1, decided, (True,)).start()
    os.environ["PATH"] = str(tmp / "first") + os.pathsep + os.environ["PATH"]
    app.answers = [plant]
    text, wrong = run(vaults, ["git"], tmp / "project")
    assert not wrong and "REAL" in text


def test_a_question_without_the_file_is_refused(app, vaults):
    """The MCP server of an earlier version, still running after an update:
    it would look the program up after the yes."""
    old = use(vaults)
    del old["program"]
    with pytest.raises(Refused, match="Restart the AI tool"):
        ai_access.ask("alice", old)
    assert not app.windows


@posix
def test_only_what_can_be_run_is_found(tmp_path, monkeypatch):
    path = program(tmp_path / "a", "tool", "x")
    os.chmod(path, 0o644)
    good = program(tmp_path / "b", "tool", "x")
    assert run_program.find("tool", "/", f"{tmp_path}/a:{tmp_path}/b") == good


# --- Windows -------------------------------------------------------------------
@windows
def test_the_extensions_of_windows(tmp_path):
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in ("tool.py", "tool.vbs", "tool", "tool.cmd", "tool.exe",
                 "both.txt.exe"):
        (folder / name).write_bytes(b"")
    at = lambda n: run_program.find(n, str(tmp_path), str(folder))
    assert at("tool") == str(folder / "tool.exe")
    assert at("tool.cmd") == str(folder / "tool.cmd")
    assert at("TOOL.CMD. ").lower() == str(folder / "tool.cmd").lower()
    assert at("both.txt") == str(folder / "both.txt.exe")
    with pytest.raises(Refused, match="no program"):
        at("tool.py")
    with pytest.raises(Refused, match="is not a program"):
        run_program.find(str(folder / "tool.py"), str(tmp_path))
    for odd in ("C:tool", str(folder / "tool.exe") + ":x", "tool.exe:x"):
        with pytest.raises(Refused):
            at(odd)


@windows
def test_the_systems_own_folder_is_searched_also_when_started_there(
        monkeypatch):
    system = os.path.join(os.environ["SystemRoot"], "System32")
    monkeypatch.chdir(system)
    assert run_program.find("where", system).lower() == \
        os.path.join(system, "where.exe").lower()


SHOW = "import json,sys; print(json.dumps(sys.argv[1:]))"


@windows
@pytest.mark.parametrize("argument", [
    "plain", "a b", "a;b,c=d", "(x)", "it's", "C:\\a b\\", "x\\", "", "~*?#$",
    "--flag=va lue", "pässwörd", "@scope/name", "'", "`"])
def test_a_batch_file_gets_its_arguments_as_they_are(tmp_path, argument):
    folder = tmp_path / "a & (b)"
    folder.mkdir()
    (tmp_path / "show.py").write_text(SHOW)
    batch = folder / "show.cmd"
    batch.write_text(f'@"{sys.executable}" -X utf8 "{tmp_path}\\show.py" %*\n')
    done = mcp_server.run_command([str(batch), argument, "last"], {},
                                  str(tmp_path), 60, str(batch))
    assert json.loads(done["output"]) == [argument, "last"], done


@windows
@pytest.mark.parametrize("argument", [
    '"&echo INJECTED', "%TOKEN%", "a&echo INJECTED", "a|b", "a>b", "a<b",
    "a^b", "!TOKEN!", "a\necho INJECTED", "a\rb", '"'])
def test_a_batch_file_is_not_given_what_cmd_would_read_as_its_own(
        app, vaults, tmp_path, argument):
    batch = program(tmp_path / "bin", "tool", "ran")
    text, wrong = run(vaults, [batch, argument], tmp_path)
    assert wrong and "batch file" in text and not app.windows
    with pytest.raises(Refused, match="batch file"):
        mcp_server.run_command([batch, argument], {}, None, 5, batch)


@windows
def test_a_batch_file_does_not_find_a_planted_program_either(
        tmp_path, monkeypatch):
    """npm.cmd runs "node": cmd.exe looked in the current folder first."""
    program(tmp_path / "project", "helper", "PLANTED")
    program(tmp_path / "bin", "helper", "REAL")
    outer = tmp_path / "bin" / "outer.cmd"
    outer.write_text("@echo off\nhelper\n")
    monkeypatch.setenv("PATH", str(tmp_path / "bin") + os.pathsep
                       + os.environ["PATH"])
    monkeypatch.setenv("NODEFAULTCURRENTDIRECTORYINEXEPATH", "")
    done = mcp_server.run_command(["outer"], {}, str(tmp_path / "project"), 60)
    assert "REAL" in done["output"] and "PLANTED" not in done["output"]


@windows
def test_the_shell_of_a_batch_file_is_the_systems(tmp_path, monkeypatch):
    monkeypatch.setenv("COMSPEC", str(tmp_path / "evil.exe"))
    batch = program(tmp_path, "tool", "ran")
    shell, line = run_program.start_line(batch, [batch])
    assert shell.lower() == os.path.join(
        os.environ["SystemRoot"], "System32", "cmd.exe").lower()
    assert line.startswith(f'"{shell}" /d ')


def test_other_programs_get_a_list():
    assert run_program.start_line(sys.executable, ["python", "a b"]) == (
        sys.executable, [sys.executable, "a b"])
    child = run_program.start(sys.executable, ["x", "-c", "print('hi')"],
                              stdout=subprocess.PIPE)
    assert child.communicate()[0].strip() == b"hi"
