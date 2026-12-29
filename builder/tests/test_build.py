"""The builder's decisions, with a fake command runner: no process starts."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import build                                                   # noqa: E402

PROJECT = build.project_dir()          # the real repo: its files all exist
PY_OUT = "3.13.5\nC:\\Python313\\python.exe"


class FakeRunner:
    """Answers commands from a table of (substring -> Result); records calls."""

    def __init__(self, answers=None, default=build.Result(0, "")):
        self.answers = answers or {}
        self.default = default
        self.calls = []

    def __call__(self, cmd, cwd=None, env=None, on_line=None):
        self.calls.append((cmd, env))
        text = " ".join(cmd)
        for needle, result in self.answers.items():
            if needle in text:
                return result
        return self.default


def healthy(**overrides):
    answers = {"import sys; print(sys.version": build.Result(0, PY_OUT)}
    answers.update(overrides)
    return FakeRunner(answers)


def checks_by_name(checks):
    return {c.name: c for c in checks}


def has_iscc():
    return r"C:\Inno\ISCC.exe"


# --- finding Python --------------------------------------------------------
def test_prefers_the_py_launcher():
    py = build.find_python(healthy())
    assert py.cmd == ["py", "-3"] and py.version == "3.13.5"


def test_skips_a_broken_candidate():
    """e.g. no py launcher, or the Microsoft Store placeholder (exit 9009)."""
    runner = FakeRunner({"py -3 -c": build.Result(9009, "Python was not found"),
                         "python -c": build.Result(0, PY_OUT)})
    assert build.find_python(runner).cmd == ["python"]


def test_no_python_at_all():
    assert build.find_python(FakeRunner(default=build.Result(127, ""))) is None


def python_folder(base, name):
    exe = base / name / "python.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    return str(exe)


def test_a_python_installed_a_moment_ago_is_found_without_the_path(tmp_path):
    """Seen on a clean Windows (SEC-37): winget installed Python, and the
    builder still said "not found": no "py", and its own PATH was the old one."""
    base = tmp_path / "Programs" / "Python"
    python_folder(base, "Python39")
    newest = python_folder(base, "Python313")
    python_folder(base, "Python312")
    python_folder(base, "Launcher")
    runner = FakeRunner({newest: build.Result(0, f"3.13.17\n{newest}")},
                        default=build.Result(127, ""))
    py = build.find_python(runner, environ={"LOCALAPPDATA": str(tmp_path)})
    assert py.cmd == [newest] and py.version == "3.13.17"
    assert [os.path.basename(os.path.dirname(e)) for e in
            build.installed_pythons({"LOCALAPPDATA": str(tmp_path)})] == [
                "Python313", "Python312", "Python39"]
    assert build.installed_pythons({}) == []


def test_install_missing_goes_on_until_everything_is_there(monkeypatch, capsys):
    """Python first, then what only a Python can say is missing; one that
    fails is not tried for ever."""
    installed, built = [], []

    def checks(project):
        have = "py" in installed
        return [build.Check("Python 3", have, "", None if have else "winget-python"),
                build.Check("Nuitka", "nuitka" in installed, "",
                            "pip" if have else None, ["nuitka"])]

    def run(cmd, on_line=None):
        installed.append(next((w for w in ("nuitka", "build") if
                               f"requirements-{w}.txt" in cmd[-1]), "py"))
        return build.Result(0)
    monkeypatch.setattr(build, "check_all", checks)
    monkeypatch.setattr(build, "find_python", lambda: build.Python(
        ["py"], "3.13.17", "x") if "py" in installed else None)
    monkeypatch.setattr(build, "run", run)
    monkeypatch.setattr(build, "build", lambda *a: built.append(a) or True)
    assert build.main(["--install-missing"]) == 0
    assert installed == ["py", "build", "nuitka"] and len(built) == 1

    installed.clear()
    monkeypatch.setattr(build, "run",
                        lambda cmd, on_line=None: build.Result(1))
    assert build.main(["--install-missing"]) == 1
    assert "Run again" not in capsys.readouterr().out


def test_the_python_the_workflow_names_is_the_only_one_tried():
    exe = r"C:\hostedtoolcache\Python\3.13.5\x64\python.exe"
    runner = healthy()
    py = build.find_python(runner, environ={build.PYTHON_ENV: exe})
    assert py.cmd == [exe]
    assert [cmd[0] for cmd, _ in runner.calls] == [exe]


def test_a_named_python_that_fails_is_not_replaced_by_another():
    # Building with a different Python than the one asked for would be a
    # silent surprise; finding none makes the checklist say so instead.
    runner = FakeRunner({"broken.exe": build.Result(1, "no"),
                         "-c": build.Result(0, PY_OUT)})
    assert build.find_python(runner, environ={build.PYTHON_ENV: "broken.exe"}) is None


# --- the checklist ---------------------------------------------------------
def test_everything_present_means_ready():
    checks = build.check_all(PROJECT, healthy(), find_iscc=has_iscc)
    assert build.can_build(checks), [(c.name, c.detail) for c in checks]
    assert build.fix_commands(checks, PROJECT) == []


def test_missing_libraries_are_installed_from_the_lock():
    runner = healthy(**{"import customtkinter": build.Result(1, ""),
                        "import PIL": build.Result(1, "")})
    checks = build.check_all(PROJECT, runner, find_iscc=has_iscc)
    libs = checks_by_name(checks)["SecretSpace's libraries"]
    assert not libs.ok and libs.fix == "pip"
    assert libs.detail == "missing: customtkinter, Pillow"
    [(label, cmd)] = build.fix_commands(checks, PROJECT,
                                        build.find_python(runner))
    assert cmd[-2:] == ["-r", os.path.join(PROJECT, "requirements-build.txt")]


def test_missing_nuitka_is_its_own_install():
    runner = healthy(**{"import nuitka": build.Result(1, "")})
    checks = build.check_all(PROJECT, runner, find_iscc=has_iscc)
    [(_, first), (label, cmd)] = build.fix_commands(
        checks, PROJECT, build.find_python(runner))
    # What builds it comes first, from the lock: pip would fetch that
    # without looking at a hash.
    assert first[-1] == os.path.join(PROJECT, "requirements-build.txt")
    assert label == "Install Nuitka" and cmd[-3:] == [
        "--no-build-isolation", "-r",
        os.path.join(PROJECT, "requirements-nuitka.txt")]


def test_both_missing_installs_each_file_once():
    runner = healthy(**{"import nuitka": build.Result(1, ""),
                        "import PIL": build.Result(1, "")})
    checks = build.check_all(PROJECT, runner, find_iscc=has_iscc)
    cmds = build.fix_commands(checks, PROJECT, build.find_python(runner))
    assert [os.path.basename(cmd[-1]) for _, cmd in cmds] == \
        ["requirements-build.txt", "requirements-nuitka.txt"]


def test_pyinstaller_is_no_longer_needed_for_the_app():
    names = [c.name for c in build.check_all(PROJECT, healthy(), find_iscc=has_iscc)]
    assert "PyInstaller" not in names and "Nuitka" in names


def test_without_python_the_rest_waits_and_winget_is_offered():
    runner = FakeRunner(default=build.Result(127, ""))
    checks = build.check_all(PROJECT, runner, find_iscc=has_iscc)
    by = checks_by_name(checks)
    assert by["Python 3"].fix == "winget-python"
    assert by["Nuitka"].detail == "needs Python first"
    [(label, cmd)] = build.fix_commands(checks, PROJECT, None)
    assert cmd[0] == "winget" and cmd[-1] == build.WINGET_PYTHON
    assert "--scope" in cmd and cmd[cmd.index("--scope") + 1] == "user"
    assert not build.can_build(checks)


def test_missing_inno_setup_offers_winget():
    checks = build.check_all(PROJECT, healthy(), find_iscc=lambda: None)
    [(label, cmd)] = build.fix_commands(checks, PROJECT,
                                        build.find_python(healthy()))
    assert cmd[-1] == build.WINGET_INNO


def test_missing_tkinter_is_a_manual_step():
    runner = healthy(**{"import tkinter": build.Result(1, "")})
    checks = build.check_all(PROJECT, runner, find_iscc=has_iscc)
    assert checks_by_name(checks)["tkinter"].fix == "manual"
    assert any("tcl/tk" in s for s in build.manual_steps(checks))
    assert build.fix_commands(checks, PROJECT, build.find_python(runner)) == []


def test_a_broken_source_file_blocks_the_build():
    runner = healthy(**{"import gui": build.Result(
        1, "Traceback...\nModuleNotFoundError: No module named 'sync'")})
    checks = build.check_all(PROJECT, runner, find_iscc=has_iscc)
    imp = checks_by_name(checks)["The app imports cleanly"]
    assert not imp.ok and "No module named 'sync'" in imp.detail


def test_an_incomplete_folder_is_reported(tmp_path):
    (tmp_path / "sourceFiles").mkdir()
    (tmp_path / "sourceFiles" / "gui.py").write_text("")
    checks = build.check_all(str(tmp_path), healthy(), find_iscc=has_iscc)
    files = checks_by_name(checks)["SecretSpace source files"]
    assert not files.ok and "Copy the whole project folder" in files.detail


# --- versions and paths ----------------------------------------------------
def test_version_is_read_from_version_py():
    import re
    assert re.fullmatch(r"\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?",
                        build.app_version(PROJECT))


@pytest.mark.parametrize("text, numbers", [
    ("2.11.0", "2.11.0.0"), ("3.0.0-alpha.1", "3.0.0.1"), ("3.0.0", "3.0.0.0")])
def test_file_version(text, numbers):
    assert build.file_version(text) == numbers


def test_file_version_refuses_junk():
    with pytest.raises(ValueError):
        build.file_version("3.0.0-dev")


def test_file_version_agrees_with_the_app():
    import sys
    sys.path.insert(0, os.path.join(PROJECT, "sourceFiles"))
    import version
    assert build.file_version(version.__version__) == ".".join(
        str(n) for n in version.file_version())


def test_iscc_found_in_the_per_user_location(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\x\AppData\Local")
    found = build.find_iscc(exists=lambda p: "AppData" in p)
    assert found == r"C:\Users\x\AppData\Local\Programs\Inno Setup 6\ISCC.exe"


# --- the build -------------------------------------------------------------
@pytest.fixture
def project(tmp_path):
    (tmp_path / "sourceFiles").mkdir()
    (tmp_path / "sourceFiles" / "version.py").write_text(
        '__version__ = "9.8.7"\n')
    (tmp_path / "SecretSpace.exe").write_text("last time's build")
    return str(tmp_path)


def test_build_runs_the_steps_in_order(project):
    runner = FakeRunner()
    py = build.Python(["py", "-3"], "3.13.5", "python.exe")
    assert build.build(project, py, r"C:\Inno\ISCC.exe", log=lambda s: None,
                       runner=runner, exists=lambda p: True)
    cmds = [" ".join(c) for c, _ in runner.calls]
    assert " -m nuitka --standalone " in cmds[0] and cmds[0].endswith("gui.py")
    assert " -m nuitka --standalone " in cmds[1] and cmds[1].endswith("cli.py")
    assert "/DAppVersion=9.8.7" in cmds[2] and "SecretSpace.iss" in cmds[2]
    assert "/DFileVersion=9.8.7.0" in cmds[2]
    assert len(cmds) == 3


def test_the_portable_exe_is_no_longer_built(project):
    runner = FakeRunner()
    build.build(project, build.Python(["py"], "3", "p"), "iscc",
                log=lambda s: None, runner=runner, exists=lambda p: True)
    cmds = [" ".join(c) for c, _ in runner.calls]
    assert not any(c.endswith("SecretSpace.spec") for c in cmds)
    assert not any("--distpath " + project + " " in c for c in cmds)


def test_only_the_app_is_built():
    """The server has its own repository and its own build."""
    steps = build.build_steps("P", build.Python(["py"], "3", "p"), "iscc", "1.0.0")
    products = [os.path.basename(product) for _, _, product in steps]
    assert products == ["SecretSpace.exe", "secretspace-cli.exe",
                        "SecretSpace-Client-Installer.exe"]


def test_nuitka_builds_the_folder_the_installer_packs():
    py = build.Python(["py", "-3"], "3.13.5", "python.exe")
    cmd = build.nuitka_command("P", py, "4.3.0-rc.2")
    opts = dict(a.split("=", 1) for a in cmd if a.startswith("--") and "=" in a)
    assert cmd[:2] == ["py", "-3"] and "--standalone" in cmd
    assert "--onefile" not in cmd
    assert opts["--output-dir"] == os.path.join("P", "build", "installer")
    product = build.build_steps("P", py, "iscc", "4.3.0")[0][2]
    assert product == os.path.join("P", "build", "installer", "SecretSpace.dist",
                                   "SecretSpace.exe")
    assert opts["--output-folder-name"] + ".dist" == build.DIST
    assert opts["--output-filename"] == "SecretSpace.exe"
    assert opts["--windows-console-mode"] == "disable"
    assert opts["--file-version"] == opts["--product-version"] == "4.3.0.2"
    assert "--assume-yes-for-downloads" in cmd
    # Every asset the app looks up beside itself, under its own name.
    src = os.path.join("P", "sourceFiles")
    for name in build.ASSETS:
        assert f"--include-data-files={os.path.join(src, name)}={name}" in cmd
    # The installer packs exactly what Nuitka writes.
    with open(os.path.join(os.path.dirname(build.__file__), "..", "installer",
                           "SecretSpace.iss"), encoding="utf-8") as f:
        assert r'Source: "..\build\installer\SecretSpace.dist\*"' in f.read()


def test_the_command_line_has_a_console_and_no_tk():
    py = build.Python(["py", "-3"], "3.13.5", "python.exe")
    cmd = build.cli_command("P", py, "4.9.0")
    opts = dict(a.split("=", 1) for a in cmd if a.startswith("--") and "=" in a)
    assert opts["--windows-console-mode"] == "force"
    assert "tkinter" in opts["--nofollow-import-to"]
    assert "--enable-plugin=tk-inter" not in cmd and "--onefile" not in cmd
    assert opts["--file-version"] == "4.9.0.0"
    assert opts["--output-folder-name"] + ".dist" == build.CLI_DIST
    product = build.build_steps("P", py, "iscc", "4.9.0")[1][2]
    assert product == os.path.join("P", "build", "installer", build.CLI_DIST,
                                   opts["--output-filename"])
    with open(os.path.join(os.path.dirname(build.__file__), "..", "installer",
                           "SecretSpace.iss"), encoding="utf-8") as f:
        script = f.read()
    # ... and the app looks for its data above a folder of exactly this name.
    assert r'Source: "..\build\installer\SecretSpace-CLI.dist\*"; ' \
        r'DestDir: "{app}\cli"' in script


def test_the_public_suffix_list_is_built_in():
    """Without it a login of one site under github.io or co.uk could not be
    told from its neighbour's (site_match); its MPL notice goes with it."""
    name = "public_suffix_list.dat"
    py = build.Python(["py", "-3"], "3.13.5", "python.exe")
    path = os.path.join("P", "sourceFiles", name)
    assert f"--include-data-files={path}={name}" in \
        build.nuitka_command("P", py, "4.3.0")
    assert os.path.join("sourceFiles", name) in build.REQUIRED_FILES
    with open(os.path.join(PROJECT, "sourceFiles", name),
              encoding="utf-8") as f:
        assert "Mozilla Public" in f.readline()
    with open(os.path.join(PROJECT, "installer", "licence-notice.txt"),
              encoding="utf-8") as f:
        assert name in f.read()
    with open(os.path.join(PROJECT, ".github", "workflows", "build.yml"),
              encoding="utf-8") as f:
        assert f"'{name}'" in f.read()          # looked for once installed


def test_every_asset_exists():
    for name in build.ASSETS:
        assert os.path.isfile(os.path.join(PROJECT, "sourceFiles", name)), name


def test_old_outputs_are_removed_before_building(project):
    build.build(project, build.Python(["py"], "3", "p"), "iscc",
                log=lambda s: None, runner=FakeRunner(),
                exists=lambda p: True)
    # A portable exe left by 2.2 or earlier must not pass for a new build.
    assert not os.path.exists(os.path.join(project, "SecretSpace.exe"))


def test_an_old_installer_is_removed_too(project):
    old = os.path.join(project, "SecretSpace-Client-Installer.exe")
    with open(old, "w") as f:
        f.write("last time's build")
    build.remove_previous(project)
    assert not os.path.exists(old)


def test_build_stops_at_the_first_failure(project):
    runner = FakeRunner({"-m nuitka": build.Result(1, "boom")})
    lines = []
    ok = build.build(project, build.Python(["py"], "3", "p"), "iscc",
                     log=lines.append, runner=runner, exists=lambda p: True)
    assert not ok
    assert not any("iscc" in c for c, _ in runner.calls)
    assert any(line.startswith("FAILED") for line in lines)


def test_a_missing_product_counts_as_failure(project):
    """Exit code 0 is not enough: a build can 'succeed' and write nothing."""
    ok = build.build(project, build.Python(["py"], "3", "p"), "iscc",
                     log=lambda s: None, runner=FakeRunner(),
                     exists=lambda p: False)
    assert not ok



# --- the app's icon -------------------------------------------------------
def test_the_icon_has_every_size_windows_asks_for():
    """16-64 for the title bar, taskbar and Start at 100-200 % scaling; a
    missing one is scaled from another and looks soft (20, 24 and 40 were
    missing until 4.4.0). installer/make_icon.py writes it."""
    Image = pytest.importorskip("PIL.Image")
    sys.path.insert(0, os.path.join(PROJECT, "installer"))
    import make_icon
    with Image.open(os.path.join(PROJECT, "sourceFiles", "SecretSpace-logo.ico")) as ico:
        assert sorted(ico.info["sizes"]) == [(s, s) for s in make_icon.SIZES]
    assert {16, 20, 24, 32, 40, 48, 256} <= set(make_icon.SIZES)


# --- the terminal survives winget's progress characters --------------------
def test_a_console_in_an_old_code_page_does_not_stop_the_builder():
    """winget's spinner and bar, printed to cp1252, stopped the builder with
    UnicodeEncodeError; safe_console() prints them as "?" instead."""
    import subprocess
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = ("import sys; sys.path.insert(0, %r); import build; "
            "build.safe_console(); print('\\u2588\\u2592 \\u280b installing')" % here)
    env = dict(os.environ, PYTHONIOENCODING="cp1252")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, env=env)
    assert done.returncode == 0, done.stderr.decode(errors="replace")
    assert b"installing" in done.stdout
    # Without it, the same print is what stopped the builder.
    bare = subprocess.run([sys.executable, "-c", code.replace("build.safe_console(); ", "")],
                          capture_output=True, env=env)
    assert bare.returncode != 0 and b"UnicodeEncodeError" in bare.stderr


# --- stopping a build ------------------------------------------------------
@pytest.fixture
def fresh_stop():
    build._current, build._stopped = None, False
    yield
    build._current, build._stopped = None, False


def test_stop_ends_the_command_and_what_it_started(fresh_stop):
    """A real process tree: killing only the parent leaves the child, which
    holds the output pipe open, so run() would not return."""
    import threading
    child = "import time; time.sleep(60)"
    parent = ("import subprocess, sys; p = subprocess.Popen([sys.executable, "
              f"'-c', {child!r}]); print('child', p.pid, flush=True); p.wait()")
    started, results = threading.Event(), []
    t = threading.Thread(daemon=True, target=lambda: results.append(build.run(
        [sys.executable, "-c", parent], on_line=lambda line: started.set())))
    t.start()
    assert started.wait(20)
    build.stop()
    t.join(20)
    assert not t.is_alive(), "something it started is still running"
    assert results[0].code != 0


def test_nothing_starts_after_stop(fresh_stop):
    # Between two build steps no process runs; the next must not start.
    build.stop()
    assert build.run([sys.executable, "-c", "print('ran')"]) == \
        build.Result(1, "stopped")


# --- the wrong folder ------------------------------------------------------
def test_outside_a_source_folder_the_checklist_says_so(tmp_path):
    c = checks_by_name(build.check_all(str(tmp_path), healthy()))[
        "SecretSpace source files"]
    assert not c.ok and c.fix == "manual"
    assert "not the SecretSpace source folder" in c.detail
    assert "gui.py" not in c.detail             # no wall of file names


# --- closing the window ----------------------------------------------------
class _Root:
    destroyed = False

    def destroy(self):
        self.destroyed = True


@pytest.mark.parametrize("building, answer, stops, closes", [
    (True, True, True, True),
    (True, False, False, False),
    (False, None, False, True),        # idle or installing: no question
])
def test_closing_the_window(monkeypatch, building, answer, stops, closes):
    pytest.importorskip("customtkinter")
    import builder_gui
    app = builder_gui.BuilderApp.__new__(builder_gui.BuilderApp)
    app.root, app.building = _Root(), building
    calls = []

    def ask(*a, **k):
        assert answer is not None, "asked without a build running"
        return answer

    monkeypatch.setattr(builder_gui.messagebox, "askyesno", ask)
    monkeypatch.setattr(build, "stop", lambda: calls.append(1))
    app.close()
    assert bool(calls) is stops and app.root.destroyed is closes
