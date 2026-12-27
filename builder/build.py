"""
Build SecretSpace-Client-Installer.exe from the source, after checking every
prerequisite. This replaces build.bat. The sync server is built from its own
repository (SecretSpace-Server-Windows).

Two ways to run it:

    SecretSpace-Builder.exe        double-click; a window walks through it
    py builder\\build.py       the same steps in a terminal

SecretSpace-Builder.exe is this module frozen with builder_gui.py. It does not
compile anything itself -- a frozen exe cannot run Nuitka on the source
-- it drives a real Python installed on the PC, the way build.bat did.
The app is compiled by Nuitka (4.2.0 and earlier: PyInstaller); the
builder's own exe is still made with PyInstaller (--builder). Everything here is plain functions over an injectable command runner,
so the tests can check every decision without starting a single process.
"""

import os
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field

#: Hide the console window a subprocess would otherwise flash up when the
#: builder runs windowed.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

#: Python packages the app needs at build time, as (import name, pip name).
APP_PACKAGES = (("cryptography", "cryptography"), ("pyperclip", "pyperclip"),
                ("customtkinter", "customtkinter"), ("PIL", "Pillow"))

#: Files the build reads. If one is missing, the folder is incomplete.
REQUIRED_FILES = (
    "requirements-build.txt",
    "requirements-nuitka.txt",
    os.path.join("sourceFiles", "gui.py"),
    os.path.join("sourceFiles", "version.py"),
    os.path.join("sourceFiles", "SecretSpace-logo.png"),
    os.path.join("sourceFiles", "SecretSpace-logo.ico"),
    os.path.join("sourceFiles", "Manrope-Regular.ttf"),
    os.path.join("sourceFiles", "Manrope-Bold.ttf"),
    os.path.join("sourceFiles", "Manrope-SemiBold.ttf"),
    os.path.join("sourceFiles", "Manrope-OFL.txt"),
    os.path.join("sourceFiles", "public_suffix_list.dat"),
    os.path.join("installer", "SecretSpace.iss"),
    os.path.join("installer", "installed"),
    os.path.join("installer", "licence-notice.txt"),
    os.path.join("installer", "browser",
                 "io.github.usermanegermane.secretspace.json"),
    os.path.join("installer", "browser",
                 "io.github.usermanegermane.secretspace.firefox.json"),
    "LICENSE",
) + tuple(os.path.join("installer", f"wizard-{kind}-{percent}.bmp")
          for kind in ("large", "small") for percent in (100, 150, 200))

#: winget packages for what pip cannot install.
WINGET_PYTHON = "Python.Python.3.13"
WINGET_INNO = "JRSoftware.InnoSetup"


# ---------------------------------------------------------------------------
# Running commands
# ---------------------------------------------------------------------------
@dataclass
class Result:
    code: int
    output: str = ""


#: The process run() is waiting for, and whether stop() was called. The
#: window closes on one thread while the build runs on another.
_lock = threading.Lock()
_current = None
_stopped = False


def stop() -> None:
    """
    End the running command and everything it started, and start no other.
    Nuitka works through child processes (Python, zig); without this they
    outlived a closed builder and kept their files in build\\ open.
    """
    global _stopped
    with _lock:
        _stopped = True
        proc = _current
        if proc is None or proc.poll() is not None:
            return
        try:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           creationflags=_NO_WINDOW, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            proc.kill()


def run(cmd, cwd=None, env=None, on_line=None) -> Result:
    """
    Run ``cmd`` and return its exit code and combined output. With
    ``on_line``, each output line is passed on as it arrives, so a long
    Nuitka run shows progress instead of looking frozen.
    """
    global _current
    with _lock:                    # stop() comes wholly before or after this
        if _stopped:
            return Result(1, "stopped")
        try:
            proc = subprocess.Popen(
                cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
                creationflags=_NO_WINDOW)
        except OSError as e:                   # e.g. "py" is not installed
            return Result(127, str(e))
        _current = proc
    lines = []
    for line in proc.stdout:
        line = line.rstrip("\r\n")
        lines.append(line)
        if on_line:
            on_line(line)
    return Result(proc.wait(), "\n".join(lines))


# ---------------------------------------------------------------------------
# Where things are
# ---------------------------------------------------------------------------
def project_dir() -> str:
    """
    The SecretSpace folder: the one holding SecretSpace-Builder.exe when frozen,
    else the parent of builder/ where this file lives.
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def is_source_folder(project: str) -> bool:
    """Whether this looks like a SecretSpace folder at all, complete or not."""
    return any(os.path.isfile(os.path.join(project, "sourceFiles", name))
               for name in ("gui.py", "version.py"))


def missing_files(project: str) -> list:
    return [f for f in REQUIRED_FILES
            if not os.path.isfile(os.path.join(project, f))]


def app_version(project: str) -> str:
    """__version__ from version.py, read as text: no Python needed."""
    path = os.path.join(project, "sourceFiles", "version.py")
    with open(path, encoding="utf-8") as f:
        match = re.search(r'^__version__\s*=\s*"([^"]+)"', f.read(), re.M)
    if not match:
        raise ValueError(f"No __version__ in {path}")
    return match.group(1)


def file_version(version: str) -> str:
    """
    The four plain numbers Windows wants (Inno's VersionInfoVersion):
    '3.0.0-alpha.1' -> '3.0.0.1', '2.11.0' -> '2.11.0.0'. The same rule as
    version.file_version, which the exe's own version resource uses.
    """
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-(?:alpha|beta|rc)\.(\d+))?",
                     version)
    if not m:
        raise ValueError(f"Not a SecretSpace version: {version!r}")
    return ".".join(g or "0" for g in m.groups())


def iscc_candidates() -> list:
    """Where Inno Setup 6 installs its compiler, per-user first."""
    out = []
    for var in ("LOCALAPPDATA", "ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(var)
        if base:
            sub = "Programs" if var == "LOCALAPPDATA" else ""
            out.append(os.path.join(base, sub, "Inno Setup 6", "ISCC.exe"))
    return out


def find_iscc(exists=os.path.isfile):
    return next((p for p in iscc_candidates() if exists(p)), None)


# A Python that can build: any real CPython 3. The newest launcher-registered
# one is preferred; a bare "python" on PATH comes last because it is often a
# virtualenv or the Microsoft Store placeholder (which exits with an error,
# so it is rejected by the probe rather than by name).
PYTHON_CANDIDATES = (["py", "-3"], ["python"], ["python3"])

#: Set to a python.exe, only that one is used. The release workflow sets it,
#: so the build uses the Python it set up rather than the newest on the PC.
PYTHON_ENV = "SECRETSPACE_BUILD_PYTHON"

_PROBE = "import sys; print(sys.version.split()[0]); print(sys.executable)"


@dataclass
class Python:
    cmd: list
    version: str
    executable: str


def installed_pythons(environ=os.environ) -> list:
    """
    Every python.exe in the folders python.org's installer uses, newest
    first. A Python installed while the builder runs is not on its PATH (a
    program keeps the PATH it was started with), and winget's per-user
    install brings no "py": on a new PC only this finds the Python that
    "Install missing" has just installed.
    """
    found = []
    for base in (os.path.join(environ.get("LOCALAPPDATA") or "", "Programs",
                              "Python"), environ.get("ProgramFiles") or ""):
        if not os.path.isabs(base) or not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            m = re.fullmatch(r"Python3(\d+)", name)
            exe = os.path.join(base, name, "python.exe")
            if m and os.path.isfile(exe):
                found.append((int(m.group(1)), exe))
    return [exe for _, exe in sorted(found, key=lambda f: -f[0])]


def find_python(runner=run, environ=os.environ):
    chosen = environ.get(PYTHON_ENV)
    for cmd in ([chosen],) if chosen else (
            *PYTHON_CANDIDATES, *([exe] for exe in installed_pythons(environ))):
        res = runner(cmd + ["-c", _PROBE])
        lines = res.output.strip().splitlines()
        if res.code == 0 and len(lines) >= 2 and lines[0].startswith("3."):
            return Python(cmd, lines[0], lines[1])
    return None


# ---------------------------------------------------------------------------
# The checklist
# ---------------------------------------------------------------------------
@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    #: How to fix it: None (nothing to do), "pip", "winget-python",
    #: "winget-inno" or "manual" (detail says what to do).
    fix: str = None
    #: For "pip": the pip names to install.
    packages: list = field(default_factory=list)


def check_all(project: str, runner=run, find_iscc=find_iscc) -> list:
    """
    Every prerequisite, in the order the build needs them. Checks after a
    missing Python are reported as not checked rather than as failures:
    they cannot be known until Python is there.
    """
    checks = []
    gone = missing_files(project)
    checks.append(Check(
        "SecretSpace source files", not gone,
        "all present" if not gone else
        "this is not the SecretSpace source folder. Put the builder in it, "
        "beside README.md, or choose that folder in the builder's window."
        if not is_source_folder(project) else
        "missing: " + ", ".join(gone) + ". Copy the whole project folder.",
        None if not gone else "manual"))

    py = find_python(runner)
    if py is None:
        checks.append(Check("Python 3", False, "not found", "winget-python"))
        for name in ("tkinter", "SecretSpace's libraries", "Nuitka",
                     "The app imports cleanly"):
            checks.append(Check(name, False, "needs Python first"))
    else:
        checks.append(Check("Python 3", True,
                            f"{py.version}  ({py.executable})"))
        tk = runner(py.cmd + ["-c", "import tkinter"])
        checks.append(Check(
            "tkinter", tk.code == 0,
            "ok" if tk.code == 0 else
            "missing. It ships with Python, not pip: re-run the Python "
            "installer, choose Modify, and tick \"tcl/tk and IDLE\".",
            None if tk.code == 0 else "manual"))

        missing = [pip for mod, pip in APP_PACKAGES
                   if runner(py.cmd + ["-c", f"import {mod}"]).code != 0]
        checks.append(Check(
            "SecretSpace's libraries", not missing,
            "ok" if not missing else "missing: " + ", ".join(missing),
            None if not missing else "pip", missing))

        nuitka = runner(py.cmd + ["-c", "import nuitka"]).code == 0
        checks.append(Check("Nuitka", nuitka,
                            "ok (its first build downloads a C compiler)"
                            if nuitka else "missing",
                            None if nuitka else "pip",
                            [] if nuitka else ["nuitka"]))

        # A missing module is only found when the exe runs, so prove the app
        # imports first, while the error is still readable.
        if not gone and not missing:
            src = os.path.join(project, "sourceFiles")
            imp = runner(py.cmd + ["-c", "import sys; sys.path.insert(0, "
                                   f"{src!r}); import gui"])
            last = imp.output.strip().splitlines()[-1:] or [""]
            checks.append(Check(
                "The app imports cleanly", imp.code == 0,
                "ok" if imp.code == 0 else last[0],
                None if imp.code == 0 else "manual"))
        else:
            checks.append(Check("The app imports cleanly", False,
                                "needs the files and libraries first"))

    iscc = find_iscc()
    checks.append(Check("Inno Setup 6 (for the installer)", bool(iscc),
                        iscc or "not found", None if iscc else "winget-inno"))
    return checks


def can_build(checks) -> bool:
    return all(c.ok for c in checks)


def fix_commands(checks, project: str, py: "Python" = None) -> list:
    """The commands that would fix the failing checks, as (label, cmd)."""
    out = []
    winget = ["winget", "install", "--exact", "--scope", "user",
              "--accept-package-agreements", "--accept-source-agreements",
              "--disable-interactivity", "--id"]
    for c in checks:
        if c.ok or not c.fix:
            continue
        if c.fix == "winget-python":
            out.append(("Install Python 3.13", winget + [WINGET_PYTHON]))
        elif c.fix == "winget-inno":
            out.append(("Install Inno Setup 6", winget + [WINGET_INNO]))
        elif c.fix == "pip" and py is not None:
            # The locked versions, by hash, as the release is built with.
            pip = py.cmd + ["-m", "pip", "install"]
            libs = ("Install SecretSpace's libraries",
                    pip + ["-r", os.path.join(project,
                                              "requirements-build.txt")])
            if libs not in out:
                out.append(libs)
            if c.name == "Nuitka":          # after what builds it
                out.append(("Install Nuitka", pip + [
                    "--no-build-isolation", "-r",
                    os.path.join(project, "requirements-nuitka.txt")]))
    return out


def manual_steps(checks) -> list:
    return [f"{c.name}: {c.detail}" for c in checks
            if not c.ok and c.fix == "manual"]


# ---------------------------------------------------------------------------
# The build
# ---------------------------------------------------------------------------
def remove_previous(project: str) -> None:
    """Delete the old outputs first, so a failed build cannot look like a
    successful one because last time's files are still there."""
    import shutil
    for name in ("SecretSpace.exe", "SecretSpace-Client-Installer.exe"):
        path = os.path.join(project, name)
        if os.path.exists(path):
            os.remove(path)
    for name in ("SecretSpace", DIST, CLI_DIST):    # PyInstaller's, Nuitka's
        folder = os.path.join(project, "build", "installer", name)
        if os.path.isdir(folder):
            shutil.rmtree(folder)


#: The folder Nuitka writes: --output-folder-name plus ".dist" (Nuitka 4.3.5;
#: without the option it is gui.dist, after the main module).
DIST = "SecretSpace.dist"
#: The command line: a program of its own, installed into {app}\cli.
CLI_DIST = "SecretSpace-CLI.dist"
CLI_EXE = "secretspace-cli.exe"

#: The files the app reads beside itself (theme.asset_candidates, site_match).
ASSETS = ("SecretSpace-logo.png", "SecretSpace-logo.ico", "Manrope-Regular.ttf",
          "Manrope-Bold.ttf", "Manrope-SemiBold.ttf", "Manrope-OFL.txt",
          "public_suffix_list.dat")


def nuitka_command(project: str, py: "Python", version: str) -> list:
    """
    Compile the app into build/installer/SecretSpace.dist: SecretSpace.exe and
    everything it needs in one folder (standalone, not onefile - a onefile
    exe unpacks itself to %TEMP% on every start).

    --assume-yes-for-downloads: Nuitka fetches its C compiler (zig) on the
    first build instead of asking on a console nobody sees.
    """
    src = os.path.join(project, "sourceFiles")
    numbers = file_version(version)
    cmd = py.cmd + [
        "-m", "nuitka", "--standalone", "--assume-yes-for-downloads",
        "--enable-plugin=tk-inter",
        # customtkinter's themes and fonts come with Nuitka's own package
        # configuration; naming them again only makes duplicate warnings.
        # Loaded by PIL.ImageTk at run time, so not found by following imports.
        "--include-module=PIL._tkinter_finder",
        "--windows-console-mode=disable",
        "--windows-icon-from-ico=" + os.path.join(src, "SecretSpace-logo.ico"),
        "--output-filename=SecretSpace.exe",
        "--output-dir=" + os.path.join(project, "build", "installer"),
        "--output-folder-name=SecretSpace",
        "--remove-output",
        "--company-name=SecretSpace", "--product-name=SecretSpace",
        "--file-description=SecretSpace", "--copyright=GPL-3.0-only",
        "--file-version=" + numbers, "--product-version=" + numbers,
    ]
    cmd += [f"--include-data-files={os.path.join(src, name)}={name}"
            for name in ASSETS]
    return cmd + [os.path.join(src, "gui.py")]


def cli_command(project: str, py: "Python", version: str) -> list:
    """
    Compile the command line into build/installer/SecretSpace-CLI.dist. Apart
    from the app: one exe has either a console or none, and this one needs
    no Tk.
    """
    src = os.path.join(project, "sourceFiles")
    numbers = file_version(version)
    return py.cmd + [
        "-m", "nuitka", "--standalone", "--assume-yes-for-downloads",
        "--nofollow-import-to=tkinter,customtkinter,PIL",
        "--windows-console-mode=force",
        "--windows-icon-from-ico=" + os.path.join(src, "SecretSpace-logo.ico"),
        "--output-filename=" + CLI_EXE,
        "--output-dir=" + os.path.join(project, "build", "installer"),
        "--output-folder-name=SecretSpace-CLI",
        "--remove-output",
        "--company-name=SecretSpace", "--product-name=SecretSpace",
        "--file-description=SecretSpace command line",
        "--copyright=GPL-3.0-only",
        "--file-version=" + numbers, "--product-version=" + numbers,
        os.path.join(src, "cli.py"),
    ]


def build_steps(project: str, py: "Python", iscc: str, version: str) -> list:
    """The commands, as (label, cmd, the file it must produce): the app's
    folder build, the command line's, then the installer of both."""
    return [
        ("Building the app (Nuitka: several minutes; the first build takes "
         "longer and may print nothing for a while)",
         nuitka_command(project, py, version),
         os.path.join(project, "build", "installer", DIST, "SecretSpace.exe")),
        ("Building the command line (Nuitka)",
         cli_command(project, py, version),
         os.path.join(project, "build", "installer", CLI_DIST, CLI_EXE)),
        ("Packing SecretSpace-Client-Installer.exe",
         [iscc, "/Q", f"/DAppVersion={version}",
          f"/DFileVersion={file_version(version)}",
          os.path.join(project, "installer", "SecretSpace.iss")],
         os.path.join(project, "SecretSpace-Client-Installer.exe")),
    ]


def build(project: str, py: "Python", iscc: str, log=print, runner=run,
          exists=os.path.isfile) -> bool:
    """Run the build, logging as it goes. True when every output exists."""
    version = app_version(project)
    log(f"SecretSpace {version}")
    remove_previous(project)
    for label, cmd, product in build_steps(project, py, iscc, version):
        log("")
        log(label + "...")
        res = runner(cmd, cwd=project, on_line=log)
        if res.code != 0 or not exists(product):
            log("")
            log(f"FAILED: {label} (exit code {res.code}). "
                "The messages above give the reason.")
            return False
    log("")
    log(f"DONE. Version {version}: SecretSpace-Client-Installer.exe")
    return True


def build_builder(project: str, py: "Python", log=print, runner=run) -> bool:
    """Freeze this module and builder_gui.py into SecretSpace-Builder.exe
    (with PyInstaller: pip install pyinstaller first)."""
    product = os.path.join(project, "SecretSpace-Builder.exe")
    if os.path.exists(product):
        os.remove(product)
    res = runner(py.cmd + ["-m", "PyInstaller", "--noconfirm",
                           "--distpath", project,
                           "--workpath", os.path.join(project, "build"),
                           os.path.join(project, "builder",
                                        "SecretSpace-Builder.spec")],
                 cwd=project, on_line=log)
    ok = res.code == 0 and os.path.isfile(product)
    log("DONE: SecretSpace-Builder.exe" if ok else
        f"FAILED to build SecretSpace-Builder.exe (exit code {res.code})")
    return ok


# ---------------------------------------------------------------------------
# Terminal use:  py builder\build.py [--install-missing] [--builder]
#   --install-missing  install what is missing, then build
#   --builder          build SecretSpace-Builder.exe instead of the app
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    project = project_dir()
    if "--builder" in argv:
        py = find_python()
        if py is None:
            print("Python 3 was not found.")
            return 1
        return 0 if build_builder(project, py) else 1
    tried = set()
    while True:
        checks = check_all(project)
        for c in checks:
            print(f"  [{'x' if c.ok else ' '}] {c.name}: {c.detail}")
        fixes = fix_commands(checks, project, find_python())
        # Each once: a new Python only then shows which libraries it lacks.
        new = [f for f in fixes if f[0] not in tried]
        if "--install-missing" not in argv or not new:
            break
        for label, cmd in new:
            tried.add(label)
            print(f"\n{label}...")
            run(cmd, on_line=print)
    if not can_build(checks):
        print("\nNot everything the build needs is here.")
        for label, cmd in fixes:
            print(f"  {label}:  {subprocess.list2cmdline(cmd)}")
        for step in manual_steps(checks):
            print(f"  {step}")
        if fixes and not tried:
            print("\nRun again with --install-missing to install them.")
        return 1
    return 0 if build(project, find_python(), find_iscc()) else 1


def safe_console():
    """
    Print what the console cannot show as "?" instead of stopping. winget
    draws its progress with block and Braille characters; printed to a
    console or file in an older code page (cp1252, cp437 ...), they raised
    UnicodeEncodeError and the builder stopped in the middle of installing
    Inno Setup (found on a clean CI runner, 18 Nov).
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


if __name__ == "__main__":
    safe_console()
    sys.exit(main())
