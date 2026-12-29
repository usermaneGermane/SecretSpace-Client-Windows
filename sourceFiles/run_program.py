"""
Which file a command an AI agent asks for runs, settled before the user is
asked (mcp_server).

The user is shown that file's full path, and exactly that file is started.
A bare name (``git``) is looked up in the folders of PATH only: never in the
current folder, the folder the command runs in, or a PATH entry that means
"where I am now". Windows itself looks there first, so a ``git.bat`` in a
cloned project would run in place of git, with the secret. A path the command
spells out (``./deploy.sh``) is taken from the folder it runs in; the window
shows what it comes to.
"""

import hashlib
import os
import re
import subprocess

from local_door import Refused

#: What Windows starts by itself, in its own order. Other kinds of files
#: (.py, .ps1, .vbs) need a program to run them: that is the command then.
EXTENSIONS = (".com", ".exe", ".bat", ".cmd")
BATCH = (".bat", ".cmd")


def find(name: str, cwd: str, path=None, windows=None) -> str:
    """The full path of the program ``name`` for a command that runs in the
    folder ``cwd``. Refused when there is none."""
    windows = os.name == "nt" if windows is None else windows
    if "/" in name or windows and ("\\" in name or ":" in name):
        found = _spelled_out(name, cwd, windows)
    else:
        found = _on_path(name, cwd, os.environ.get("PATH", "")
                         if path is None else path, windows)
    return found


def _names(name, windows):
    """The file names a program's name stands for."""
    if not windows:
        return [name]
    name = name.rstrip(". ")            # Windows drops these itself
    return ([name] if name.lower().endswith(EXTENSIONS) else []) + \
        [name + e for e in EXTENSIONS]


def _runs(path, windows):
    # Windows' own "app execution aliases" are links os.stat cannot follow.
    if windows:
        return os.path.lexists(path) and not os.path.isdir(path)
    return os.path.isfile(path) and os.access(path, os.X_OK)


def _spelled_out(name, cwd, windows):
    drive, rest = os.path.splitdrive(name)
    if windows and (":" in rest or drive.endswith(":")
                    and not rest.startswith(("\\", "/"))):
        # "C:git": the folder drive C is in just now. "x.exe:y": a stream.
        raise Refused(f"“{name}” is not a full path. Give the program's name "
                      "or its full path.")
    whole = os.path.abspath(os.path.join(cwd, name))
    folder, last = os.path.split(whole)
    for each in _names(last, windows):
        if last and _runs(os.path.join(folder, each), windows):
            return os.path.join(folder, each)
    if windows and os.path.isfile(whole):
        raise Refused(f"It could not be started: {whole} is not a program. "
                      "Give the program that runs it, and it as an argument.")
    raise Refused(f"It could not be started: there is no program {whole}")


def _on_path(name, cwd, path, windows):
    here = {_same(cwd), _same(os.getcwd())}
    left_out = False
    for folder in path.split(os.pathsep):
        if windows:
            folder = folder.strip('"')
        # Empty, ".", "bin", "\bin", "C:bin": from where it is started.
        if not _absolute(folder, windows):
            continue
        for each in _names(name, windows):
            whole = os.path.normpath(os.path.join(folder, each))
            if not _runs(whole, windows):
                continue
            if _same(folder) in here and not _systems_own(folder, windows):
                left_out = True
                continue
            return whole
    raise Refused(f"It could not be started: there is no program “{name}” on "
                  "PATH" + (" but in the folder it would run in, which is not "
                            "looked in. If you mean that one, give its full "
                            "path." if left_out else "."))


def _absolute(folder, windows):
    drive, rest = os.path.splitdrive(folder)
    if windows:
        return bool(drive) and rest.startswith(("\\", "/"))
    return folder.startswith("/")


def _same(folder):
    return os.path.normcase(os.path.realpath(folder))


def _systems_own(folder, windows):
    """A folder of the system's programs, where the user's files are not: some
    AI tools start in C:\\Windows\\System32."""
    if not windows:
        return not os.access(folder, os.W_OK)
    root = _same(_windows_folder())
    return _same(folder) == root or _same(folder).startswith(root + os.sep)


def _windows_folder():
    import ctypes
    room = ctypes.create_unicode_buffer(300)
    ctypes.windll.kernel32.GetSystemWindowsDirectoryW(room, len(room))
    return room.value


def mark(path: str):
    """What tells the file at ``path`` from any other: the one the user
    allowed must be the one that runs."""
    try:
        at = os.stat(path)
    except OSError:
        try:
            at = os.lstat(path)
        except OSError as e:
            raise Refused(f"It could not be started: {e}") from None
    digest = None
    try:
        with open(path, "rb") as f:
            # (hashlib.file_digest needs Python 3.11; Ubuntu 22.04 has 3.10.)
            summed = hashlib.sha256()
            while part := f.read(1 << 20):
                summed.update(part)
            digest = summed.hexdigest()
    except OSError:
        pass                            # may be run but not read
    return at.st_dev, at.st_ino, at.st_size, at.st_mtime_ns, digest


def start_line(program: str, command: list):
    """(what Popen starts, the arguments): exactly the file ``program``."""
    if os.name == "nt" and program.lower().endswith(BATCH):
        shell = os.path.join(_windows_folder(), "System32", "cmd.exe")
        return shell, batch_line(shell, program, command[1:])
    return program, [program, *command[1:]]


def check(program: str, command: list) -> None:
    """Refused if ``command`` cannot be given to ``program`` safely; asked
    before the user is."""
    if program.lower().endswith(BATCH):
        batch_line("cmd.exe", program, command[1:])


def batch_line(shell: str, program: str, arguments: list) -> str:
    """
    The command line that runs a batch file with these arguments.

    Windows runs one through cmd.exe, which reads the line again by its own
    rules: an argument like ``"&calc`` would end the command and start
    another. In quotes only a few characters keep a meaning, there or in the
    batch file when it passes them on; an argument with one of those is
    refused, not escaped: no escaping holds in both places.
    """
    words = []
    for word in (program, *arguments):
        bad = re.search(r'["%!^&|<>\x00-\x1f]', word)
        if bad and not (word is program and bad[0] in "&^!"):
            what = f"“{bad[0]}”" if bad[0].isprintable() else "a line break"
            raise Refused(
                f"{os.path.basename(program)} is a batch file, and Windows "
                f"does not pass {what} on to one safely. Run the program it "
                "starts instead, without that batch file.")
        if word is program or not re.fullmatch(r"[\w./\\:@+-]+", word):
            # A \ before the closing quote is doubled, for the program the
            # batch file hands the argument to.
            word = '"' + word + "\\" * (len(word) - len(word.rstrip("\\"))) \
                + '"'
        words.append(word)
    # /d: no AutoRun commands; /v:off: "!" means nothing; /s /c: the outer
    # quotes are taken off, all others stay.
    return f'"{shell}" /d /e:on /v:off /s /c "{" ".join(words)}"'


def surroundings(env: dict) -> dict:
    """``env`` for the command. On Windows cmd.exe, also inside a batch file
    such as npm.cmd, then does not look for programs in the current folder."""
    if os.name == "nt":
        env = {k: v for k, v in env.items()
               if k.upper() != "NODEFAULTCURRENTDIRECTORYINEXEPATH"}
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def start(program: str, command: list, **options):
    """Popen for exactly ``program``."""
    executable, arguments = start_line(program, command)
    return subprocess.Popen(arguments, executable=executable, **options)
