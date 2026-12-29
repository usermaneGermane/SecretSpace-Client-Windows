"""The program folder is the installing user's alone (SEC-86). Setup cannot
be run in a test: this takes the very icacls commands out of the script, in
its order, and runs them on a folder every user of the PC may change."""

import os
import re
import subprocess
import sys

import pytest

import test_release_workflow as repo

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows")
SYSTEM = os.path.join(os.environ.get("SystemRoot", ""), "System32")
SCRIPT = repo.read("installer", "SecretSpace.iss")
EVERYONE, SIGNED_IN = "*S-1-1-0", "*S-1-5-11"
ADMINS_AND_SYSTEM = {"BA", "SY"}


def user_sid():
    """As the script's UserSid."""
    assert "'/user /fo csv /nh'" in SCRIPT and "'{sys}\\whoami.exe'" in SCRIPT
    line = subprocess.run([os.path.join(SYSTEM, "whoami.exe"), "/user", "/fo",
                           "csv", "/nh"], capture_output=True, text=True,
                          check=True).stdout.splitlines()[0]
    return line[line.index('","S-1-') + 3:].split('"')[0]


def icacls(name, *params):
    done = subprocess.run([os.path.join(SYSTEM, "icacls.exe"), name, *params],
                          capture_output=True)
    assert done.returncode == 0, (name, params)


def rights(path):
    """{who: rights} of a file or folder, and whether it is cut off from the
    folder above."""
    import ctypes
    advapi = ctypes.WinDLL("advapi32")
    size = ctypes.c_ulong()
    advapi.GetFileSecurityW(str(path), 4, None, 0, ctypes.byref(size))
    room, text = ctypes.create_string_buffer(size.value), ctypes.c_wchar_p()
    assert advapi.GetFileSecurityW(str(path), 4, room, size, ctypes.byref(size))
    assert advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        room, 1, 4, ctypes.byref(text), None)
    found = re.findall(r"\(A;[A-Z]*;(\w+);;;([\w-]+)\)", text.value)
    assert len(found) == text.value.count("(")
    return {who: what for what, who in found}, "P" in text.value.split("(")[0]


def _commands(name):
    """[(the file, the parameters)] of the icacls calls in one procedure."""
    body = re.search(r"^(?:procedure|function) %s\b.*?^end;" % name, SCRIPT,
                     re.M | re.S)[0]
    return re.findall(r"Icacls\((Dir(?: \+ '\\\*')?), (.*?)\)(?:;| and)", body)


def protect(folder):
    """What ProtectFolder does."""
    grant = "".join(re.findall(r"'([^']*)'", SCRIPT[
        SCRIPT.index("FolderRights ="):].split(";")[0]))
    reset, ours = _commands("ProtectFolder")
    assert reset == ("Dir", "'/reset'")
    assert ours == ("Dir", "Format(FolderRights, [Sid])")
    icacls(str(folder), "/reset")
    icacls(str(folder), *(grant % user_sid()).split())
    [(where, inside)] = _commands("ResetInside")
    assert where == "Dir + '\\*'" and "/T" not in inside

    def reset_inside(folder):
        for item in os.scandir(folder):
            if item.is_dir(follow_symlinks=False) and not item.is_junction():
                reset_inside(item.path)
        if os.listdir(folder):
            icacls(str(folder) + "\\*", *inside.strip("'").split())
    reset_inside(folder)


@pytest.fixture
def folder(tmp_path):
    """An installed copy in a folder like E:\\ : all may change what is in
    it, and somebody has rights of his own on the folder and on a file."""
    above = tmp_path / "drive"
    above.mkdir()
    icacls(str(above), "/grant", SIGNED_IN + ":(OI)(CI)M")
    folder = above / "SecretSpace"
    (folder / "cli").mkdir(parents=True)
    for name in ("SecretSpace.exe", "python313.dll", "cli\\secretspace-cli.exe"):
        (folder / name).write_bytes(b"old")
    icacls(str(folder), "/grant", EVERYONE + ":(OI)(CI)F")
    icacls(str(folder / "python313.dll"), "/grant", EVERYONE + ":F")
    assert {"AU", "WD"} <= set(rights(folder)[0])
    return folder


def test_only_the_user_administrators_and_system_can_change_it(folder):
    protect(folder)
    (folder / "new.dll").write_bytes(b"copied after it")
    sid = user_sid()
    # Windows writes the built-in Administrator (as on GitHub) as "LA".
    sid = "LA" if sid.endswith("-500") else sid
    for path in (folder, *folder.rglob("*")):
        found, cut_off = rights(path)
        # OW: the owner of a file has no rights but these by owning it.
        assert {w for w, r in found.items() if r == "FA"} == \
            {sid} | ADMINS_AND_SYSTEM, path
        assert set(found) == {sid, "OW"} | ADMINS_AND_SYSTEM, path
        assert found["OW"] == "0x1200a9", path              # read and run
        assert cut_off == (path == folder), path


def test_an_update_and_an_uninstall_still_work(folder):
    protect(folder)
    (folder / "SecretSpace.exe").write_bytes(b"new")
    protect(folder)                                     # the next upgrade
    os.replace(folder / "cli" / "secretspace-cli.exe", folder / "x.tmp")
    for path in sorted(folder.rglob("*"), reverse=True):
        path.rmdir() if path.is_dir() else path.unlink()
    folder.rmdir()
    assert not folder.exists()


def test_a_link_in_it_is_not_followed(folder, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    (other / "mine.txt").write_bytes(b"")
    icacls(str(other / "mine.txt"), "/grant", EVERYONE + ":R")
    icacls(str(other), "/grant", EVERYONE + ":R")
    before = rights(other), rights(other / "mine.txt")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(folder / "link"),
                    str(other)], check=True, capture_output=True)
    protect(folder)
    assert (rights(other), rights(other / "mine.txt")) == before


def test_it_is_done_before_the_files_are_copied():
    step = SCRIPT[SCRIPT.index("procedure CurStepChanged(CurStep: "):]
    assert re.search(r"begin\s+if CurStep = ssInstall then\s+ProtectFolder;",
                     step)
    assert "PrivilegesRequired=lowest" in SCRIPT
