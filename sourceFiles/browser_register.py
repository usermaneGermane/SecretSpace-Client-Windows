"""
Browser autofill: tell the browsers of this user where SecretSpace's helper
is (native messaging host registration). Settings -> Browser autofill ->
Connect browsers does it, and so does the Windows installer / the Linux
package for an installed copy.

Two host manifests, the same program:

* Chrome, Edge, Brave and Chromium: ``allowed_origins`` = the extension's
  Chromium ID (browser_access.CHROMIUM_IDS);
* Firefox: ``allowed_extensions`` = its add-on id (browser_access.GECKO_ID).

Windows: a registry key per browser under HKEY_CURRENT_USER whose default
value is the manifest's path. Linux: the manifest itself, in each browser's
folder of this user.

The program is secretspace-cli (it sees when a browser starts it): the
installed one, or for a copy that is not installed a small script beside the
manifests that runs this source tree's cli.py with this Python.
"""

import json
import os
import shlex
import sys

import accounts
import browser_access
import vault

NAME = browser_access.HOST_NAME
DESCRIPTION = "SecretSpace browser autofill: talks to the SecretSpace app on this PC"

#: Windows: where each browser looks, under HKEY_CURRENT_USER.
WINDOWS_KEYS = (
    ("Chrome", "chromium", r"Software\Google\Chrome\NativeMessagingHosts"),
    ("Edge", "chromium", r"Software\Microsoft\Edge\NativeMessagingHosts"),
    ("Brave", "chromium",
     r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts"),
    ("Chromium", "chromium", r"Software\Chromium\NativeMessagingHosts"),
    ("Firefox", "firefox", r"Software\Mozilla\NativeMessagingHosts"),
)

#: Linux: (browser, kind, its folder of this user, the folder for hosts in
#: it). Only browsers whose folder is there are connected.
LINUX_FOLDERS = (
    ("Chrome", "chromium", "{config}/google-chrome", "NativeMessagingHosts"),
    ("Chromium", "chromium", "{config}/chromium", "NativeMessagingHosts"),
    ("Brave", "chromium", "{config}/BraveSoftware/Brave-Browser",
     "NativeMessagingHosts"),
    ("Edge", "chromium", "{config}/microsoft-edge", "NativeMessagingHosts"),
    ("Firefox", "firefox", "{home}/.mozilla", "native-messaging-hosts"),
)

#: The installed program, per system.
INSTALLED_LINUX = "/usr/bin/secretspace-cli"
CLI_EXE = "secretspace-cli.exe"


def manifest(kind: str, path: str) -> dict:
    """A host manifest for "chromium" or "firefox" browsers."""
    out = {"name": NAME, "description": DESCRIPTION, "path": path,
           "type": "stdio"}
    if kind == "firefox":
        out["allowed_extensions"] = [browser_access.GECKO_ID]
    else:
        out["allowed_origins"] = [f"chrome-extension://{i}/"
                                  for i in browser_access.CHROMIUM_IDS]
    return out


def manifest_text(kind: str, path: str) -> str:
    return json.dumps(manifest(kind, path), indent=2) + "\n"


def manifest_file_name(kind: str) -> str:
    """Windows keeps both beside each other; Linux needs <name>.json."""
    return f"{NAME}.json" if kind == "chromium" else f"{NAME}.firefox.json"


def folder() -> str:
    """Where the app keeps the manifests and, if needed, the script: beside
    the accounts (so SECRETSPACE_DATA_DIR moves it too)."""
    return os.path.join(os.path.dirname(accounts.accounts_dir()), "browser")


def host_program(where: str = None, windows: bool = None) -> str:
    """The program a browser starts: the installed secretspace-cli, or a
    script in ``where`` that runs this source tree's cli.py."""
    windows = os.name == "nt" if windows is None else windows
    if vault.is_installed():
        if windows:
            return os.path.join(vault.get_app_dir(), "cli", CLI_EXE)
        return INSTALLED_LINUX
    where = where or folder()
    os.makedirs(where, exist_ok=True)
    cli = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cli.py")
    python = sys.executable
    # pythonw.exe has no stdout: the helper needs one.
    head, tail = os.path.split(python)
    if tail.lower() == "pythonw.exe" and os.path.isfile(
            os.path.join(head, "python.exe")):
        python = os.path.join(head, "python.exe")
    data = os.environ.get(vault.DATA_DIR_VARIABLE)
    if windows:
        path = os.path.join(where, "secretspace-browser-host.bat")
        lines = ["@echo off"]
        if data:
            lines.append(f'set "{vault.DATA_DIR_VARIABLE}={data}"')
        lines.append(f'"{python}" "{cli}" %*')
        text = "\r\n".join(lines) + "\r\n"
    else:
        path = os.path.join(where, "secretspace-browser-host")
        lines = ["#!/bin/sh"]
        if data:
            lines.append(f"export {vault.DATA_DIR_VARIABLE}={shlex.quote(data)}")
        lines.append(f'exec {shlex.quote(python)} {shlex.quote(cli)} "$@"')
        text = "\n".join(lines) + "\n"
    vault._write_file_atomic(path, text.encode("utf-8"))
    if not windows:
        os.chmod(path, 0o755)
    return path


def _write_manifests(where: str, program: str) -> dict:
    """kind -> path of its manifest in ``where``."""
    os.makedirs(where, exist_ok=True)
    out = {}
    for kind in ("chromium", "firefox"):
        path = os.path.join(where, manifest_file_name(kind))
        vault._write_file_atomic(path, manifest_text(kind, program).encode())
        out[kind] = path
    return out


# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------
def _winreg():
    import winreg
    return winreg


def _key_path(subkey: str, prefix: str = "") -> str:
    """``prefix``: tests put everything under a key of their own."""
    return "\\".join(p for p in (prefix, subkey, NAME) if p)


def register_windows(where: str = None, prefix: str = "", reg=None,
                     program: str = None) -> list:
    """Manifests in ``where``, a key per browser: [(browser, ok, what)]."""
    reg = reg or _winreg()
    where = where or folder()
    files = _write_manifests(where, program or host_program(where, True))
    done = []
    for browser, kind, subkey in WINDOWS_KEYS:
        try:
            with reg.CreateKey(reg.HKEY_CURRENT_USER,
                               _key_path(subkey, prefix)) as key:
                reg.SetValueEx(key, "", 0, reg.REG_SZ, files[kind])
            done.append((browser, True, files[kind]))
        except OSError as e:
            done.append((browser, False, str(e)))
    return done


def unregister_windows(prefix: str = "", reg=None) -> None:
    reg = reg or _winreg()
    for _, _, subkey in WINDOWS_KEYS:
        try:
            reg.DeleteKey(reg.HKEY_CURRENT_USER, _key_path(subkey, prefix))
        except OSError:
            pass


def status_windows(prefix: str = "", reg=None) -> list:
    """[(browser, connected?)]: its key names a manifest of ours whose
    program is there."""
    reg = reg or _winreg()
    out = []
    for browser, _, subkey in WINDOWS_KEYS:
        try:
            with reg.OpenKey(reg.HKEY_CURRENT_USER,
                             _key_path(subkey, prefix)) as key:
                path = reg.QueryValueEx(key, "")[0]
            out.append((browser, _usable(path)))
        except OSError:
            out.append((browser, False))
    return out


def _usable(manifest_path) -> bool:
    try:
        with open(manifest_path, encoding="utf-8") as f:
            found = json.load(f)
        program = found["path"]
        if not os.path.isabs(program):
            program = os.path.join(os.path.dirname(manifest_path), program)
        return found.get("name") == NAME and os.path.isfile(program)
    except (OSError, ValueError, KeyError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------
def linux_places(home: str = None, config: str = None) -> list:
    """[(browser, kind, its folder, the hosts folder)] of this user."""
    home = home or os.path.expanduser("~")
    config = config or os.environ.get("XDG_CONFIG_HOME") or \
        os.path.join(home, ".config")
    out = []
    for browser, kind, base, hosts in LINUX_FOLDERS:
        root, rest = base.split("/", 1)
        folder = os.path.join({"{home}": home, "{config}": config}[root],
                              *rest.split("/"))
        out.append((browser, kind, folder, os.path.join(folder, hosts)))
    return out


def register_linux(home: str = None, config: str = None,
                   program: str = None, everywhere: bool = False) -> list:
    """The manifest in the hosts folder of each browser that is there
    (``everywhere``: of each one): [(browser, ok, what)]."""
    program = program or host_program(windows=False)
    done = []
    for browser, kind, base, hosts in linux_places(home, config):
        if not (everywhere or os.path.isdir(base)):
            done.append((browser, False, "not installed for this user"))
            continue
        try:
            os.makedirs(hosts, exist_ok=True)
            path = os.path.join(hosts, f"{NAME}.json")
            vault._write_file_atomic(path,
                                     manifest_text(kind, program).encode())
            os.chmod(path, 0o644)
            done.append((browser, True, path))
        except OSError as e:
            done.append((browser, False, str(e)))
    return done


def unregister_linux(home: str = None, config: str = None) -> None:
    for _, _, _, hosts in linux_places(home, config):
        try:
            os.remove(os.path.join(hosts, f"{NAME}.json"))
        except OSError:
            pass


def status_linux(home: str = None, config: str = None) -> list:
    return [(browser, _usable(os.path.join(hosts, f"{NAME}.json")))
            for browser, _, _, hosts in linux_places(home, config)]


# ---------------------------------------------------------------------------
# This system
# ---------------------------------------------------------------------------
def register() -> list:
    return register_windows() if os.name == "nt" else register_linux()


def status() -> list:
    return status_windows() if os.name == "nt" else status_linux()
