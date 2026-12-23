"""
News of a newer version as a real Windows notification (SEC-46).

When the quiet check at start (update_check.check_at_start) finds a newer
release, the installed app shows it as a Windows notification: bottom right,
above the clock, and kept in the notification centre. Windows always puts it
there; an app cannot move it. Clicking it opens the release's download page
in the browser. Nothing is downloaded or installed.

No new library: Windows PowerShell 5.1 (part of every Windows 10 and 11)
shows the notification through Windows' own notification API. The script
is handed over with ``-EncodedCommand``, and everything that comes from
GitHub (the version) or is ours (title, text, address, app id) is inside it
only as base64, so no text can ever become PowerShell code. The XML is
escaped before it is encoded.

Windows shows a notification only for an app id that a Start menu shortcut
carries: the installer gives both shortcuts ``AppUserModelID: APP_ID``, and
the app takes the same id at start (:func:`use_app_id`) so its taskbar
button belongs to that shortcut. Anywhere else (the source tree, a copy
without the shortcut, another system) :func:`available` is False and the
app shows its own small toast, as before 5.3.6.
"""

import base64
import os
import subprocess
import sys
from xml.sax.saxutils import escape, quoteattr

#: The app id (AppUserModelID) of the installed app. The same text is in
#: installer/SecretSpace.iss, on both shortcuts (a test checks it).
APP_ID = "IrbixSecurity.SecretSpace"

#: The Start menu shortcut's file name ({autoprograms}\SecretSpace).
SHORTCUT = "SecretSpace.lnk"

#: Only this app's own pages on GitHub are opened from a notification.
URL_PREFIX = "https://github.com/usermaneGermane/"

#: How long the notification's PowerShell may take before it counts as
#: failed (it runs in the background; usually a second or two).
TIMEOUT = 30

_NO_WINDOW = 0x08000000                 # subprocess.CREATE_NO_WINDOW


def powershell():
    """Windows PowerShell 5.1's full path (never looked up on PATH), or
    None when it is not there."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir")
    if not root:
        return None
    path = os.path.join(root, "System32", "WindowsPowerShell", "v1.0",
                        "powershell.exe")
    return path if os.path.isfile(path) else None


def shortcut_folders():
    """The Start menu's Programs folders: this user's, then all users'."""
    folders = []
    for variable in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(variable)
        if base:
            folders.append(os.path.join(base, "Microsoft", "Windows",
                                        "Start Menu", "Programs"))
    return folders


def has_shortcut():
    return any(os.path.isfile(os.path.join(folder, SHORTCUT))
               for folder in shortcut_folders())


def installed_app():
    """True in the built program installed by the installer."""
    import vault
    return vault.frozen_dir() is not None and vault.is_installed()


def available():
    """
    Can a notification work here? Windows, the installed program, and the
    Start menu shortcut that carries APP_ID. Never raises.
    """
    if sys.platform != "win32":
        return False
    try:
        return installed_app() and has_shortcut() and powershell() is not None
    except Exception:                           # noqa: BLE001 - best effort
        return False


def use_app_id():
    """
    At start, in the installed app only: take the shortcut's app id, so the
    taskbar button and the notifications belong to SecretSpace's shortcut.
    Best effort; returns whether it was set.
    """
    if sys.platform != "win32":
        return False
    try:
        if not installed_app():
            return False
        import ctypes
        return ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            APP_ID) == 0
    except Exception:                           # noqa: BLE001 - best effort
        return False


def valid_url(url):
    return (isinstance(url, str) and url.startswith(URL_PREFIX)
            and not any(c.isspace() or ord(c) < 32 for c in url))


def toast_xml(title, body, url):
    """The notification: two lines of text; a click opens ``url`` (protocol
    activation, which works even after the app has closed)."""
    return ('<toast activationType="protocol" launch=' + quoteattr(url) + '>'
            '<visual><binding template="ToastGeneric">'
            f'<text>{escape(title)}</text><text>{escape(body)}</text>'
            '</binding></visual></toast>')


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def script(xml, app_id=APP_ID):
    """The PowerShell script. The XML and the app id are base64 in it:
    nothing in them can end a string or start a command."""
    return "\n".join((
        "$ErrorActionPreference = 'Stop'",
        "$null = [Windows.UI.Notifications.ToastNotificationManager, "
        "Windows.UI.Notifications, ContentType = WindowsRuntime]",
        "$null = [Windows.Data.Xml.Dom.XmlDocument, "
        "Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]",
        "function Read-Text($b) { [Text.Encoding]::UTF8.GetString("
        "[Convert]::FromBase64String($b)) }",
        f"$xml = Read-Text '{_b64(xml)}'",
        f"$app = Read-Text '{_b64(app_id)}'",
        "$doc = New-Object Windows.Data.Xml.Dom.XmlDocument",
        "$doc.LoadXml($xml)",
        "$toast = New-Object Windows.UI.Notifications.ToastNotification $doc",
        "[Windows.UI.Notifications.ToastNotificationManager]::"
        "CreateToastNotifier($app).Show($toast)",
    ))


def encoded(text):
    """What ``-EncodedCommand`` takes: UTF-16LE, base64."""
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def command(exe, title, body, url, app_id=APP_ID):
    return [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
            "Bypass", "-WindowStyle", "Hidden", "-EncodedCommand",
            encoded(script(toast_xml(title, body, url), app_id))]


def notify(title, body, url, app_id=APP_ID, run=subprocess.run):
    """
    Show a Windows notification; True once Windows took it (PowerShell
    ended with 0), False when it is not possible here or failed: then the
    caller says it another way. Waits for PowerShell, so call it off the
    Tk thread (check_at_start does, in the background). ``app_id`` is
    only replaced for a one-off manual proof; ``run`` is the tests'.
    """
    if sys.platform != "win32" or not valid_url(url):
        return False
    exe = powershell()
    if exe is None:
        return False
    try:
        done = run(command(exe, title, body, url, app_id),
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=TIMEOUT,
                   creationflags=_NO_WINDOW)
    except Exception:                           # noqa: BLE001 - not shown
        return False
    return getattr(done, "returncode", 1) == 0
