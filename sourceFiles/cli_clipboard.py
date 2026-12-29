"""
The clipboard for the command line, on Windows. (The app for Linux has its
own file of this name.)
"""

import time

import clipboard


class NoClipboard(Exception):
    """There is no clipboard to copy to."""


def hold(text: str, seconds: float) -> None:
    """
    Put ``text`` on the clipboard for ``seconds``, then clear it -- at once
    when interrupted. A text copied by something else meanwhile is left
    alone. Windows is told to keep it out of its clipboard history.
    """
    try:
        clipboard.copy_secret(text)
    except Exception as e:
        raise NoClipboard(f"The clipboard cannot be used: {e}") from None
    try:
        time.sleep(seconds)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if clipboard.paste() == text:
                clipboard.copy("")
        except Exception:
            pass
