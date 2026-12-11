"""
Local desktop notifications for gateway alerts. No hosted service: macOS uses
the Notification Center via osascript, Linux the session's D-Bus notifier via
notify-send. Both are best-effort adapters; the alert is always persisted in
the registry so `agent-keychain alerts` shows it even when no desktop is
present (headless), and the hard limits never depend on delivery.
"""

import os
import shutil
import subprocess
import sys


def notify(title: str, message: str) -> bool:
    # A system daemon has no desktop session; the alert is already persisted
    # and the user's CLI/hook surface it.
    if os.environ.get("AGENT_KEYCHAIN_NO_DESKTOP_NOTIFY"):
        return False
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            script = f'display notification {_as(message)} with title {_as(title)}'
            subprocess.run(["osascript", "-e", script], timeout=5, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if shutil.which("notify-send"):
            subprocess.run(["notify-send", "--app-name", "agent-keychain", title, message], timeout=5, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
    except (OSError, subprocess.SubprocessError):
        pass
    return False


def _as(text: str) -> str:
    """Quote for AppleScript: double quotes, backslash-escaped."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
