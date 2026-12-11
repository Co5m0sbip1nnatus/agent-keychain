"""
Approval on this Mac with Touch ID or the login password: the unprivileged
half (the app, the CLI).

Setting it up is done by ``enroll_root``, as root, from the root-owned
installed copy; this module only *asks* for that — through ``sudo`` in a
terminal or the macOS administrator dialog — and passes it nothing but
"enable" or "disable". What exists afterwards is read back from places this
account cannot write: the helper's list of approvers and the root-owned
directory holding the key blob. No file in the user's home takes part, so
there is nothing here for an agent to pre-arrange.
"""

import json
import os
import subprocess
import sys
from typing import Callable

from agent_keychain.approvers import enroll_root

INSTALLED_PYTHON = "/Library/Application Support/agent-keychain/current/venv/bin/python"
PROMPT = ("Agent Keychain wants to change whether this Mac's Touch ID or login password "
          "can approve changes to your keys.")
# What the administrator dialog may run: a fixed module of the installed copy
# with one fixed argument, and the sentence the human reads.
_STEPS = {
    "enable": ("agent_keychain.approvers.enroll_root", "enable", PROMPT),
    "disable": ("agent_keychain.approvers.enroll_root", "disable", PROMPT),
    "remove": ("agent_keychain.helper.remove_root", "keep",
               "Agent Keychain wants to remove itself from this Mac. Your stored keys are kept."),
    "remove-all": ("agent_keychain.helper.remove_root", "purge",
                   "Agent Keychain wants to remove itself from this Mac and delete all stored keys."),
}
ACTIONS = tuple(_STEPS)


class SetupError(Exception):
    """Approval could not be set up or changed; the message is for the human."""


def _command(action: str) -> list:
    if action not in ACTIONS:
        raise SetupError("unknown action")
    # Never the working copy: only the root-owned interpreter and package, isolated (-I).
    if not os.path.isfile(INSTALLED_PYTHON):
        raise SetupError("The helper is not installed on this Mac (agent-keychain helper plan).")
    module, argument, _ = _STEPS[action]
    return [INSTALLED_PYTHON, "-I", "-m", module, argument]


def _result(proc) -> dict:
    if proc.returncode != 0:
        lines = (proc.stderr or "").strip().splitlines()
        raise SetupError(lines[-1][:200] if lines else "The administrator step did not complete.")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise SetupError("The administrator step returned no result.")


def sudo_root_call(action: str) -> dict:
    """Run the privileged step through sudo (terminal password prompt)."""
    return _result(subprocess.run(["sudo", "--", *_command(action)], capture_output=True, text=True))


def gui_root_call(action: str) -> dict:
    """Run the privileged step through the macOS administrator dialog."""
    if sys.platform != "darwin":
        raise SetupError("The administrator dialog is available on macOS only.")
    import shlex
    command = " ".join(shlex.quote(part) for part in _command(action))
    escaped = command.replace("\\", "\\\\").replace('"', '\\"')
    script = f'do shell script "{escaped}" with prompt "{_STEPS[action][2]}" with administrator privileges'
    try:
        proc = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        raise SetupError("The administrator dialog was not answered.")
    if proc.returncode != 0 and ("-128" in (proc.stderr or "") or "canceled" in (proc.stderr or "").lower()):
        raise SetupError("Cancelled: the administrator password was not entered.")
    if proc.returncode != 0:
        # osascript prefixes the command's own message; keep the last line of it
        text = (proc.stderr or "").strip().splitlines()
        detail = text[-1].split("execution error:")[-1].strip()[:200] if text else ""
        raise SetupError(detail or "The administrator step did not complete.")
    return _result(proc)


def device(helper):
    """This Mac's approver, ready to sign, or None when approval is not set
    up. Found from the helper's active approvers and the root-owned blob
    directory; the signer is the root-owned one."""
    from agent_keychain.approvers import secure_enclave as se
    try:
        rows = helper.call("approvers")
    except Exception:
        return None
    for a in rows:
        if a.get("revoked_at") or a.get("kind") != enroll_root.KIND or a.get("label") != enroll_root.LABEL:
            continue
        try:
            path = enroll_root.blob_path(str(a.get("id", "")))
        except enroll_root.EnrollError:
            continue
        if os.path.isfile(path) and os.path.isfile(enroll_root.SIGNER):
            return se.SecureEnclaveApprover(enroll_root.SIGNER, path, approver_id=a["id"], policy=enroll_root.POLICY)
    return None


def enable(helper, root_call: Callable, replace: bool = False) -> dict:
    """Set approval up on this Mac (idempotent). ``replace`` makes a new key
    even if one is enrolled: for a key the device turned out unable to use."""
    current = device(helper)
    if current is not None and not replace:
        return {"id": current.approver_id}
    result = root_call("enable")
    if not isinstance(result, dict) or not result.get("id"):
        raise SetupError("The helper did not confirm the enrollment.")
    return result


def disable(helper, root_call: Callable) -> bool:
    """Remove this Mac as an approver. Returns False if it was not one."""
    if device(helper) is None:
        return False
    root_call("disable")
    return True
