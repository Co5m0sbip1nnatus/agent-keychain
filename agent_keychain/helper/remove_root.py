"""
Remove Agent Keychain from this Mac. Run as root, by the installed copy,
with one fixed argument and no other input (see approvers/touch_id.py for how
the app starts it through the administrator dialog).

    remove_root keep     stop and remove the helper, its code and the app;
                         the stored keys stay where they are
    remove_root purge    the same, and the stored keys are deleted

Which installation is removed is read from the helper's own root-owned
runtime file, never from the caller.
"""

import json
import pwd
import sys
import os

RUNTIME = "/etc/agent-keychain/runtime.json"


def _owner() -> str:
    try:
        with open(RUNTIME) as f:
            return pwd.getpwuid(int(json.load(f)["owner_uid"])).pw_name
    except (OSError, ValueError, KeyError, TypeError):
        raise RuntimeError("the helper's runtime config is missing or names no owner")


def main(argv: list) -> int:
    if os.geteuid() != 0:
        print("this must run as root", file=sys.stderr)
        return 2
    if len(argv) != 2 or argv[1] not in ("keep", "purge"):
        print("usage: remove_root keep|purge", file=sys.stderr)
        return 2
    try:
        from agent_keychain.helper import install
        log = install.uninstall(install.layout(owner=_owner()), purge_state=argv[1] == "purge", remove_code=True)
        print(json.dumps({"removed": True, "purged": argv[1] == "purge", "log": log}))
        return 0
    except Exception as exc:
        print(f"removal failed ({type(exc).__name__}: {str(exc)[:160]})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
