"""
Move credentials from the user-mode vault into the helper.

Two accounts are involved, so the work is split by privilege:

  * the **coordinator** runs as root (``sudo agent-keychain helper migrate``).
    It never opens the user's keychain or files itself; it spawns an
    **exporter** as the original login user (SUDO_UID), reads the entries
    it emits over a private pipe, stores them through its root-peer control
    connection, and finally asks the exporter to delete the migrated entries
    from the user-mode vault.
  * the **exporter** runs as the user, where the login keychain is reachable.
    It writes one JSON line per credential to stdout — the only place a
    secret appears outside the two vaults — and exits.

Credentials with an exec allowlist are not migrated: exec hands the full key
to a process in the agent's account, which the helper exists to prevent.
They stay in the user-mode vault, labelled legacy.
"""

import json
import os
import pwd
import subprocess
import sys
from typing import Optional

from agent_keychain.helper.client import HelperClient, HelperError, HelperUnavailable, load_config

EXPORTER = [sys.executable, "-I", "-m", "agent_keychain.helper.migrate", "--export"]


# Settings that select the *source* (user-mode) vault; the sudo caller's
# environment may carry them (sudo -E / env_keep) and the exporter needs them.
SOURCE_ENV = ("AGENT_KEYCHAIN_BACKEND", "AGENT_KEYCHAIN_STORE", "AGENT_KEYCHAIN_FINGERPRINTS",
              "AGENT_KEYCHAIN_GATEWAY_DB", "AGENT_KEYCHAIN_AUDIT_LOG")


def _as_user(uid: int, gid: int, home: str):
    name = pwd.getpwuid(uid).pw_name

    def preexec():
        # drop root's supplementary groups before the uid, so the exporter is
        # confined to exactly the source user's permissions
        os.initgroups(name, gid)
        os.setgid(gid)
        os.setuid(uid)
    env = {"HOME": home, "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "USER": name}
    for key in SOURCE_ENV:
        if os.environ.get(key):
            env[key] = os.environ[key]
    return preexec, env


def export_entries(delete: Optional[list[str]] = None) -> int:
    """Exporter: runs as the user. Emits credentials (or deletes the listed ones)."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = KeychainVault()
    if delete is not None:
        removed = sum(1 for name in delete if vault.delete(name))
        sys.stdout.write(json.dumps({"deleted": removed}) + "\n")
        return 0
    for entry in vault.list_credentials():
        secure = vault.retrieve(entry.name)
        if secure is None:
            continue
        with secure as s:
            record = {
                "name": entry.name, "secret": s.value, "service_type": entry.service_type,
                "description": entry.description, "auth_type": entry.auth_type, "expires_at": entry.expires_at,
                "allowed_domains": entry.allowed_domains, "rotate_after_days": entry.rotate_after_days,
                "allowed_methods": entry.allowed_methods, "allowed_paths": entry.allowed_paths,
                "rate_limit_per_min": entry.rate_limit_per_min, "allowed_commands": entry.allowed_commands,
                "require_approval": entry.require_approval,
                "gateway_daily_usd": entry.gateway_daily_usd, "gateway_daily_tokens": entry.gateway_daily_tokens,
                "gateway_rpm": entry.gateway_rpm, "gateway_rpm_credential": entry.gateway_rpm_credential,
                "gateway_max_output_tokens": entry.gateway_max_output_tokens,
                "disabled": bool(getattr(entry, "disabled", False)),
            }
            sys.stdout.write(json.dumps(record) + "\n")
    sys.stdout.flush()
    return 0


def run_migration(delete_source: bool = True, client: Optional[HelperClient] = None,
                  exporter_cmd: Optional[list[str]] = None, uid: Optional[int] = None) -> int:
    """Coordinator: runs as root. Returns a process exit code."""
    if os.geteuid() != 0 and client is None:
        print("Error: run as root: sudo agent-keychain helper migrate", file=sys.stderr)
        return 1
    uid = uid if uid is not None else int(os.environ.get("SUDO_UID") or 0)
    if not uid:
        print("Error: could not determine the login user (SUDO_UID); run via sudo from your own account",
              file=sys.stderr)
        return 1
    cmd = exporter_cmd or EXPORTER
    if client is None:
        cfg = load_config()
        if cfg is None:
            print("Error: helper mode is not installed (no mode file)", file=sys.stderr)
            return 1
        client = HelperClient(cfg["control_socket"])
    try:
        info = client.hello()
    except HelperUnavailable as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if info.get("owner_uid") is not None and int(info["owner_uid"]) != uid:
        print(f"Error: the helper belongs to uid {info['owner_uid']} but the migration source is uid {uid}; "
              f"refusing to move one account's secrets into another account's helper", file=sys.stderr)
        return 1
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        print(f"Error: uid {uid} has no account on this machine", file=sys.stderr)
        return 1
    preexec, env = _as_user(pw.pw_uid, pw.pw_gid, pw.pw_dir)

    proc = subprocess.run(cmd, capture_output=True, text=True, env=env,
                          preexec_fn=preexec if os.geteuid() == 0 else None)
    if proc.returncode != 0:
        print(f"Error: exporter failed as uid {uid}: {proc.stderr.strip()[:400]}", file=sys.stderr)
        return 1

    migrated, skipped, failed, disabled = [], [], [], []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("allowed_commands"):
            skipped.append(rec["name"])
            continue
        if rec.get("disabled"):
            # Storing it in the helper would switch it back on: the helper has
            # no disabled state to carry yet. Leave it where it is, still off.
            disabled.append(rec["name"])
            continue
        try:
            client.call("store", name=rec["name"], secret=rec["secret"], service_type=rec["service_type"],
                        description=rec.get("description", ""), auth_type=rec.get("auth_type", "bearer"),
                        expires_at=rec.get("expires_at"),
                        allowed_domains=rec.get("allowed_domains"), rotate_after_days=rec.get("rotate_after_days"),
                        allowed_methods=rec.get("allowed_methods"), allowed_paths=rec.get("allowed_paths"),
                        rate_limit_per_min=rec.get("rate_limit_per_min"), require_approval=rec.get("require_approval", False))
            budget = {k: rec.get(f"gateway_{k}") for k in ("daily_usd", "daily_tokens", "rpm", "rpm_credential",
                                                           "max_output_tokens")}
            if any(v is not None for v in budget.values()):
                client.call("set_budget", name=rec["name"], **budget)
            migrated.append(rec["name"])
        except HelperError as exc:
            failed.append((rec["name"], exc.message))
    # the secrets were in this process only as strings inside `rec`; drop them now
    del proc

    print(f"Migrated {len(migrated)} credential(s) into the helper: {', '.join(migrated) or '-'}")
    if skipped:
        print(f"Left in user mode (exec allowlist, incompatible with helper isolation): {', '.join(skipped)}")
    if disabled:
        print(f"Left in user mode (disabled; enable in the app or delete, then migrate again): {', '.join(disabled)}")
    for name, why in failed:
        print(f"FAILED {name}: {why}")

    if migrated and delete_source:
        verify = {c["name"] for c in client.call("list")}
        confirmed = [n for n in migrated if n in verify]
        del_cmd = cmd + ["--delete", *confirmed]
        proc = subprocess.run(del_cmd, capture_output=True, text=True, env=env,
                              preexec_fn=preexec if os.geteuid() == 0 else None)
        if proc.returncode == 0:
            print(f"Removed {len(confirmed)} migrated credential(s) from the user-mode vault.")
        else:
            print(f"WARNING: could not remove user-mode copies: {proc.stderr.strip()[:300]}", file=sys.stderr)
    elif migrated:
        print("User-mode copies kept (--keep-source).")
    return 0 if not failed else 2


def main() -> None:
    if "--export" in sys.argv:
        if "--delete" in sys.argv:
            names = sys.argv[sys.argv.index("--delete") + 1:]
            sys.exit(export_entries(delete=names))
        sys.exit(export_entries())
    print("usage: python -m agent_keychain.helper.migrate --export [--delete NAME...]", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    main()
