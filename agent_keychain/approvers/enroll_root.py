"""
The privileged half of setting up approval on this Mac. Runs as root, from
the root-owned installed copy, isolated:

    <installed python> -I -m agent_keychain.approvers.enroll_root enable|disable

It takes no input beyond that one word. Everything that decides *which key
becomes an approver* happens here, out of the agent's reach:

  * the key is created by the root-owned signer, inside the Secure Enclave,
    with the "fingerprint or login password" policy fixed in that signer;
  * the public key that gets enrolled is read from that signer's own output;
  * the key blob is kept in a root-owned directory.

The account the agent runs in supplies nothing: no public key, no path, no
identifier. So whoever triggers this — the app, the CLI, or the agent itself
— the only possible outcome of the human entering the administrator password
is "this Mac's own enclave key, usable only with a fingerprint or the login
password, is the approver". There is nothing to substitute.

The signer runs as the installation owner (the key belongs to that user's
session), started by this process with a fixed environment; its output comes
back over a pipe this process owns.
"""

import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

PREFIX = "/Library/Application Support/agent-keychain"
APPROVER_DIR = os.path.join(PREFIX, "approvers")
SIGNER = os.path.join(PREFIX, "current", "bin", "akc-approver")
RUNTIME = "/etc/agent-keychain/runtime.json"
LABEL = "touch-id"
KIND = "secure-enclave"
POLICY = "presence"
MAX_BLOB = 8192
_ID = re.compile(r"[0-9a-f]{6,64}")
_PUB = re.compile(r"04[0-9a-f]{128}")


class EnrollError(Exception):
    pass


def blob_path(approver_id: str) -> str:
    if not _ID.fullmatch(approver_id or ""):
        raise EnrollError("unexpected approver id")
    return os.path.join(APPROVER_DIR, f"{approver_id}.blob")


def _owner_uid() -> int:
    try:
        with open(RUNTIME) as f:
            return int(json.load(f)["owner_uid"])
    except (OSError, ValueError, KeyError, TypeError):
        raise EnrollError("the helper's runtime config is missing or has no owner")


def _helper():
    from agent_keychain.helper.client import HelperClient
    return HelperClient.from_config()


LAUNCHCTL = "/bin/launchctl"
# argv: uid gid program [args...] — become that account (no extra groups), then run the program
_DROP = ("import os,sys;u,g=int(sys.argv[1]),int(sys.argv[2]);"
         "os.setgroups([]);os.setgid(g);os.setuid(u);os.execv(sys.argv[3],sys.argv[3:])")


def _keygen_as(uid: int) -> tuple:
    """Have the root-owned signer create the key as the owner. Returns
    (public key hex, blob bytes)."""
    try:
        user = pwd.getpwuid(uid)
    except KeyError:
        raise EnrollError("the installation owner's account does not exist")
    if uid == 0 or not os.path.isfile(SIGNER) or os.stat(SIGNER).st_uid != 0:
        raise EnrollError("the approval signer is not installed (reinstall the helper)")
    os.makedirs(APPROVER_DIR, exist_ok=True)
    if os.path.islink(APPROVER_DIR) or os.stat(APPROVER_DIR).st_uid != 0:
        raise EnrollError("the approver directory is not root's")
    os.chmod(APPROVER_DIR, 0o755)       # explicit: a restrictive umask must not lock the signer out
    work = tempfile.mkdtemp(prefix="keygen-", dir=APPROVER_DIR)
    try:
        os.chown(work, uid, user.pw_gid)
        os.chmod(work, 0o700)
        target = os.path.join(work, "key.blob")
        # The key has to be created inside the owner's login session, not
        # merely under their uid: a key made from root's session loads and
        # shows its public half, but the Secure Enclave refuses to sign with
        # it once the owner is back in their own session (measured: "unable
        # to sign digest", no prompt). `launchctl asuser` enters that session
        # as root; the root-owned interpreter then drops to the owner and
        # runs the signer.
        cmd = [sys.executable, "-I", "-c", _DROP, str(uid), str(user.pw_gid), SIGNER, "keygen", target, POLICY]
        if sys.platform == "darwin":
            cmd = [LAUNCHCTL, "asuser", str(uid)] + cmd
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd="/",
                              env={"HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name,
                                   "PATH": "/usr/bin:/bin"})
        if proc.returncode != 0:
            raise EnrollError("could not create a key in the Secure Enclave: " + (proc.stderr or "").strip()[:160])
        public = proc.stdout.strip().lower()
        if not _PUB.fullmatch(public):
            raise EnrollError("the signer returned no public key")
        # the directory was the owner's for a moment: take the file without following anything
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if not (st.st_mode & 0o170000) == 0o100000 or not 0 < st.st_size <= MAX_BLOB:
                raise EnrollError("the signer wrote no usable key")
            blob = os.read(fd, MAX_BLOB)
        finally:
            os.close(fd)
        return public, blob
    except (OSError, subprocess.SubprocessError) as exc:
        raise EnrollError(f"key creation failed ({type(exc).__name__})")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _mine(helper) -> list:
    return [a for a in helper.call("approvers")
            if not a.get("revoked_at") and a.get("kind") == KIND and a.get("label") == LABEL]


def _forget(approver_id: str) -> None:
    try:
        os.unlink(blob_path(approver_id))
    except (OSError, EnrollError):
        pass


def enable() -> dict:
    from agent_keychain.helper.approval import public_key_from_x963
    helper = _helper()
    previous = _mine(helper)
    public, blob = _keygen_as(_owner_uid())
    record = helper.call("register_approver", label=LABEL, kind=KIND,
                         public_key_pem=public_key_from_x963(bytes.fromhex(public)))
    path = blob_path(record["id"])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, blob)
    finally:
        os.close(fd)
    os.chmod(path, 0o644)        # readable by the owner's signer; useless without the human
    for old in previous:         # one approver per Mac: an earlier key stops counting now
        helper.call("revoke_approver", approver_id=old["id"])
        _forget(old["id"])
    return {"id": record["id"], "replaced": len(previous)}


def disable() -> dict:
    helper = _helper()
    removed = 0
    for old in _mine(helper):
        helper.call("revoke_approver", approver_id=old["id"])
        _forget(old["id"])
        removed += 1
    return {"removed": removed}


def main(argv: list) -> int:
    if os.geteuid() != 0:
        print("this must run as root", file=sys.stderr)
        return 2
    if len(argv) != 2 or argv[1] not in ("enable", "disable"):
        print("usage: enroll_root enable|disable", file=sys.stderr)
        return 2
    try:
        print(json.dumps(enable() if argv[1] == "enable" else disable()))
        return 0
    except EnrollError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"enrollment failed ({getattr(exc, 'code', type(exc).__name__)})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
