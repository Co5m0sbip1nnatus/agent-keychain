"""
Helper / worker side of split custody.

The helper has one TLS identity (key + self-signed certificate) in its state
directory; custodians are paired by storing their certificate (pinned) and
address. The worker uses the same identity to ask a custodian for k2 for one
upstream attempt, presenting the effective request and, when required, the
human approval proof.
"""

import base64
import json
import os
import secrets
import socket
import time
from typing import Optional

from agent_keychain.custody import certs, protocol as P

CUSTODY_DIRNAME = "custody"


def custody_dir() -> str:
    base = os.environ.get("AGENT_KEYCHAIN_CUSTODY_DIR")
    if base:
        return base
    state = os.path.dirname(os.environ.get("AGENT_KEYCHAIN_STORE", os.path.expanduser("~/.agent-keychain/store.json")))
    return os.path.join(state, CUSTODY_DIRNAME)


def identity_paths() -> tuple[str, str]:
    d = custody_dir()
    return os.path.join(d, "helper.key"), os.path.join(d, "helper.crt")


def ensure_identity(label: str = "agent-keychain helper") -> str:
    """Create the helper's TLS identity if missing; return its fingerprint."""
    key, cert = identity_paths()
    if not (os.path.exists(key) and os.path.exists(cert)):
        return certs.generate_identity(label, key, cert)
    with open(cert, "rb") as f:
        return certs.spki_fingerprint(f.read())


def custodians_path() -> str:
    return os.path.join(custody_dir(), "custodians.json")


def load_custodians() -> dict:
    try:
        with open(custodians_path()) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_custodian(custodian_id: str, host: str, port: int, server_cert_pem: str, label: str) -> dict:
    d = custody_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    cert_path = os.path.join(d, f"custodian-{custodian_id}.crt")
    with open(cert_path, "w") as f:
        f.write(server_cert_pem)
    entries = load_custodians()
    entries[custodian_id] = {"host": host, "port": int(port), "cert": cert_path, "label": label,
                             "fingerprint": certs.spki_fingerprint(server_cert_pem.encode())}
    fd = os.open(custodians_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(entries, f, indent=2)
    return entries[custodian_id]


class CustodyClient:
    def __init__(self, host: str, port: int, server_cert: str, key_path: Optional[str] = None,
                 cert_path: Optional[str] = None, timeout: float = 20.0):
        k, c = identity_paths()
        self.host, self.port, self.timeout = host, int(port), timeout
        self.ctx = certs.client_context(key_path or k, cert_path or c, server_cert)

    @classmethod
    def for_custodian(cls, custodian_id: str) -> "CustodyClient":
        entry = load_custodians().get(custodian_id)
        if entry is None:
            raise P.CustodyError("unknown_custodian", f"custodian {custodian_id} is not paired")
        return cls(entry["host"], entry["port"], entry["cert"])

    def call(self, op: str, **args):
        try:
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
            tls = self.ctx.wrap_socket(raw, server_hostname=self.host)
        except OSError as exc:
            raise P.CustodyError("unreachable", f"custodian {self.host}:{self.port} unreachable: {exc}")
        try:
            tls.sendall(P.frame({"v": P.PROTOCOL_VERSION, "op": op, "args": args}))
            reply = P.recv_frame(tls)
        except (OSError, P.CustodyError) as exc:
            raise P.CustodyError("transport", f"custodian transport error: {exc}")
        finally:
            tls.close()
        if reply is None:
            raise P.CustodyError("transport", "custodian closed the connection")
        if not reply.get("ok"):
            raise P.CustodyError(reply.get("code", "error"), reply.get("message", "custodian refused"))
        return reply.get("data")

    # --- operations -------------------------------------------------------------

    def hello(self) -> dict:
        return self.call("hello")

    def store_share(self, credential_id: str, name: str, epoch: int, k2: bytes, policy: dict, staged: bool = False) -> None:
        self.call("store_share", credential_id=credential_id, name=name, epoch=epoch, k2_hex=k2.hex(), policy=policy,
                  staged=staged)

    def release(self, credential_id: str, epoch: int, credential_version: int, method: str, url: str,
                headers: dict, body: bytes, digest: str, approval: Optional[dict] = None) -> bytes:
        req = {
            "credential_id": credential_id, "epoch": int(epoch), "credential_version": int(credential_version),
            "request_id": secrets.token_hex(16), "nonce": secrets.token_hex(8), "expires": int(time.time() + P.RELEASE_TTL),
            "effective_request": {"method": method, "url": url, "headers": dict(headers or {}),
                                  "body_b64": base64.b64encode(body).decode() if body else ""},
            "digest": digest,
        }
        if approval:
            req["approval"] = approval
        data = self.call("release", **req)
        return bytes.fromhex(data["k2_hex"])


def policy_mirror(entry, install_id: str = None) -> dict:
    """The subset of a credential's policy the custodian enforces on its own.
    ``install`` pins approval statements to this helper installation."""
    from agent_keychain.helper.approval import approval_mode_for
    from agent_keychain.gateway.profiles import profile_for, limits_for
    profile = profile_for(entry.service_type)
    if entry.rate_limit_per_min is not None:
        rpm = entry.rate_limit_per_min
    else:
        rpm = limits_for(profile, entry).rpm_per_credential if profile else None
    return {"version": int(entry.version), "allowed_domains": list(entry.allowed_domains),
            "allowed_methods": list(entry.allowed_methods), "allowed_paths": list(entry.allowed_paths),
            "approval_mode": approval_mode_for(entry), "rpm": rpm, "install": install_id}
