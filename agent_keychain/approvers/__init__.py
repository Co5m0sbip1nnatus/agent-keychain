"""
Approver backends: the device-side half of human approval.

An approver holds a private key whose use *is* the human act, and signs the
helper's challenge statements with it:

  * ``secure_enclave`` (macOS) — a P-256 key created inside the Secure Enclave
    with ``.biometryCurrentSet`` access control; every signature requires
    Touch ID / Face ID through a fresh LAContext. Implemented by a small Swift
    program (``secure_enclave.swift``) compiled at install.
  * ``software`` (any OS, **demo only**) — an Ed25519 key in a 0600 file in the
    user's account plus a terminal confirmation. Anything running as the user
    can read that key, so it demonstrates the protocol but is not a human-
    presence gate; the helper labels it as such.

Both expose the same two operations: ``public_key_pem()`` for enrollment and
``sign(statement_bytes) -> signature_bytes`` for approval.
"""

import json
import os
from typing import Optional

CONFIG = os.path.expanduser("~/.agent-keychain/approver.json")


def config_path() -> str:
    return os.environ.get("AGENT_KEYCHAIN_APPROVER_CONFIG", CONFIG)


def load_config() -> Optional[dict]:
    try:
        with open(config_path()) as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) and cfg.get("kind") else None
    except (OSError, ValueError):
        return None


def save_config(cfg: dict) -> None:
    path = config_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)


def load_approver():
    """The configured approver backend, or None."""
    cfg = load_config()
    if cfg is None:
        return None
    if cfg["kind"] == "software":
        from agent_keychain.approvers.software import SoftwareApprover
        return SoftwareApprover(cfg["key_path"], approver_id=cfg.get("approver_id"))
    if cfg["kind"] == "secure-enclave":
        from agent_keychain.approvers.secure_enclave import SecureEnclaveApprover
        return SecureEnclaveApprover(cfg["signer"], cfg["blob_path"], approver_id=cfg.get("approver_id"),
                                     policy=cfg.get("policy") or "biometry")
    return None
