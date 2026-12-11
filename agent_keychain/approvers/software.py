"""
Software approver — demo only.

An Ed25519 key in a 0600 file under the user's account. It exercises the full
approval protocol (statement display, signature, enrollment) on any OS, which
is what tests and the Linux fallback need, but it is **not** a human-presence
gate: code running as the user can read the key and sign without asking. The
helper records the kind so `agent-keychain approver list` and the audit log
say so.
"""

import os
import sys
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

KIND = "software"


class SoftwareApprover:
    kind = KIND

    def __init__(self, key_path: str, approver_id: Optional[str] = None, confirm=None):
        self.key_path = key_path
        self.approver_id = approver_id
        self._confirm = confirm   # callable(summary) -> bool; None = terminal prompt

    @classmethod
    def generate(cls, key_path: str) -> "SoftwareApprover":
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        os.makedirs(os.path.dirname(os.path.abspath(key_path)), mode=0o700, exist_ok=True)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        return cls(key_path)

    def _key(self) -> ed25519.Ed25519PrivateKey:
        with open(self.key_path, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError("approver key is not Ed25519")
        return key

    def public_key_pem(self) -> str:
        return self._key().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def sign(self, statement: bytes, summary: str = "") -> bytes:
        confirm = self._confirm or _terminal_confirm
        if not confirm(summary):
            raise PermissionError("approval declined")
        return self._key().sign(statement)


def _terminal_confirm(summary: str) -> bool:
    if not sys.stdin.isatty():
        return False
    print("\nApprove?  " + summary)
    print("(demo software approver: this prompt is NOT a human-presence proof)")
    try:
        answer = input("type 'yes' to approve: ").strip().lower()
    except EOFError:
        return False
    return answer == "yes"
