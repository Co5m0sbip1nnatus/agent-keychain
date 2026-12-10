"""
macOS Secure Enclave approver (experimental).

The private key lives in the Secure Enclave with access control
``[.privateKeyUsage, .biometryCurrentSet]``: the only way to produce a
signature is a successful Touch ID / Face ID through a *fresh* LAContext,
so the signature is the human's approval. The key's encrypted blob
(`SecKeyCopyExternalRepresentation` of an SE key) is stored in a 0600 file;
it is useless anywhere but inside this device's enclave and without the
enrolled biometry, so the agent's account reading it gains nothing.

The native part is a small Swift program (``secure_enclave.swift``) with two
commands: ``keygen BLOB`` prints the X9.63 public key as hex, and
``sign BLOB STATEMENT_FILE`` prompts biometry and prints a DER ECDSA
signature as hex. Compiled with ``swiftc`` at install into a root-owned
location; the Python side only shells out.

Experimental until the signer is exercised on real machines: keychain-free
SE blob handling, fresh prompting per approval, and MCP timeouts.
"""

import os
import shutil
import subprocess
import tempfile
from typing import Optional

from agent_keychain.helper.approval import public_key_from_x963

KIND = "secure-enclave"
SOURCE = os.path.join(os.path.dirname(__file__), "secure_enclave.swift")


def build_signer(output: str) -> str:
    """Compile the Swift signer with swiftc. Returns the binary path."""
    swiftc = shutil.which("swiftc")
    if not swiftc:
        raise FileNotFoundError("swiftc not found; install the Xcode command line tools (xcode-select --install)")
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    subprocess.run([swiftc, "-O", "-o", output, SOURCE, "-framework", "CryptoKit", "-framework",
                    "LocalAuthentication", "-framework", "Foundation"], check=True)
    os.chmod(output, 0o755)
    return output


class SecureEnclaveApprover:
    kind = KIND

    def __init__(self, signer: str, blob_path: str, approver_id: Optional[str] = None,
                 policy: str = "biometry"):
        self.signer = signer
        self.blob_path = blob_path
        self.approver_id = approver_id
        # what unlocks the key: "presence" = Touch ID or the login password,
        # "biometry" = fingerprints only (keys made before the choice existed)
        self.policy = policy

    @classmethod
    def generate(cls, signer: str, blob_path: str, policy: str = "presence") -> "SecureEnclaveApprover":
        os.makedirs(os.path.dirname(os.path.abspath(blob_path)), mode=0o700, exist_ok=True)
        # An older signer would ignore the extra argument and quietly make a
        # fingerprint-only key: ask first.
        if subprocess.run([signer, "supports", policy], capture_output=True).returncode != 0:
            raise OSError("the installed approval signer is too old for this; reinstall the helper")
        out = subprocess.run([signer, "keygen", blob_path, policy], capture_output=True, text=True, check=True)
        approver = cls(signer, blob_path, policy=policy)
        approver._pub_hex = out.stdout.strip()
        os.chmod(blob_path, 0o600)
        return approver

    def public_key_pem(self) -> str:
        pub_hex = getattr(self, "_pub_hex", None)
        if not pub_hex:
            out = subprocess.run([self.signer, "pubkey", self.blob_path], capture_output=True, text=True, check=True)
            pub_hex = out.stdout.strip()
        return public_key_from_x963(bytes.fromhex(pub_hex))

    def sign(self, statement: bytes, summary: str = "") -> bytes:
        with tempfile.NamedTemporaryFile(prefix="akc-stmt-", delete=False) as f:
            f.write(statement)
            path = f.name
        try:
            # the signer derives the biometric prompt from the statement itself
            out = subprocess.run([self.signer, "sign", self.blob_path, path], capture_output=True, text=True)
        finally:
            os.unlink(path)
        if out.returncode != 0:
            raise PermissionError(f"biometric approval failed or was cancelled: {out.stderr.strip()[:200]}")
        return bytes.fromhex(out.stdout.strip())
