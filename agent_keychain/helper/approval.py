"""
Human approval: statements, approver keys, pending challenges.

The helper never trusts a client's word that a human agreed. It issues a
*challenge* — the exact bytes to be signed, in a strict, versioned, line-based
encoding any approver (the macOS Secure Enclave signer, a phone, the demo
software key) can parse and display — and accepts only a signature over those
bytes by a registered approver key. Producing that signature is the human
act: with a Secure Enclave key under ``.biometryCurrentSet`` access control,
Touch ID/Face ID is the only way to sign.

Kinds of statement:
  request        one exact outbound request (digest of the effective request)
  window         use of one credential for a bounded time
  policy_change  one exact administrative change (store, allow-domain, …)
  enrollment     adding or revoking an approver key

Encoding (UTF-8, one ``key=value`` per line, fixed order, integers only):

    agent-keychain-approval/v1
    kind=request
    install=<installation id>
    challenge=<32 hex bytes, one-use>
    approver=<approver id or * (any registered)>
    credential=<name>
    credential_version=<n>
    digest=<sha256 hex of the descriptor>
    summary=<percent-encoded human summary>
    issued=<unix seconds>
    expires=<unix seconds>

Digests are over a length-delimited *descriptor* of the effective request
(scheme, host, port, method, path+query, forwarded headers, body bytes,
credential name/version) or of the effective policy change (before/after).
"""

import hashlib
import json
import secrets
import sqlite3
import time
import urllib.parse
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

VERSION_LINE = "agent-keychain-approval/v1"
KINDS = ("request", "window", "policy_change", "enrollment")
CHALLENGE_TTL = 120          # seconds a pending challenge may be answered
MAX_PENDING = 32             # outstanding challenges, total
MAX_PENDING_PER_CREDENTIAL = 4

APPROVAL_MODES = ("quiet", "window", "per-request")


class ApprovalError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


# --- descriptors --------------------------------------------------------------------

def _ld(*parts: bytes) -> bytes:
    """Length-delimited concatenation: unambiguous whatever the parts contain."""
    out = b""
    for part in parts:
        out += len(part).to_bytes(4, "big") + part
    return out


def request_descriptor(credential: str, credential_version: int, method: str, url: str,
                       headers: dict, body: bytes) -> bytes:
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").encode("idna")
    port = str(u.port or (443 if u.scheme == "https" else 80)).encode()
    path_qs = (u.path or "/") + (("?" + u.query) if u.query else "")
    header_items = sorted((k.lower(), v) for k, v in (headers or {}).items())
    return _ld(b"request/v1", credential.encode(), str(credential_version).encode(), u.scheme.encode(), host, port,
               method.upper().encode(), path_qs.encode(), json.dumps(header_items, separators=(",", ":")).encode(),
               body or b"")


def request_summary(credential: str, method: str, url: str, body: bytes) -> str:
    """Human-readable, derived from the descriptor inputs only (never from the
    agent's prose): full host and port, escaped path and query, body size, and
    a short preview of JSON body fields when it is JSON."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or "?"
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        pass
    port = u.port or (443 if u.scheme == "https" else 80)
    # the path/query are shown exactly as they will be sent (their own percent
    # escapes preserved); only characters that could disturb the display are escaped
    def _visible(text: str) -> str:
        return "".join(ch if 0x20 <= ord(ch) < 0x7f else f"\\u{ord(ch):04x}" for ch in text)
    path = _visible(u.path or "/")
    query = ("?" + _visible(u.query)) if u.query else ""
    size = len(body or b"")
    preview = ""
    if body:
        try:
            obj = json.loads(body.decode("utf-8"))
            if isinstance(obj, dict):
                keys = sorted(str(k) for k in obj)[:8]
                preview = " body keys: " + ", ".join(keys)
        except (ValueError, UnicodeDecodeError):
            pass
    return f"{method.upper()} {u.scheme}://{host}:{port}{path}{query} using '{credential}' ({size} bytes){preview}"


def change_descriptor(op: str, args: dict, before: Optional[dict]) -> bytes:
    canon_args = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode()
    canon_before = json.dumps(before or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode()
    return _ld(b"change/v1", op.encode(), canon_args, canon_before)


SECRET_ARGS = ("secret", "new_secret", "public_key_pem")
MAX_SUMMARY = 400     # the Secure Enclave signer displays at most this much; never approve an unseen tail


def change_summary(op: str, args: dict) -> str:
    """Full, un-truncated description of the effective change. A change whose
    arguments cannot be shown completely is refused rather than approved on a
    partial display (a hidden tail could carry `allow-any`)."""
    if op == "set_audit_retention" and set(args) <= {"days"}:
        # read by a person on the approval prompt: say what will happen
        days = args.get("days")
        if days is None:
            return "set_audit_retention: never delete audit records"
        return (f"set_audit_retention: keep audit records for {days} days; "
                f"older records are deleted automatically")
    text = None
    if op == "set_rate_limit" and set(args) <= {"name", "per_minute"}:
        key = json.dumps(str(args.get("name")), ensure_ascii=True)
        text = (f"set_rate_limit: let {key} make up to {args['per_minute']} requests a minute" if args.get("per_minute")
                else f"set_rate_limit: remove the rate limit of {key}; it may then make any number of requests")
    elif op == "set_domains" and set(args) == {"name", "allowed_domains"} and isinstance(args["allowed_domains"], list):
        key = json.dumps(str(args["name"]), ensure_ascii=True)
        where = ", ".join(json.dumps(str(d), ensure_ascii=True)[1:-1] for d in args["allowed_domains"]) or "nowhere"
        text = f"set_domains: {key} may be sent to: {where}"
    if text is not None:
        if len(text) > MAX_SUMMARY:
            raise ApprovalError("too_large_to_display",
                                f"this change is too large to show completely for approval ({len(text)} chars); "
                                f"make it in smaller steps")
        return text
    shown = {k: v for k, v in args.items() if k not in SECRET_ARGS}
    for k in SECRET_ARGS:
        if k in args:
            shown[k] = "<provided>"
    text = f"{op} " + json.dumps(shown, sort_keys=True, ensure_ascii=True, default=str)
    if len(text) > MAX_SUMMARY:
        raise ApprovalError("too_large_to_display",
                            f"this change is too large to show completely for approval ({len(text)} chars); "
                            f"split it into smaller changes")
    return text


def digest(descriptor: bytes) -> str:
    return hashlib.sha256(descriptor).hexdigest()


# --- statements -----------------------------------------------------------------------

@dataclass
class Statement:
    kind: str
    install: str
    challenge: str
    approver: str
    credential: str
    credential_version: int
    digest: str
    summary: str
    issued: int
    expires: int

    def encode(self) -> bytes:
        if self.kind not in KINDS:
            raise ApprovalError("bad_kind", f"unknown statement kind {self.kind}")
        lines = [VERSION_LINE,
                 f"kind={self.kind}", f"install={self.install}", f"challenge={self.challenge}",
                 f"approver={self.approver}", f"credential={_field(self.credential)}",
                 f"credential_version={int(self.credential_version)}", f"digest={self.digest}",
                 f"summary={urllib.parse.quote(self.summary, safe='')}",
                 f"issued={int(self.issued)}", f"expires={int(self.expires)}"]
        return ("\n".join(lines) + "\n").encode("utf-8")

    @staticmethod
    def decode(data: bytes) -> "Statement":
        text = data.decode("utf-8")
        lines = text.split("\n")
        if not lines or lines[0] != VERSION_LINE or lines[-1] != "":
            raise ApprovalError("bad_statement", "unsupported statement version or framing")
        fields = {}
        order = ["kind", "install", "challenge", "approver", "credential", "credential_version", "digest",
                 "summary", "issued", "expires"]
        body = lines[1:-1]
        if len(body) != len(order):
            raise ApprovalError("bad_statement", "statement has the wrong number of fields")
        for expected, line in zip(order, body):
            key, sep, value = line.partition("=")
            if not sep or key != expected:
                raise ApprovalError("bad_statement", f"expected field {expected}")
            fields[key] = value
        return Statement(kind=fields["kind"], install=fields["install"], challenge=fields["challenge"],
                         approver=fields["approver"], credential=fields["credential"],
                         credential_version=int(fields["credential_version"]), digest=fields["digest"],
                         summary=urllib.parse.unquote(fields["summary"]), issued=int(fields["issued"]),
                         expires=int(fields["expires"]))


def _field(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise ApprovalError("bad_statement", "field contains a line break")
    return value


# --- approvers ---------------------------------------------------------------------------

KEY_KINDS = ("secure-enclave", "software", "phone")


@dataclass
class Approver:
    id: str
    label: str
    kind: str
    algorithm: str          # "ecdsa-p256" | "ed25519"
    public_key_pem: str
    created_at: float
    revoked_at: Optional[float] = None

    @property
    def active(self) -> bool:
        return self.revoked_at is None


def load_public_key(pem: str):
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    if isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise ApprovalError("bad_key", "only P-256 ECDSA keys are accepted")
        return key, "ecdsa-p256"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return key, "ed25519"
    raise ApprovalError("bad_key", "unsupported key type")


def public_key_from_x963(raw: bytes) -> str:
    """Secure Enclave keys export as X9.63 (0x04 || X || Y); return PEM."""
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def verify_signature(approver: Approver, statement_bytes: bytes, signature: bytes) -> None:
    key, alg = load_public_key(approver.public_key_pem)
    if alg != approver.algorithm:
        raise ApprovalError("bad_key", "approver key algorithm mismatch")
    try:
        if alg == "ecdsa-p256":
            key.verify(signature, statement_bytes, ec.ECDSA(hashes.SHA256()))     # DER signature
        else:
            key.verify(signature, statement_bytes)
    except InvalidSignature:
        raise ApprovalError("bad_signature", "signature does not verify against the registered approver key")


# --- pending challenges (persisted) --------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvers (
    id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, algorithm TEXT NOT NULL,
    public_key_pem TEXT NOT NULL, created_at REAL NOT NULL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, credential TEXT NOT NULL, statement BLOB NOT NULL,
    summary TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
    status TEXT NOT NULL, decided_at REAL, approver TEXT, consumed INTEGER NOT NULL DEFAULT 0,
    signature BLOB
);
CREATE TABLE IF NOT EXISTS install (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class ApprovalStore:
    """Approver keys and challenges, in the gateway registry's SQLite file."""

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        conn.executescript(_SCHEMA)
        row = conn.execute("SELECT v FROM install WHERE k = 'id'").fetchone()
        if row is None:
            conn.execute("INSERT INTO install (k, v) VALUES ('id', ?)", (secrets.token_hex(8),))
            row = conn.execute("SELECT v FROM install WHERE k = 'id'").fetchone()
        self.install_id = row[0]

    # approvers
    def register(self, label: str, kind: str, public_key_pem: str) -> Approver:
        if kind not in KEY_KINDS:
            raise ApprovalError("bad_kind", f"approver kind must be one of {', '.join(KEY_KINDS)}")
        _, alg = load_public_key(public_key_pem)
        approver = Approver(id=secrets.token_hex(6), label=label[:64], kind=kind, algorithm=alg,
                            public_key_pem=public_key_pem, created_at=time.time())
        self._conn.execute("INSERT INTO approvers (id, label, kind, algorithm, public_key_pem, created_at) "
                           "VALUES (?, ?, ?, ?, ?, ?)",
                           (approver.id, approver.label, approver.kind, approver.algorithm, approver.public_key_pem,
                            approver.created_at))
        return approver

    def revoke(self, approver_id: str) -> bool:
        return self._conn.execute("UPDATE approvers SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                                  (time.time(), approver_id)).rowcount == 1

    def approvers(self, include_revoked: bool = False) -> list[Approver]:
        q = "SELECT * FROM approvers" + ("" if include_revoked else " WHERE revoked_at IS NULL")
        return [Approver(**dict(r)) for r in self._conn.execute(q)]

    def get_approver(self, approver_id: str) -> Optional[Approver]:
        r = self._conn.execute("SELECT * FROM approvers WHERE id = ?", (approver_id,)).fetchone()
        return Approver(**dict(r)) if r else None

    def has_active_approver(self) -> bool:
        return self._conn.execute("SELECT 1 FROM approvers WHERE revoked_at IS NULL LIMIT 1").fetchone() is not None

    # challenges
    def create(self, kind: str, credential: str, credential_version: int, digest_hex: str, summary: str,
               ttl: int = CHALLENGE_TTL, now: Optional[float] = None) -> dict:
        now = time.time() if now is None else now
        self.expire(now)
        total = self._conn.execute("SELECT COUNT(*) FROM challenges WHERE status = 'pending'").fetchone()[0]
        if total >= MAX_PENDING:
            raise ApprovalError("too_many_pending", "too many approvals are already waiting; decide or deny them first")
        per = self._conn.execute("SELECT COUNT(*) FROM challenges WHERE status = 'pending' AND credential = ?",
                                 (credential,)).fetchone()[0]
        if per >= MAX_PENDING_PER_CREDENTIAL:
            raise ApprovalError("too_many_pending", f"too many approvals waiting for '{credential}'")
        # identical pending request: coalesce
        same = self._conn.execute("SELECT id FROM challenges WHERE status = 'pending' AND kind = ? AND credential = ? "
                                  "AND summary = ? AND statement LIKE ?", (kind, credential, summary,
                                                                            f"%digest={digest_hex}%")).fetchone()
        if same:
            return self.get(same[0])
        challenge_id = secrets.token_hex(16)
        stmt = Statement(kind=kind, install=self.install_id, challenge=challenge_id, approver="*",
                         credential=credential, credential_version=credential_version, digest=digest_hex,
                         summary=summary, issued=int(now), expires=int(now + ttl))
        self._conn.execute("INSERT INTO challenges (id, kind, credential, statement, summary, created_at, expires_at, status)"
                           " VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')",
                           (challenge_id, kind, credential, stmt.encode(), summary, now, now + ttl))
        return self.get(challenge_id)

    def get(self, challenge_id: str) -> Optional[dict]:
        r = self._conn.execute("SELECT * FROM challenges WHERE id = ?", (challenge_id,)).fetchone()
        if r is None:
            return None
        return _row(r)

    def latest_window_approval(self, credential: str, now: Optional[float] = None) -> Optional[dict]:
        """The most recent approved window statement still within its window,
        as a proof the custodian can verify (statement + signature + approver)."""
        now = time.time() if now is None else now
        r = self._conn.execute("SELECT * FROM challenges WHERE kind = 'window' AND credential = ? AND status = 'approved' "
                               "ORDER BY decided_at DESC LIMIT 1", (credential,)).fetchone()
        if r is None or r["signature"] is None:
            return None
        return proof_of(_row(r))

    def pending(self, now: Optional[float] = None) -> list[dict]:
        self.expire(now)
        rows = self._conn.execute("SELECT * FROM challenges WHERE status = 'pending' ORDER BY created_at").fetchall()
        return [_row(r) for r in rows]

    def expire(self, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        self._conn.execute("UPDATE challenges SET status = 'expired', decided_at = ? WHERE status = 'pending' AND expires_at < ?",
                           (now, now))

    def abandon(self, challenge_id: str, now: Optional[float] = None) -> bool:
        """Nobody is waiting for this answer any more: a pending challenge
        ends here, so a signature that arrives later applies to nothing."""
        now = time.time() if now is None else now
        cur = self._conn.execute("UPDATE challenges SET status = 'expired', decided_at = ? "
                                 "WHERE id = ? AND status = 'pending'", (now, challenge_id))
        return cur.rowcount == 1

    def decide(self, challenge_id: str, approved: bool, approver_id: Optional[str], now: Optional[float] = None,
               signature: Optional[bytes] = None) -> dict:
        now = time.time() if now is None else now
        cur = self._conn.execute("UPDATE challenges SET status = ?, decided_at = ?, approver = ?, signature = ? "
                                 "WHERE id = ? AND status = 'pending'",
                                 ("approved" if approved else "denied", now, approver_id, signature, challenge_id))
        if cur.rowcount != 1:
            raise ApprovalError("not_pending", "challenge is not pending (already decided, expired or unknown)")
        return self.get(challenge_id)

    def consume(self, challenge_id: str) -> bool:
        """Mark a request approval as used — exactly once."""
        cur = self._conn.execute("UPDATE challenges SET consumed = 1 WHERE id = ? AND status = 'approved' AND consumed = 0",
                                 (challenge_id,))
        return cur.rowcount == 1

    def verify_and_decide(self, challenge_id: str, signature: bytes, statement_bytes: bytes, approver_id: str,
                          now: Optional[float] = None) -> dict:
        """Check everything the helper must check before accepting an approval:
        the challenge is pending and unexpired, the bytes signed are exactly
        the stored statement, the approver is registered and active, the
        signature verifies. Then decide."""
        now = time.time() if now is None else now
        record = self.get(challenge_id)
        if record is None or record["status"] != "pending":
            raise ApprovalError("not_pending", "challenge is not pending")
        if record["expires_at"] < now:
            self.expire(now)
            raise ApprovalError("expired", "challenge expired before it was approved")
        if statement_bytes != record["statement"].encode("utf-8"):
            raise ApprovalError("statement_mismatch", "signed bytes differ from the helper's challenge")
        approver = self.get_approver(approver_id)
        if approver is None or not approver.active:
            raise ApprovalError("unknown_approver", "approver is not registered or has been revoked")
        verify_signature(approver, statement_bytes, signature)
        return self.decide(challenge_id, True, approver_id, now, signature=signature)


def statement_of(record: dict) -> Statement:
    return Statement.decode(record["statement"].encode("utf-8"))


def _row(r) -> dict:
    import base64
    d = dict(r)
    d["statement"] = bytes(d["statement"]).decode("utf-8")
    sig = d.pop("signature", None)
    d["signature_b64"] = base64.b64encode(bytes(sig)).decode() if sig else None
    return d


def proof_of(record: dict) -> Optional[dict]:
    """What a custodian needs to verify an approval independently."""
    import base64
    if not record or not record.get("signature_b64") or not record.get("approver"):
        return None
    return {"statement_b64": base64.b64encode(record["statement"].encode("utf-8")).decode(),
            "signature_b64": record["signature_b64"], "approver_id": record["approver"]}


def approval_mode_for(entry, profile=None) -> str:
    """Effective approval mode: explicit setting, else legacy require_approval ->
    window, else quiet."""
    mode = getattr(entry, "approval_mode", None)
    if mode in APPROVAL_MODES:
        return mode
    if getattr(entry, "require_approval", False):
        return "window"
    return "quiet"
