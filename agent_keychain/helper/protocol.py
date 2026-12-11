"""
Control-socket protocol between the helper daemon and its clients.

Framing: 4-byte big-endian length + UTF-8 JSON (the worker's format). One
request per connection: the client sends ``{"v": 1, "op": ..., "args": {...}}``
and reads frames until ``{"t": "end"}`` or ``{"t": "error"}``. Most
operations answer with a single ``{"t": "result", "data": ...}`` before
``end``; ``http_request`` streams ``headers`` / ``body`` frames.

Every size is bounded so a misbehaving client cannot exhaust the daemon.
"""

import json
import struct
from dataclasses import dataclass
from typing import Any, Optional

PROTOCOL_VERSION = 1

MAX_REQUEST_FRAME = 9 * 1024 * 1024       # a request carrying up to 8 MiB of text/body
MAX_RESPONSE_FRAME = 17 * 1024 * 1024     # a single result frame (redacted text, response body)
MAX_RESPONSE_TOTAL = 32 * 1024 * 1024
REQUEST_DEADLINE = 600                    # seconds, long streams included

# Operations. The authorization table in authz.py decides who may call each.
OPS = {
    "hello", "list", "get", "fingerprints_count", "lookup_by_fingerprint",
    "http_request", "redact", "is_surrogate", "alert", "observe", "announce", "connections",
    "audit", "audit_summary", "audit_retention", "set_audit_retention", "alerts", "ack_alerts", "keys", "revoke_key", "revoke",
    "store", "delete", "rotate", "grant", "set_scope", "allow_domain", "set_domains", "set_rate_limit",
    "set_budget", "set_disabled",
    "issue_surrogate", "backfill",
    "pending_approvals", "approve", "deny", "approvers", "register_approver", "revoke_approver",
    "set_approval_mode", "wait_approval",
    "split", "unsplit", "custody_pair", "custodians", "custody_sync", "custody_refresh",
}


class ProtocolError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Request:
    op: str
    args: dict
    version: int = PROTOCOL_VERSION
    refusal: Optional[tuple] = None     # (code, message, status) set by the daemon's authorizer
    refusal_static: bool = False        # the refusal message is fixed text (safe to log)

    def encode(self) -> bytes:
        return frame({"v": self.version, "op": self.op, "args": self.args})

    @staticmethod
    def decode(data: bytes) -> "Request":
        try:
            obj = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProtocolError("bad_request", f"malformed request: {type(exc).__name__}")
        if not isinstance(obj, dict) or obj.get("v") != PROTOCOL_VERSION:
            raise ProtocolError("version_mismatch",
                                f"protocol v{obj.get('v') if isinstance(obj, dict) else '?'} not supported "
                                f"(daemon speaks v{PROTOCOL_VERSION}); update agent-keychain on both sides")
        op = obj.get("op")
        if not isinstance(op, str):                    # a list or dict is unhashable: no set lookup before this
            raise ProtocolError("bad_request", "op must be a string")
        if op not in OPS:
            raise ProtocolError("unknown_op", f"unknown operation {op[:60]!r}")
        args = obj.get("args") or {}
        if not isinstance(args, dict):
            raise ProtocolError("bad_request", "args must be an object")
        return Request(op=op, args=args)


def frame(obj: Any) -> bytes:
    data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return struct.pack(">I", len(data)) + data


def result(data: Any) -> bytes:
    return frame({"t": "result", "data": data})


def end() -> bytes:
    return frame({"t": "end"})


def error(code: str, message: str, status: Optional[int] = None) -> bytes:
    payload = {"t": "error", "code": code, "message": message}
    if status is not None:
        payload["status"] = status
    return frame(payload)


async def read_frame(reader, limit: int) -> Optional[dict]:
    """Read one frame from an asyncio StreamReader; None at clean EOF."""
    head = await reader.readexactly(4) if not reader.at_eof() else b""
    if len(head) < 4:
        return None
    (n,) = struct.unpack(">I", head)
    if n > limit:
        raise ProtocolError("frame_too_large", f"frame of {n} bytes exceeds limit {limit}")
    data = await reader.readexactly(n)
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProtocolError("bad_frame", f"malformed frame: {type(exc).__name__}")


def read_frame_sync(sock, limit: int) -> Optional[dict]:
    """Blocking frame read on a plain socket (CLI / hook clients)."""
    head = _recv_exact(sock, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n > limit:
        raise ProtocolError("frame_too_large", f"frame of {n} bytes exceeds limit {limit}")
    data = _recv_exact(sock, n)
    if data is None:
        raise ProtocolError("bad_frame", "truncated frame")
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProtocolError("bad_frame", f"malformed frame: {type(exc).__name__}")


def _recv_exact(sock, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None if not buf else buf
        buf += chunk
    return buf
