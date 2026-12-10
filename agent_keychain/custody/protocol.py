"""
Messages between the helper/worker and the custodian, inside mutually
authenticated TLS. Framing: 4-byte big-endian length + UTF-8 JSON, one
request per connection, bounded.

Operations:
  hello                       -> {custodian_id, protocol, policy_version}
  store_share                 {credential_id, name, epoch, k2_hex, policy}      (pairing-trusted helper only)
  release                     {credential_id, epoch, credential_version, request_id, nonce, expires,
                               effective_request (descriptor fields), digest, approval?} -> {k2_hex}
  refresh_prepare             {credential_id, epoch, mask_hex} -> {staged_epoch}
  refresh_commit              {credential_id, epoch}
  policy_set                  {credential_id, policy}
  approver_add                {approver_id, public_key_pem, kind}
  approver_revoke             {approver_id}
  forget                      {credential_id}
  log                         {limit} -> entries (never shares)
"""

import json
import struct
from typing import Any, Optional

PROTOCOL_VERSION = 1
MAX_FRAME = 4 * 1024 * 1024
RELEASE_TTL = 60                     # a release request is valid this long
OPS = {"hello", "store_share", "release", "refresh_prepare", "refresh_commit", "refresh_abort", "refresh_ack", "policy_set",
       "approver_add", "approver_revoke", "forget", "log"}


class CustodyError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def frame(obj: Any) -> bytes:
    data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise CustodyError("frame_too_large", "message too large")
    return struct.pack(">I", len(data)) + data


def recv_frame(sock) -> Optional[dict]:
    head = _recv_exact(sock, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n > MAX_FRAME:
        raise CustodyError("frame_too_large", f"frame of {n} bytes exceeds limit")
    data = _recv_exact(sock, n)
    if data is None:
        raise CustodyError("bad_frame", "truncated frame")
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise CustodyError("bad_frame", "malformed frame")


def _recv_exact(sock, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


async def read_frame_async(reader) -> Optional[dict]:
    head = await reader.readexactly(4) if not reader.at_eof() else b""
    if len(head) < 4:
        return None
    (n,) = struct.unpack(">I", head)
    if n > MAX_FRAME:
        raise CustodyError("frame_too_large", f"frame of {n} bytes exceeds limit")
    data = await reader.readexactly(n)
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise CustodyError("bad_frame", "malformed frame")
