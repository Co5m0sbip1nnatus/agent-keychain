"""
Worker-side combine: fetch k2 for one attempt and rebuild the secret in memory.

Only the isolated worker calls this. The returned SecureString is scrubbed on
exit like any other retrieved secret. The full token exists in this process,
for this attempt, and nowhere else — the honest limit of split custody at rest.
"""

from typing import Optional

from agent_keychain.custody.client import CustodyClient
from agent_keychain.custody.share import combine
from agent_keychain.vault.secure_string import SecureString


def combine_for_request(entry, k1_hex: str, method: str, url: str, headers: dict, body: bytes,
                        approval: Optional[dict]) -> SecureString:
    from agent_keychain.helper import approval as A
    client = CustodyClient.for_custodian(entry.split_custodian)
    drain_pending(entry.split_custodian, client)
    digest = A.digest(A.request_descriptor(entry.name, entry.version, method, url, headers or {}, body or b""))
    k2 = client.release(entry.split_credential_id, entry.share_epoch, entry.version, method, url, headers or {},
                        body or b"", digest, approval)
    k1 = bytes.fromhex(k1_hex)
    if len(k1) != len(k2):
        raise ValueError("share length mismatch")
    secret = combine(k1, k2)
    return SecureString(secret.decode("utf-8"))


def drain_pending(custodian_id: str, client: Optional[CustodyClient] = None) -> None:
    """Deliver security-relevant operations (approver revocations, policy
    updates) that could not reach the custodian when they happened. A release
    is refused while any remain: the custodian must not act on stale trust."""
    from agent_keychain.custody.protocol import CustodyError
    from agent_keychain.gateway.registry import Registry
    registry = Registry()
    try:
        pending = registry.custody_pending(custodian_id)
        if not pending:
            return
        client = client or CustodyClient.for_custodian(custodian_id)
        for item in pending:
            try:
                client.call(item["op"], **item["args"])
                registry.custody_pending_done(item["id"])
            except CustodyError as exc:
                if exc.code in ("unknown_credential", "not_owner"):
                    registry.custody_pending_done(item["id"])     # nothing left to protect
                else:
                    raise CustodyError("custodian_out_of_sync",
                                       f"a pending {item['op']} has not reached the custodian ({exc.code}); refusing release")
    finally:
        registry.close()
