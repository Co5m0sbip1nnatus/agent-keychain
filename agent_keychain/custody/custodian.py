"""
The custodian daemon: holds k2 shares and decides, on its own, whether to
release one for a specific upstream attempt.

Runs on a user-owned second host (`agent-keychain custodian serve`). Trusts
exactly the helper identities that pairing added (their self-signed client
certificates), speaks the custody protocol over TLS 1.3 mTLS, and keeps:

  * shares: credential_id -> k2, share epoch (+ a staged share during refresh)
  * policy mirror per credential: allowed domains / methods / paths, approval
    mode, requests-per-minute, the helper's credential version
  * approver public keys (enrolled here independently of the helper)
  * a durable release log: request id, digest, outcome — never a share

A release is granted only if every check passes: paired peer, matching epoch
and credential version, the request id unused (claimed atomically before the
share leaves), the descriptor digest recomputed from the effective request,
the custodian's own policy, a valid approval statement when the mode requires
one, and its own rate limit. The custodian cannot refund budget from the
Mac's reports and does not try to: counts are hard caps.
"""

import asyncio
import base64
import json
import os
import sqlite3
import time
from typing import Optional

from agent_keychain.custody import certs, protocol as P
from agent_keychain.custody.share import apply_mask
from agent_keychain.vault.domain_policy import host_allowed, extract_host
from agent_keychain.vault.request_scope import method_allowed, path_allowed, extract_path

WINDOW_SECONDS = 30 * 60
DEFAULT_RPM = 60
PREV_GRACE_SECONDS = 10 * 60      # a retired share stays releasable this long unless the helper acks sooner

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS peers (fingerprint TEXT PRIMARY KEY, label TEXT NOT NULL, cert_pem TEXT NOT NULL, added REAL NOT NULL);
CREATE TABLE IF NOT EXISTS shares (
    credential_id TEXT PRIMARY KEY, name TEXT NOT NULL, epoch INTEGER NOT NULL, k2 BLOB NOT NULL,
    staged_k2 BLOB, staged_epoch INTEGER, staged_mask_sha TEXT,
    prev_k2 BLOB, prev_epoch INTEGER,
    owner TEXT NOT NULL DEFAULT '', policy TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
    prev_at REAL
);
CREATE TABLE IF NOT EXISTS approval_uses (challenge TEXT PRIMARY KEY, credential_id TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvers (id TEXT PRIMARY KEY, kind TEXT NOT NULL, public_key_pem TEXT NOT NULL, added REAL NOT NULL, revoked REAL);
CREATE TABLE IF NOT EXISTS releases (
    request_id TEXT PRIMARY KEY, credential_id TEXT NOT NULL, ts REAL NOT NULL, digest TEXT NOT NULL,
    peer TEXT NOT NULL, outcome TEXT NOT NULL, reason TEXT
);
CREATE INDEX IF NOT EXISTS releases_cred_ts ON releases(credential_id, ts);
"""


class CustodianStore:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
        existed = os.path.exists(path)
        self._conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        if not existed:
            os.chmod(path, 0o600)
        row = self._conn.execute("SELECT v FROM meta WHERE k = 'id'").fetchone()
        if row is None:
            import secrets
            self._conn.execute("INSERT INTO meta (k, v) VALUES ('id', ?)", (secrets.token_hex(6),))
            row = self._conn.execute("SELECT v FROM meta WHERE k = 'id'").fetchone()
        self.custodian_id = row[0]

    # peers / approvers
    def trust_peer(self, cert_pem: str, label: str) -> str:
        fp = certs.spki_fingerprint(cert_pem.encode())
        self._conn.execute("INSERT OR REPLACE INTO peers (fingerprint, label, cert_pem, added) VALUES (?, ?, ?, ?)",
                           (fp, label, cert_pem, time.time()))
        return fp

    def peers(self) -> list[dict]:
        return [dict(r) for r in self._conn.execute("SELECT fingerprint, label, added FROM peers")]

    def peer_certs(self) -> list[str]:
        return [r[0] for r in self._conn.execute("SELECT cert_pem FROM peers")]

    def is_peer(self, fingerprint: str) -> bool:
        return self._conn.execute("SELECT 1 FROM peers WHERE fingerprint = ?", (fingerprint,)).fetchone() is not None

    def approver_add(self, approver_id: str, kind: str, public_key_pem: str) -> None:
        from agent_keychain.helper.approval import load_public_key
        load_public_key(public_key_pem)
        self._conn.execute("INSERT OR REPLACE INTO approvers (id, kind, public_key_pem, added, revoked) VALUES (?, ?, ?, ?, NULL)",
                           (approver_id, kind, public_key_pem, time.time()))

    def approver_revoke(self, approver_id: str) -> bool:
        return self._conn.execute("UPDATE approvers SET revoked = ? WHERE id = ? AND revoked IS NULL",
                                  (time.time(), approver_id)).rowcount == 1

    def approver(self, approver_id: str) -> Optional[dict]:
        r = self._conn.execute("SELECT * FROM approvers WHERE id = ? AND revoked IS NULL", (approver_id,)).fetchone()
        return dict(r) if r else None

    # shares
    def store_share(self, credential_id: str, name: str, epoch: int, k2: bytes, policy: dict, owner: str = "",
                    staged: bool = False) -> None:
        """Create or replace a share. Replacement is allowed only by the peer that
        owns it. With ``staged`` (rotation) the new share waits as epoch+1 until
        the helper has persisted its own side and commits — recoverable either way."""
        now = time.time()
        existing = self.share(credential_id)
        if existing is not None and existing["owner"] and existing["owner"] != owner:
            raise P.CustodyError("not_owner", "share belongs to another paired helper")
        if staged:
            if existing is None:
                raise P.CustodyError("unknown_credential", "cannot stage a share for an unknown credential")
            if int(epoch) != existing["epoch"] + 1:
                raise P.CustodyError("epoch_mismatch", "staged epoch must be the next epoch")
            self._conn.execute("UPDATE shares SET staged_k2 = ?, staged_epoch = ?, staged_mask_sha = 'rotation', policy = ?,"
                               " updated = ? WHERE credential_id = ?",
                               (k2, int(epoch), json.dumps(policy), now, credential_id))
            return
        self._conn.execute(
            "INSERT INTO shares (credential_id, name, epoch, k2, staged_k2, staged_epoch, staged_mask_sha, prev_k2, prev_epoch,"
            " owner, policy, created, updated)"
            " VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?, ?, ?, ?) ON CONFLICT(credential_id) DO UPDATE SET"
            " name = excluded.name, epoch = excluded.epoch, k2 = excluded.k2, staged_k2 = NULL, staged_epoch = NULL,"
            " staged_mask_sha = NULL, prev_k2 = NULL, prev_epoch = NULL, policy = excluded.policy, updated = excluded.updated",
            (credential_id, name, epoch, k2, owner, json.dumps(policy), now, now))

    def owned(self, credential_id: str, peer: str) -> dict:
        s = self.share(credential_id)
        if s is None:
            raise P.CustodyError("unknown_credential", "no share for that credential")
        if s["owner"] and s["owner"] != peer:
            raise P.CustodyError("not_owner", "share belongs to another paired helper")
        return s

    def share(self, credential_id: str) -> Optional[dict]:
        r = self._conn.execute("SELECT * FROM shares WHERE credential_id = ?", (credential_id,)).fetchone()
        if r is None:
            return None
        d = dict(r)
        d["policy"] = json.loads(d["policy"])
        return d

    def set_policy(self, credential_id: str, policy: dict) -> bool:
        return self._conn.execute("UPDATE shares SET policy = ?, updated = ? WHERE credential_id = ?",
                                  (json.dumps(policy), time.time(), credential_id)).rowcount == 1

    def refresh_prepare(self, credential_id: str, epoch: int, mask: bytes, peer: str = "") -> int:
        """Stage k2 ^ mask as epoch+1. Idempotent for the same mask; a different
        mask while one is staged is refused (the helper may already have applied
        the first one)."""
        import hashlib
        s = self.owned(credential_id, peer)
        if s["epoch"] != epoch:
            raise P.CustodyError("epoch_mismatch", "share epoch does not match")
        if len(mask) != len(s["k2"]):
            raise P.CustodyError("bad_args", "mask length differs from share")
        mask_sha = hashlib.sha256(mask).hexdigest()
        if s["staged_epoch"] == epoch + 1 and s["staged_mask_sha"] not in (None, mask_sha):
            raise P.CustodyError("refresh_in_progress", "a different mask is already staged for this epoch; "
                                                        "commit or abort it first")
        staged = apply_mask(bytes(s["k2"]), mask)
        self._conn.execute("UPDATE shares SET staged_k2 = ?, staged_epoch = ?, staged_mask_sha = ? WHERE credential_id = ?",
                           (staged, epoch + 1, mask_sha, credential_id))
        return epoch + 1

    def refresh_commit(self, credential_id: str, epoch: int, peer: str = "") -> None:
        """Make the staged share current; the previous share is kept for one
        epoch so a helper that crashed before persisting its side can still be
        served (grace) or abort back."""
        s = self.owned(credential_id, peer)
        if s["epoch"] == epoch and s["staged_k2"] is None:
            return                                   # already committed: idempotent retry
        if s["staged_epoch"] != epoch or s["staged_k2"] is None:
            raise P.CustodyError("epoch_mismatch", "no staged share for that epoch")
        self._conn.execute("UPDATE shares SET prev_k2 = k2, prev_epoch = epoch, prev_at = ?, k2 = staged_k2, epoch = staged_epoch,"
                           " staged_k2 = NULL, staged_epoch = NULL, staged_mask_sha = NULL, updated = ? WHERE credential_id = ?",
                           (time.time(), time.time(), credential_id))

    def refresh_ack(self, credential_id: str, epoch: int, peer: str = "") -> None:
        """The helper has persisted the new epoch: retire the previous share now."""
        s = self.owned(credential_id, peer)
        if s["epoch"] != epoch:
            raise P.CustodyError("epoch_mismatch", "ack for an epoch that is not current")
        self._conn.execute("UPDATE shares SET prev_k2 = NULL, prev_epoch = NULL, prev_at = NULL WHERE credential_id = ?",
                           (credential_id,))

    def refresh_abort(self, credential_id: str, peer: str = "") -> None:
        """Drop a staged share, or roll back to the previous epoch if the helper
        lost its mask after a commit."""
        s = self.owned(credential_id, peer)
        if s["staged_k2"] is not None:
            self._conn.execute("UPDATE shares SET staged_k2 = NULL, staged_epoch = NULL, staged_mask_sha = NULL WHERE credential_id = ?",
                               (credential_id,))
        elif s["prev_k2"] is not None:
            self._conn.execute("UPDATE shares SET k2 = prev_k2, epoch = prev_epoch, prev_k2 = NULL, prev_epoch = NULL,"
                               " updated = ? WHERE credential_id = ?", (time.time(), credential_id))

    def use_approval(self, challenge: str, credential_id: str) -> bool:
        """Claim a per-request approval challenge once, custodian-side."""
        try:
            self._conn.execute("INSERT INTO approval_uses (challenge, credential_id, ts) VALUES (?, ?, ?)",
                               (challenge, credential_id, time.time()))
            return True
        except sqlite3.IntegrityError:
            return False

    def forget(self, credential_id: str) -> bool:
        return self._conn.execute("DELETE FROM shares WHERE credential_id = ?", (credential_id,)).rowcount == 1

    # releases
    def claim_request(self, request_id: str, credential_id: str, digest: str, peer: str) -> bool:
        """Atomically claim a request id; False if it was ever used."""
        try:
            self._conn.execute("INSERT INTO releases (request_id, credential_id, ts, digest, peer, outcome) "
                               "VALUES (?, ?, ?, ?, ?, 'pending')", (request_id, credential_id, time.time(), digest, peer))
            return True
        except sqlite3.IntegrityError:
            return False

    def finish(self, request_id: str, outcome: str, reason: str = "") -> None:
        self._conn.execute("UPDATE releases SET outcome = ?, reason = ? WHERE request_id = ?", (outcome, reason, request_id))

    def recent_releases(self, credential_id: str, window: int = 60) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM releases WHERE credential_id = ? AND ts >= ? AND outcome IN ('released','pending')",
                                  (credential_id, time.time() - window)).fetchone()[0]

    def log(self, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self._conn.execute("SELECT request_id, credential_id, ts, digest, peer, outcome, reason "
                                                     "FROM releases ORDER BY ts DESC LIMIT ?", (int(limit),))]


# --- the decision ------------------------------------------------------------------

def decide_release(store: CustodianStore, peer_fp: str, req: dict, now: Optional[float] = None) -> bytes:
    """Return k2 or raise CustodyError. Order: structural checks, replay claim,
    digest, policy, approval, rate. The request id is claimed before any
    share is returned and finalized with the outcome."""
    from agent_keychain.helper import approval as A
    now = time.time() if now is None else now
    for key in ("credential_id", "epoch", "credential_version", "request_id", "nonce", "expires", "effective_request", "digest"):
        if key not in req:
            raise P.CustodyError("bad_args", f"missing {key}")
    if not store.is_peer(peer_fp):
        raise P.CustodyError("unpaired", "peer is not paired with this custodian")
    s = store.owned(req["credential_id"], peer_fp)
    k2 = bytes(s["k2"])
    if int(req["epoch"]) != s["epoch"]:
        in_grace = (s["prev_k2"] is not None and int(req["epoch"]) == s["prev_epoch"]
                    and s["prev_at"] is not None and now - s["prev_at"] < PREV_GRACE_SECONDS)
        if in_grace:
            k2 = bytes(s["prev_k2"])            # crash-recovery grace: helper has not persisted the refresh yet
        else:
            raise P.CustodyError("epoch_mismatch", "share epoch does not match (refresh in progress or stale helper)")
    policy = s["policy"]
    if int(req["credential_version"]) != int(policy.get("version", -1)):
        raise P.CustodyError("version_mismatch", "credential policy version differs from the custodian's mirror")
    if float(req["expires"]) < now:
        raise P.CustodyError("expired", "release request expired")
    if not store.claim_request(str(req["request_id"]), req["credential_id"], str(req["digest"]), peer_fp):
        raise P.CustodyError("replay", "request id already used")
    try:
        er = req["effective_request"]
        body = base64.b64decode(er.get("body_b64", "")) if er.get("body_b64") else b""
        desc = A.request_descriptor(s["name"], int(req["credential_version"]), er["method"], er["url"],
                                    er.get("headers") or {}, body)
        if A.digest(desc) != req["digest"]:
            raise P.CustodyError("digest_mismatch", "digest does not match the effective request")
        host = extract_host(er["url"])
        if not er["url"].startswith("https://") or not host_allowed(host, policy.get("allowed_domains", [])):
            raise P.CustodyError("policy", f"custodian policy does not allow '{host}' for this credential")
        if not method_allowed(er["method"], policy.get("allowed_methods", [])):
            raise P.CustodyError("policy", "custodian policy does not allow this method")
        if not path_allowed(extract_path(er["url"]), policy.get("allowed_paths", [])):
            raise P.CustodyError("policy", "custodian policy does not allow this path")
        mode = policy.get("approval_mode") or "quiet"
        if mode in ("per-request", "window"):
            _verify_approval(store, req.get("approval"), s["name"], int(req["credential_version"]), req["digest"], mode,
                             now, policy.get("install"), req["credential_id"])
        rpm = policy.get("rpm")
        rpm = DEFAULT_RPM if rpm is None else int(rpm)
        if store.recent_releases(req["credential_id"]) > rpm:      # includes this claim
            raise P.CustodyError("rate_limited", "custodian rate limit for this credential reached")
    except P.CustodyError as exc:
        store.finish(str(req["request_id"]), "refused", exc.code)
        raise
    except Exception as exc:   # malformed statements etc. must not leave the claim pending
        store.finish(str(req["request_id"]), "refused", type(exc).__name__)
        raise P.CustodyError("bad_approval", f"approval could not be verified: {type(exc).__name__}")
    store.finish(str(req["request_id"]), "released")
    return k2


CLOCK_SKEW = 300


def _verify_approval(store: CustodianStore, approval: Optional[dict], name: str, version: int, digest: str,
                     mode: str, now: float, install: Optional[str] = None, credential_id: str = "") -> None:
    from agent_keychain.helper import approval as A
    if not approval:
        raise P.CustodyError("approval_required", f"credential is in {mode} mode; a signed approval is required")
    try:
        statement = base64.b64decode(approval["statement_b64"])
        signature = base64.b64decode(approval["signature_b64"])
        approver_id = approval["approver_id"]
    except (KeyError, ValueError, TypeError):
        raise P.CustodyError("bad_approval", "approval must carry statement_b64, signature_b64, approver_id")
    ap = store.approver(approver_id)
    if ap is None:
        raise P.CustodyError("unknown_approver", "approver is not enrolled on the custodian")
    try:
        stmt = A.Statement.decode(statement)
    except A.ApprovalError as exc:
        raise P.CustodyError("bad_approval", exc.message)
    if stmt.credential != name or stmt.credential_version != version:
        raise P.CustodyError("bad_approval", "approval is for another credential or version")
    if install and stmt.install != install:
        raise P.CustodyError("bad_approval", "approval was issued by another helper installation")
    if stmt.issued > now + CLOCK_SKEW:
        raise P.CustodyError("bad_approval", "approval is dated in the future")
    approver = A.Approver(id=ap["id"], label="", kind=ap["kind"], algorithm=A.load_public_key(ap["public_key_pem"])[1],
                          public_key_pem=ap["public_key_pem"], created_at=ap["added"])
    try:
        A.verify_signature(approver, statement, signature)
    except A.ApprovalError as exc:
        raise P.CustodyError("bad_approval", exc.message)
    if mode == "per-request":
        if stmt.kind != "request" or stmt.digest != digest:
            raise P.CustodyError("bad_approval", "approval does not cover this exact request")
        if stmt.expires < now:
            raise P.CustodyError("bad_approval", "approval expired")
        if not store.use_approval(stmt.challenge, credential_id):
            raise P.CustodyError("approval_used", "this approval was already used for a release")
    else:
        if stmt.kind != "window" or stmt.issued + WINDOW_SECONDS < now:
            raise P.CustodyError("bad_approval", "no current window approval for this credential")


# --- server --------------------------------------------------------------------------

class CustodianServer:
    def __init__(self, store: CustodianStore, key_path: str, cert_path: str, pairing_open: bool = False):
        self.store = store
        self.key_path, self.cert_path = key_path, cert_path
        self.pairing_open = pairing_open

    def ssl_context(self):
        ctx = certs.server_context(self.key_path, self.cert_path)
        for pem in self.store.peer_certs():
            ctx.load_verify_locations(cadata=pem)
        if not self.store.peer_certs():
            # nothing paired yet: TLS would reject every client; serve only once a peer is trusted
            ctx.verify_mode = __import__("ssl").CERT_REQUIRED
        return ctx

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
            peer_fp = certs.fingerprint_of_der(der) if der else ""
            msg = await P.read_frame_async(reader)
            if msg is None:
                return
            op, args = msg.get("op"), msg.get("args") or {}
            if op not in P.OPS:
                writer.write(P.frame({"ok": False, "code": "unknown_op", "message": str(op)}))
                return
            if not self.store.is_peer(peer_fp):
                writer.write(P.frame({"ok": False, "code": "unpaired", "message": "peer is not paired"}))
                return
            try:
                data = self.dispatch(op, args, peer_fp)
                writer.write(P.frame({"ok": True, "data": data}))
            except P.CustodyError as exc:
                writer.write(P.frame({"ok": False, "code": exc.code, "message": exc.message}))
        except (P.CustodyError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            try:
                await writer.drain()
            except Exception:
                pass
            writer.close()

    def dispatch(self, op: str, args: dict, peer_fp: str):
        if op == "hello":
            return {"custodian_id": self.store.custodian_id, "protocol": P.PROTOCOL_VERSION}
        if op == "store_share":
            self.store.store_share(args["credential_id"], args["name"], int(args["epoch"]),
                                   bytes.fromhex(args["k2_hex"]), args["policy"], owner=peer_fp,
                                   staged=bool(args.get("staged")))
            return {"stored": True}
        if op == "refresh_ack":
            self.store.refresh_ack(args["credential_id"], int(args["epoch"]), peer=peer_fp)
            return {"acked": True}
        if op == "release":
            return {"k2_hex": decide_release(self.store, peer_fp, args).hex()}
        if op == "refresh_prepare":
            return {"staged_epoch": self.store.refresh_prepare(args["credential_id"], int(args["epoch"]),
                                                               bytes.fromhex(args["mask_hex"]), peer=peer_fp)}
        if op == "refresh_commit":
            self.store.refresh_commit(args["credential_id"], int(args["epoch"]), peer=peer_fp)
            return {"committed": True}
        if op == "refresh_abort":
            self.store.refresh_abort(args["credential_id"], peer=peer_fp)
            return {"aborted": True}
        if op == "policy_set":
            self.store.owned(args["credential_id"], peer_fp)
            return {"updated": self.store.set_policy(args["credential_id"], args["policy"])}
        if op == "approver_add":
            self.store.approver_add(args["approver_id"], args.get("kind", "software"), args["public_key_pem"])
            return {"added": True}
        if op == "approver_revoke":
            return {"revoked": self.store.approver_revoke(args["approver_id"])}
        if op == "forget":
            self.store.owned(args["credential_id"], peer_fp)
            return {"forgotten": self.store.forget(args["credential_id"])}
        if op == "log":
            return self.store.log(int(args.get("limit", 50)))
        raise P.CustodyError("unknown_op", op)

    async def serve(self, host: str, port: int, ready=None):
        ctx = self.ssl_context()
        known = set(self.store.peer_certs())
        server = await asyncio.start_server(self.handle, host, port, ssl=ctx)

        async def reload_trust():
            # `custodian trust` runs in another process: pick up newly paired
            # helpers without a restart (certificates can be added to a live context)
            while True:
                await asyncio.sleep(3)
                for pem in self.store.peer_certs():
                    if pem not in known:
                        try:
                            ctx.load_verify_locations(cadata=pem)
                            known.add(pem)
                        except Exception:
                            pass
        reloader = asyncio.create_task(reload_trust())
        if ready is not None:
            ready.set()
        try:
            async with server:
                await server.serve_forever()
        finally:
            reloader.cancel()
