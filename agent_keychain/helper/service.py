"""
The helper daemon's operations, independent of transport.

Every operation here runs inside the helper account with the real vault. The
daemon has already authenticated the peer and authorized the operation
(authz.py) before calling in; the service only validates arguments and does
the work. Nothing returned here contains a secret value — surrogates are the
one exception (``issue_surrogate``), and they are worthless off this machine.
"""

from __future__ import annotations   # `list` is also an operation name below

import json
from dataclasses import asdict
from typing import Optional

from agent_keychain import policy
from agent_keychain.audit import audit_log
from agent_keychain.gateway.dlp_stream import SecretMatcher
from agent_keychain.gateway.profiles import profile_for
from agent_keychain.gateway.registry import Registry, RegistryError
from agent_keychain.proxy.process_pool import run_isolated_request
from agent_keychain.vault.domain_policy import infer_domains, WILDCARD
from agent_keychain.vault.keychain_vault import KeychainVault

MAX_ALERT_MESSAGE = 400
MAX_OBSERVE_REASON = 300
MAX_OBSERVE_INPUT = 4096          # per field; longer input is refused, never cut before redaction
OBSERVE_PER_MINUTE = 120
MAX_AUDIT_EVENTS = 5000           # most events one audit call returns (a response frame is bounded)
OBSERVERS = {"cli", "hook", "mcp"}
ANNOUNCERS = {"mcp"}
ANNOUNCE_PER_MINUTE = 30
MAX_REDACT_TEXT = 8 * 1024 * 1024
MAX_PURPOSE = 200                 # an agent's one-sentence reason for a request, as kept in the audit log
MAX_PROJECT = 120                 # the folder it says it works in
MAX_STATED_INPUT = 4096           # longer than this is not a sentence: not kept at all
WINDOW_SECONDS = 30 * 60          # a signed "window" approval opens the credential for this long
APPROVAL_WAIT = 90                # how long a request waits for a human before giving up


class ServiceError(Exception):
    def __init__(self, code: str, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _entry_dict(entry) -> dict:
    d = asdict(entry)
    # the fingerprint is non-secret but there is no reason to hand it out
    d.pop("secret_sha256", None)
    return d


class HelperService:
    def __init__(self, vault: Optional[KeychainVault] = None, registry: Optional[Registry] = None,
                 owner_uid: Optional[int] = None, gateway_port: Optional[int] = None):
        from agent_keychain.helper.approval import ApprovalStore
        self.vault = vault or KeychainVault()
        self.registry = registry or Registry()
        self.owner_uid = owner_uid
        self.gateway_port = gateway_port
        self.approvals = ApprovalStore(self.registry._conn)
        # challenge id -> asyncio.Event, set when a decision lands (daemon loop)
        self.waiters: dict = {}
        self._loop = None
        self._observe_throttle = audit_log.Throttle(OBSERVE_PER_MINUTE)
        self._announce_throttle = audit_log.Throttle(ANNOUNCE_PER_MINUTE)

    def attach_loop(self, loop) -> None:
        self._loop = loop

    def _wake(self, challenge_id: str) -> None:
        for ev in list(self.waiters.get(challenge_id) or []):
            if self._loop is not None:
                self._loop.call_soon_threadsafe(ev.set)

    # --- approvals ----------------------------------------------------------

    def approvers(self) -> list[dict]:
        return [asdict(a) for a in self.approvals.approvers(include_revoked=True)]

    def register_approver(self, label: str, kind: str, public_key_pem: str) -> dict:
        from agent_keychain.helper.approval import ApprovalError
        try:
            record = asdict(self.approvals.register(label, kind, public_key_pem))
        except ApprovalError as exc:
            raise ServiceError(exc.code, exc.message)
        self._custodian_op_all("approver_add", {"approver_id": record["id"], "kind": record["kind"],
                                                 "public_key_pem": record["public_key_pem"]})
        return record

    def revoke_approver(self, approver_id: str) -> bool:
        ok = self.approvals.revoke(approver_id)
        self._custodian_op_all("approver_revoke", {"approver_id": approver_id})
        return ok

    def _custodian_op_all(self, op: str, args: dict) -> None:
        """Deliver to every paired custodian; what cannot be delivered now is
        recorded and retried before any release to that custodian (fail closed)."""
        from agent_keychain.custody.client import load_custodians, CustodyClient
        for cid in load_custodians():
            try:
                CustodyClient.for_custodian(cid).call(op, **args)
            except Exception:
                self.registry.custody_pending_add(cid, op, args)

    def pending_approvals(self) -> list[dict]:
        return [{k: v for k, v in c.items()} for c in self.approvals.pending()]

    def wait_approval(self, challenge_id: str) -> dict:
        c = self.approvals.get(challenge_id)
        if c is None:
            raise ServiceError("not_found", "unknown challenge")
        return {"id": c["id"], "status": c["status"], "kind": c["kind"]}

    def approve(self, challenge_id: str, approver_id: str, signature_b64: str, statement_b64: str) -> dict:
        """Accept a signed statement for a pending challenge. The signature is
        the human act; the peer merely transports it."""
        import base64
        from agent_keychain.helper.approval import ApprovalError
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            statement = base64.b64decode(statement_b64, validate=True)
        except (ValueError, TypeError):
            raise ServiceError("bad_args", "signature and statement must be base64")
        try:
            record = self.approvals.verify_and_decide(challenge_id, signature, statement, approver_id)
        except ApprovalError as exc:
            audit_log.note("-", audit_log.BLOCKED, f"approval rejected: {exc.code}")
            raise ServiceError(exc.code, exc.message, status=403)
        audit_log.note(record["credential"], audit_log.ALLOWED,
                         f"approved {record['kind']} by approver {approver_id}: {record['summary'][:80]}")
        self._apply_decision(record)
        self._wake(challenge_id)
        return {"id": challenge_id, "status": record["status"]}

    def deny(self, challenge_id: str) -> dict:
        from agent_keychain.helper.approval import ApprovalError
        try:
            record = self.approvals.decide(challenge_id, False, None)
        except ApprovalError as exc:
            raise ServiceError(exc.code, exc.message)
        audit_log.note(record["credential"], audit_log.BLOCKED,
                         f"approval cancelled by user peer: {record['kind']}")
        self._wake(challenge_id)
        return {"id": challenge_id, "status": "denied"}

    def _apply_decision(self, record: dict) -> None:
        """A window approval opens the credential's grant window right away —
        but only for the credential state the human saw: same version, still
        in window mode. Request and policy_change approvals are consumed by
        their waiter, which performs the same staleness checks."""
        if record["kind"] != "window":
            return
        from agent_keychain.helper.approval import statement_of, approval_mode_for
        stmt = statement_of(record)
        with self.vault.locked():          # check and grant as one step
            self.vault.reload()
            entry = self.vault.get(record["credential"])
            if entry is None or entry.version != stmt.credential_version or approval_mode_for(entry) != "window":
                audit_log.note(record["credential"], audit_log.BLOCKED,
                                 "stale window approval ignored (credential changed while pending)")
                return
            self.vault.grant(record["credential"], WINDOW_SECONDS)

    def approval_is_current(self, record: dict, credential_name: str, url: str = None, method: str = None,
                            body: str = None) -> bool:
        """The approved statement still describes the live state: same
        credential version and, for a request, the same effective request."""
        from agent_keychain.helper import approval as A
        stmt = A.statement_of(record)
        self.vault.reload()
        entry = self.vault.get(credential_name)
        if entry is None or entry.version != stmt.credential_version:
            return False
        if record["kind"] == "request":
            desc = A.request_descriptor(credential_name, entry.version, method or "", url or "", {},
                                        (body or "").encode("utf-8"))
            return A.digest(desc) == stmt.digest
        return True

    def set_approval_mode(self, name: str, mode: Optional[str]) -> bool:
        self.vault.reload()
        try:
            ok = self.vault.set_approval_mode(name, mode)
        except ValueError as exc:
            raise ServiceError("bad_args", str(exc))
        self._sync_if_split(name)
        return ok

    def create_request_challenge(self, entry, credential_name: str, url: str, method: str, body: str) -> dict:
        """Pending challenge for one exact outbound request (or a window, when
        the credential is in window mode)."""
        from agent_keychain.helper import approval as A
        from agent_keychain.helper.approval import ApprovalError, approval_mode_for
        mode = approval_mode_for(entry)
        body_bytes = (body or "").encode("utf-8")
        try:
            if mode == "per-request":
                desc = A.request_descriptor(credential_name, entry.version, method, url, {}, body_bytes)
                summary = A.request_summary(credential_name, method, url, body_bytes)
                if len(summary) > A.MAX_SUMMARY:
                    raise ServiceError("too_large_to_display",
                                       "this request is too long to show completely for approval (URL/query); "
                                       "shorten it or use window mode for this credential", status=400)
                return self.approvals.create("request", credential_name, entry.version, A.digest(desc), summary)
            summary = f"allow '{credential_name}' for {WINDOW_SECONDS // 60} minutes (first request: " \
                      f"{A.request_summary(credential_name, method, url, body_bytes)[:120]})"
            return self.approvals.create("window", credential_name, entry.version,
                                         A.digest(A._ld(b"window/v1", credential_name.encode(),
                                                        str(WINDOW_SECONDS).encode())), summary)
        except ApprovalError as exc:
            raise ServiceError(exc.code, exc.message, status=429)

    def change_before_state(self, args: dict, op: Optional[str] = None) -> tuple[str, Optional[dict], int]:
        if op == "set_audit_retention":
            # not about a credential: what the human approves is "from this setting to that one"
            return "-", {"audit_retention_days": audit_log.get_retention()}, 0
        name = args.get("name") or args.get("credential") or "-"
        self.vault.reload()
        entry = self.vault.get(name) if isinstance(name, str) else None
        before = _entry_dict(entry) if entry else None
        return name, before, (before["version"] if before else 0)

    def create_change_challenge(self, op: str, args: dict) -> dict:
        from agent_keychain.helper import approval as A
        from agent_keychain.helper.approval import ApprovalError
        if op == "set_audit_retention":
            self._check_retention(args.get("days"))
        name, before, version = self.change_before_state(args, op)
        try:
            return self.approvals.create("policy_change", name, version, A.digest(A.change_descriptor(op, args, before)),
                                         A.change_summary(op, args))
        except ApprovalError as exc:
            raise ServiceError(exc.code, exc.message, status=429 if exc.code == "too_many_pending" else 400)

    def change_is_current(self, record: dict, op: str, args: dict) -> bool:
        """The before-state the human approved is still the live state."""
        from agent_keychain.helper import approval as A
        _, before, _ = self.change_before_state(args, op)
        return A.digest(A.change_descriptor(op, args, before)) == A.statement_of(record).digest

    def dispatch_request(self, credential_name: str, url: str, method: str, body: str,
                         expected_version: Optional[int] = None, approved_request: bool = False,
                         approval_record: Optional[dict] = None) -> dict:
        """Second half of http_request: re-run the gauntlet (policy may have
        changed while a human was deciding) and send. ``approved_request``
        means this dispatch carries a consumed per-request approval; otherwise
        a (re)appearing approval requirement blocks the send. With an
        approval, the worker refuses to use the secret unless the credential
        is still at the approved version."""
        rejection, entry, host, method = policy.evaluate(self.vault, credential_name, url, method, body,
                                                         defer_approval=True)
        if rejection is not None and (not rejection.needs_approval or not approved_request):
            if rejection.audited:
                audit_log.record(credential_name, host, method, audit_log.BLOCKED, rejection.audit_reason)
            if rejection.needs_approval:
                return {"text": "Error: approval is (again) required for this request; ask again.", "blocked": True}
            return {"text": rejection.message, "blocked": True}
        if expected_version is not None and entry.version != expected_version:
            return {"text": "Error: the credential changed after approval; not sent (ask again).", "blocked": True}
        proof = None
        if entry.split_custodian:
            if approval_record is not None:
                from agent_keychain.helper.approval import proof_of
                proof = proof_of(approval_record)
            else:
                proof = self.approvals.latest_window_approval(credential_name)
        # Nothing leaves this machine unrecorded: if the outcome could not be
        # written, the credential is not used. (User mode keeps best-effort
        # auditing; the helper exists to make the record trustworthy.)
        # The attempt is written and synced first; only then is the credential
        # used. If the outcome record is lost afterwards, the attempt remains.
        rid = audit_log.record_attempt(credential_name, host, method)
        if rid is None:
            return {"text": "Error: the audit log cannot be written, so this request was not sent "
                            "(agent-keychain helper status).", "blocked": True}
        raw = run_isolated_request(credential_name=credential_name, url=url, method=method, body=body or "",
                                   auth_type=entry.auth_type, expected_version=expected_version, approval=proof)
        text = outcome_text(credential_name, host, method, json.loads(raw), rid=rid)
        matcher = SecretMatcher(self.vault.secret_fingerprints(), is_surrogate=self.registry.is_registered_surrogate)
        text, _ = matcher.redact(text)
        return {"text": text, "blocked": False}

    # --- introspection ------------------------------------------------------

    def hello(self) -> dict:
        from agent_keychain.helper.protocol import PROTOCOL_VERSION
        self.vault.reload()
        from agent_keychain import __version__
        from agent_keychain.helper.protocol import OPS
        # ``package`` and ``ops`` let a newer app tell that this helper is older
        # than it is, and say so instead of failing on an operation it lacks
        return {"version": PROTOCOL_VERSION, "mode": "helper", "owner_uid": self.owner_uid,
                "gateway_port": self.gateway_port, "credentials": len(self.vault.list_credentials()),
                "package": __version__, "ops": sorted(OPS)}

    def list(self) -> list[dict]:
        self.vault.reload()
        return [_entry_dict(e) for e in self.vault.list_credentials()]

    def get(self, name: str) -> Optional[dict]:
        self.vault.reload()
        e = self.vault.get(name)
        return _entry_dict(e) if e else None

    def lookup_by_fingerprint(self, sha256: str, length: int, service_type: str) -> Optional[str]:
        """Name of the credential holding exactly this value for this service
        (dedupe at import time); the caller already holds the value."""
        self.vault.reload()
        for c in self.vault.list_credentials():
            if c.secret_sha256 == sha256 and c.secret_len == int(length) and c.service_type == service_type:
                return c.name
        return None

    def fingerprints_count(self) -> int:
        self.vault.reload()
        return len(self.vault.secret_fingerprints())

    # --- use ----------------------------------------------------------------

    def http_request(self, credential_name: str, url: str, method: str = "GET", body: str = "") -> dict:
        """First half of the MCP tool's request: the gauntlet. Returns either a
        final result (blocked, or dispatched when no approval is needed) or
        {"needs_approval": True, "challenge": ...} for the daemon to wait on.
        The daemon drives the asynchronous wait and calls dispatch_request."""
        rejection, entry, host, method = policy.evaluate(self.vault, credential_name, url, method, body,
                                                         defer_approval=True)
        if rejection is not None:
            if rejection.needs_approval:
                if not self.approvals.has_active_approver():
                    audit_log.record(credential_name, host, method, audit_log.BLOCKED, "awaiting approval")
                    return {"text": f"Error: credential '{credential_name}' requires human approval, no approver "
                                    f"device is enrolled, and no grant window is open. A human must run: "
                                    f"sudo agent-keychain grant {credential_name} --for 5m", "blocked": True}
                challenge = self.create_request_challenge(entry, credential_name, url, method, body)
                return {"needs_approval": True, "challenge": challenge}
            if rejection.audited:
                audit_log.record(credential_name, host, method, audit_log.BLOCKED, rejection.audit_reason)
            return {"text": rejection.message, "blocked": True}
        return self.dispatch_request(credential_name, url, method, body)

    def stated(self, purpose, project) -> dict:
        """What an agent says about a request it is making: why, and from
        which folder. Kept for the human to read later, as claims. The whole
        value is redacted before it is cleaned or cut (cutting first could
        split a secret so that it no longer matches), with no exemption for
        issued surrogates: a bearer value has no business in the log. What is
        kept is bounded by its size as written, so that these words can never
        crowd the observed peer out of the record. Never consulted when
        deciding."""
        out = {}
        matcher = None
        for key, value, limit in (("purpose", purpose, MAX_PURPOSE), ("project", project, MAX_PROJECT)):
            if not isinstance(value, str) or not value or len(value) > MAX_STATED_INPUT:
                continue
            try:
                if matcher is None:
                    self.vault.reload()
                    matcher = SecretMatcher(self.vault.secret_fingerprints())
                text = matcher.redact(value)[0]
            except Exception:
                continue                      # could not be checked: not kept
            text = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())[:limit]
            while text and len(json.dumps(text)) > 2 * limit:     # escapes count: this is its size in the log
                text = text[:-8]
            if text:
                out[key] = text
        return out

    def redact(self, text: str) -> dict:
        if not isinstance(text, str):
            raise ServiceError("bad_args", "text must be a string")
        if len(text.encode("utf-8")) > MAX_REDACT_TEXT:
            raise ServiceError("too_large", f"text exceeds {MAX_REDACT_TEXT} bytes")
        self.vault.reload()
        matcher = SecretMatcher(self.vault.secret_fingerprints(), is_surrogate=self.registry.is_registered_surrogate)
        red, kinds = matcher.redact(text)
        return {"text": red, "kinds": kinds}

    def is_surrogate(self, candidates: list) -> bool:
        if not isinstance(candidates, list) or not candidates:
            return False
        return all(isinstance(c, str) and self.registry.is_registered_surrogate(c) for c in candidates)

    def alert(self, kind: str, key: str, message: str) -> bool:
        """Record a client-reported alert. Only bounded, redacted text is kept."""
        if not all(isinstance(x, str) for x in (kind, key, message)) or not kind or not key:
            raise ServiceError("bad_args", "kind, key and message must be strings")
        kind = kind[:40]
        key = key[:120]
        self.vault.reload()
        matcher = SecretMatcher(self.vault.secret_fingerprints(), is_surrogate=self.registry.is_registered_surrogate)
        message, _ = matcher.redact(message[:MAX_ALERT_MESSAGE])
        return self.registry.alert_once(kind, key, message)

    def observe(self, observer: str, credential: str = "-", host: str = "-", method: str = "-",
                decision: str = audit_log.BLOCKED, reason: str = "") -> bool:
        """Record something a client saw and decided itself: the hook blocked
        a command, the CLI refused an exec. These never passed this daemon's
        policy, and the reporter runs in the agent's account, so the event is
        marked ``observer`` + ``reported`` and can be missing or made up; it
        is kept next to the decided events because a human reviewing "what did
        the agent try" wants both. Reported events never count toward a
        credential's rate limit. Rate-limited, bounded and redacted."""
        fields = (observer, credential, host, method, decision, reason)
        if not all(isinstance(x, str) for x in fields):
            raise ServiceError("bad_args", "observe takes strings")
        if observer not in OBSERVERS:
            raise ServiceError("bad_args", f"observer must be one of {sorted(OBSERVERS)}")
        if decision not in (audit_log.ALLOWED, audit_log.BLOCKED):
            raise ServiceError("bad_args", "decision must be 'allowed' or 'blocked'")
        if any(len(x) > MAX_OBSERVE_INPUT for x in fields):
            raise ServiceError("too_large", f"observe fields are limited to {MAX_OBSERVE_INPUT} characters")
        ok, dropped = self._observe_throttle.allow()
        if not ok:
            raise ServiceError("rate_limited", "too many observations; try again later", status=429)
        self.vault.reload()
        # No surrogate exemption here: a live surrogate is a bearer token and
        # has no business in the log either (the response path keeps them).
        matcher = SecretMatcher(self.vault.secret_fingerprints())

        def clean(text: str, limit: int) -> str:
            # redact the WHOLE input first; cutting first could split a secret
            # so that it no longer matches and most of it survives
            text = matcher.redact(text)[0]
            return "".join(ch if ch.isprintable() else " " for ch in text)[:limit]

        extra = {"observer": observer, "reported": True}
        if dropped:
            extra["suppressed"] = dropped
        audit_log.record(clean(credential, 120) or "-", clean(host, 120) or "-", clean(method, 16) or "-",
                         decision, clean(reason, MAX_OBSERVE_REASON), extra=extra)
        return True

    # --- read-only ----------------------------------------------------------

    def audit(self, limit: int = 20, credential: Optional[str] = None, blocked_only: bool = False,
              reported: Optional[bool] = None) -> list[dict]:
        """The newest events, oldest first. Never the whole log in one answer:
        ``limit`` 0 (or anything larger) means the newest MAX_AUDIT_EVENTS."""
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            raise ServiceError("bad_args", "limit must be a number")
        if limit <= 0 or limit > MAX_AUDIT_EVENTS:
            limit = MAX_AUDIT_EVENTS
        if credential is not None and not isinstance(credential, str):
            raise ServiceError("bad_args", "credential must be a string")
        if reported is not None and not isinstance(reported, bool):
            raise ServiceError("bad_args", "reported must be true, false or absent")
        return audit_log.read_events(limit=limit, credential=credential, blocked_only=bool(blocked_only),
                                     reported=reported)

    def announce(self, client: str) -> bool:
        """A client reports that it has started. The name it gives is its own
        claim; what makes the record worth anything is the peer written next
        to it (uid, pid, executable, parent chain), which the kernel reported
        and the caller cannot choose. Returns False when over the limit."""
        if client not in ANNOUNCERS:
            raise ServiceError("bad_args", f"client must be one of {sorted(ANNOUNCERS)}")
        ok, _ = self._announce_throttle.allow()
        if not ok:
            return False
        audit_log.record("-", "-", audit_log.CONTROL, audit_log.ALLOWED, f"client connected: {client}",
                         extra={"control": True, "client": client})
        return True

    def connections(self, limit: int = 50) -> list[dict]:
        """The most recent announcements, newest last: when, which client,
        and the observed peer."""
        try:
            limit = max(1, min(int(limit), 200))
        except (TypeError, ValueError):
            raise ServiceError("bad_args", "limit must be a number")
        seen = audit_log.last_matching(lambda e: bool(e.get("control") and e.get("client")), limit)
        return [{"ts": e.get("ts"), "client": e.get("client"), "peer": e.get("peer") or {}} for e in seen]

    def audit_retention(self, preview_days: Optional[int] = None) -> dict:
        """How long records are kept (None = never deleted) and how far back they go."""
        return audit_log.retention_info(preview_days)

    @staticmethod
    def _check_retention(days) -> None:
        if not audit_log.valid_retention(days):
            raise ServiceError("bad_args", f"days must be {audit_log.MIN_RETENTION_DAYS} to "
                                           f"{audit_log.MAX_RETENTION_DAYS}, or absent to keep everything")
        if days is not None and not audit_log.retention_supported():
            raise ServiceError("unsupported", "automatic removal of audit records is not available on this system")

    def set_audit_retention(self, days: Optional[int] = None) -> dict:
        """Choose how long records are kept; removes what is already older.
        Who may shorten it is decided in authz (a human's approval)."""
        self._check_retention(days)
        try:
            return audit_log.apply_retention(days)
        except OSError as exc:
            raise ServiceError("internal", f"could not save the setting: {type(exc).__name__}")

    def audit_summary(self, min_count: int = 2) -> list[dict]:
        """Repeated refusals grouped by credential and reason, computed here
        over the whole log so the answer stays small however long the log is."""
        try:
            min_count = max(1, int(min_count))
        except (TypeError, ValueError):
            raise ServiceError("bad_args", "min_count must be a number")
        return audit_log.summarize_blocked(min_count=min_count)[:200]

    def alerts(self) -> list[dict]:
        return self.registry.pending_alerts()

    def ack_alerts(self) -> int:
        return self.registry.acknowledge_alerts()

    def keys(self, include_revoked: bool = False) -> list[dict]:
        rows = []
        for b in self.registry.list_bindings(include_revoked=bool(include_revoked)):
            reqs, tokens, usd = self.registry.usage_summary(b.id)
            rows.append({"handle": b.handle, "credential": b.credential, "service_type": b.service_type,
                         "source": b.source, "verified": b.verified_at is not None, "revoked": b.revoked_at is not None,
                         "request_count": b.request_count,
                         "today": {"requests": reqs, "tokens": tokens, "usd": usd}})
        return rows

    # --- narrowing (user peer) ----------------------------------------------

    def revoke_key(self, handle: str) -> dict:
        matches = [b for b in self.registry.find_by_handle(str(handle).rstrip("…")) if b.active]
        if not matches:
            raise ServiceError("not_found", f"no active surrogate key matches '{handle}'")
        if len(matches) > 1:
            raise ServiceError("ambiguous", "'%s' matches %s" % (handle, ", ".join(b.handle for b in matches)))
        self.registry.revoke(matches[0].id)
        return {"handle": matches[0].handle, "credential": matches[0].credential, "source": matches[0].source}

    def revoke(self, name: str) -> bool:
        self.vault.reload()
        return self.vault.revoke(name)

    def set_disabled(self, name: str, disabled: bool) -> bool:
        """Switch a credential off (refused on every request path) or back on."""
        if not isinstance(disabled, bool):
            raise ServiceError("bad_args", "disabled must be true or false")
        with self.vault.locked():
            self.vault.reload()
            ok = self.vault.set_disabled(name, disabled)
        self._sync_if_split(name)
        return ok

    def set_scope(self, name: str, allowed_methods=None, allowed_paths=None) -> bool:
        with self.vault.locked():
            self.vault.reload()
            ok = self.vault.set_scope(name, allowed_methods=allowed_methods, allowed_paths=allowed_paths)
        self._sync_if_split(name)
        return ok

    def _sync_if_split(self, name: str) -> None:
        try:
            self.vault.reload()
            e = self.vault.get(name)
            if e is not None and e.split_custodian:
                self.custody_sync(name)
        except ServiceError:
            pass   # the custodian keeps enforcing its last known (older) policy: fail safe

    def set_budget(self, name: str, **kw) -> bool:
        self.vault.reload()
        try:
            ok = self.vault.set_budget(name, **{k: kw.get(k) for k in
                                                ("daily_usd", "daily_tokens", "rpm", "rpm_credential",
                                                 "max_output_tokens", "reset")})
        except ValueError as exc:
            raise ServiceError("bad_args", str(exc))
        self._sync_if_split(name)
        return ok

    # --- split custody --------------------------------------------------------

    def custodians(self) -> list[dict]:
        from agent_keychain.custody.client import load_custodians, ensure_identity
        fp = ensure_identity()
        return [{"id": cid, **{k: v for k, v in e.items() if k != "cert"}, "helper_fingerprint": fp}
                for cid, e in load_custodians().items()]

    def custody_pair(self, host: str, port: int, server_cert_pem: str, label: str = "") -> dict:
        """Trust a custodian (its pinned certificate + address). Pairing is
        completed on the custodian by trusting the helper's certificate; the
        operator compares both fingerprints on both screens."""
        from agent_keychain.custody.client import save_custodian, ensure_identity, CustodyClient, identity_paths
        from agent_keychain.custody import certs
        from agent_keychain.custody.protocol import CustodyError
        fp = ensure_identity()
        probe_path = None
        try:
            # learn the custodian id over the pinned channel
            import tempfile
            with tempfile.NamedTemporaryFile("w", suffix=".crt", delete=False) as f:
                f.write(server_cert_pem)
                probe_path = f.name
            info = CustodyClient(host, port, probe_path).hello()
        except CustodyError as exc:
            if exc.code != "unpaired":
                raise ServiceError(exc.code, exc.message)
            info = None
        finally:
            if probe_path:
                import os
                os.unlink(probe_path)
        custodian_id = (info or {}).get("custodian_id") or certs.spki_fingerprint(server_cert_pem.encode())[:17].replace(":", "")
        entry = save_custodian(custodian_id, host, port, server_cert_pem, label)
        with open(identity_paths()[1]) as f:
            helper_cert = f.read()
        return {"id": custodian_id, **{k: v for k, v in entry.items() if k != "cert"}, "paired": info is not None,
                "helper_fingerprint": fp, "helper_cert_pem": helper_cert}

    def split(self, name: str, custodian: str) -> dict:
        """XOR-split a credential: k1 stays here, k2 goes to the custodian with a
        policy mirror and the enrolled approvers. The whole value is read once,
        here, and the stored value becomes k1."""
        from agent_keychain.custody.client import CustodyClient, policy_mirror
        from agent_keychain.custody.protocol import CustodyError
        from agent_keychain.custody.share import split as xor_split
        import secrets as _secrets
        with self.vault.locked():
            self.vault.reload()
            entry = self.vault.get(name)
            if entry is None:
                raise ServiceError("not_found", f"credential '{name}' not found")
            if entry.split_custodian:
                raise ServiceError("already_split", f"'{name}' is already split (custodian {entry.split_custodian})")
            if entry.allowed_commands:
                raise ServiceError("exec_not_supported", "exec credentials cannot be split")
            secure = self.vault.retrieve(name)
            if secure is None:
                raise ServiceError("not_found", "secret unavailable")
            with secure as ss:
                k1, k2 = xor_split(ss.value.encode("utf-8"))
            credential_id = _secrets.token_hex(8)
            client = CustodyClient.for_custodian(custodian)
            mirror = policy_mirror(entry, self.approvals.install_id)
            mirror["version"] = entry.version + 1          # mark_split bumps the version below
            try:
                self._sync_approvers(client)
                client.store_share(credential_id, name, 1, k2, mirror)
            except CustodyError as exc:
                raise ServiceError(exc.code, f"custodian refused the share: {exc.message}")
            try:
                self.vault.mark_split(name, custodian, credential_id, k1, epoch=1)
            except Exception as exc:
                # the whole value is still stored locally; drop the orphaned k2
                try:
                    client.call("forget", credential_id=credential_id)
                except CustodyError:
                    pass
                raise ServiceError("split_failed", f"could not store the local share: {type(exc).__name__}")
        audit_log.note(name, audit_log.ALLOWED, f"split custody enabled (custodian {custodian})")
        return _entry_dict(self.vault.get(name))

    def unsplit(self, name: str) -> dict:
        """Deliberately unsupported: reassembling a split credential into a
        whole stored value would undo the at-rest property. To go back, rotate
        the token at the provider and import the new one unsplit."""
        raise ServiceError("unsupported", "unsplit is not supported: rotate the token at the provider and import it "
                                          "again instead of reassembling the stored value")

    def _sync_approvers(self, client) -> None:
        """Full approver state to a custodian: active keys added, revoked ones revoked."""
        for a in self.approvals.approvers(include_revoked=True):
            if a.active:
                client.call("approver_add", approver_id=a.id, kind=a.kind, public_key_pem=a.public_key_pem)
            else:
                client.call("approver_revoke", approver_id=a.id)

    def custody_refresh(self, name: str) -> dict:
        """Re-randomize the shares of a split credential without assembling it:
        prepare (custodian stages k2^r), persist k1^r locally, commit, ack."""
        from agent_keychain.custody.client import CustodyClient
        from agent_keychain.custody.protocol import CustodyError
        from agent_keychain.custody.share import mask, apply_mask
        with self.vault.locked():
            self.vault.reload()
            entry = self.vault.get(name)
            if entry is None or not entry.split_custodian:
                raise ServiceError("not_split", f"'{name}' is not split")
            client = CustodyClient.for_custodian(entry.split_custodian)
            secure = self.vault.retrieve(name)
            with secure as ss:
                k1 = bytes.fromhex(ss.value)
            r = mask(len(k1))
            try:
                staged = client.call("refresh_prepare", credential_id=entry.split_credential_id, epoch=entry.share_epoch,
                                     mask_hex=r.hex())["staged_epoch"]
            except CustodyError as exc:
                raise ServiceError(exc.code, exc.message)
            self.vault.set_share_epoch(name, staged, apply_mask(k1, r))
            try:
                client.call("refresh_commit", credential_id=entry.split_credential_id, epoch=staged)
                client.call("refresh_ack", credential_id=entry.split_credential_id, epoch=staged)
            except CustodyError:
                self.registry.custody_pending_add(entry.split_custodian, "refresh_commit",
                                                  {"credential_id": entry.split_credential_id, "epoch": staged})
        return {"epoch": staged}

    def custody_sync(self, name: str) -> bool:
        """Push the current policy mirror and approver state for a split
        credential to its custodian."""
        from agent_keychain.custody.client import CustodyClient, policy_mirror
        from agent_keychain.custody.protocol import CustodyError
        self.vault.reload()
        entry = self.vault.get(name)
        if entry is None or not entry.split_custodian:
            return False
        try:
            client = CustodyClient.for_custodian(entry.split_custodian)
            from agent_keychain.custody.combine import drain_pending
            drain_pending(entry.split_custodian, client)
            self._sync_approvers(client)
            client.call("policy_set", credential_id=entry.split_credential_id,
                        policy=policy_mirror(entry, self.approvals.install_id))
            return True
        except CustodyError as exc:
            raise ServiceError(exc.code, exc.message)

    # --- widening (root peer) -----------------------------------------------

    def store(self, name: str, secret: str, service_type: str, **kw) -> dict:
        if not name or not secret or not service_type:
            raise ServiceError("bad_args", "name, secret and service_type are required")
        if kw.get("allowed_commands"):
            raise ServiceError("exec_not_supported",
                               "helper credentials cannot be used with exec: the full key would be handed to a "
                               "process in the agent's account")
        self.vault.reload()
        if self.vault.get(name) is None:
            # a new key never inherits stand-ins issued for an earlier key of
            # the same name (one whose deletion was cut short, say)
            self.registry.revoke_credential(name)
        allowed_domains = kw.get("allowed_domains")
        if allowed_domains is None:
            allowed_domains = [WILDCARD] if kw.get("allow_any") else infer_domains(service_type)
        ttl = kw.get("ttl")
        if kw.get("expires_at") is not None and ttl is None:
            import time
            remaining = float(kw["expires_at"]) - time.time()
            if remaining <= 0:
                raise ServiceError("expired", f"credential '{name}' has already expired; not stored")
            ttl = int(remaining) or 1
        self.vault.store(name, secret, service_type, description=kw.get("description", ""),
                         auth_type=kw.get("auth_type", "bearer"), ttl=ttl,
                         allowed_domains=allowed_domains, rotate_after_days=kw.get("rotate_after_days"),
                         allowed_methods=kw.get("allowed_methods"), allowed_paths=kw.get("allowed_paths"),
                         rate_limit_per_min=kw.get("rate_limit_per_min"), require_approval=bool(kw.get("require_approval")))
        return _entry_dict(self.vault.get(name))

    def delete(self, name: str) -> bool:
        from agent_keychain.custody.client import CustodyClient
        self.vault.reload()
        entry = self.vault.get(name)
        # Stand-in keys die first: if anything after this fails, what is left
        # is a key nothing can be sent through, never a stand-in that outlives
        # its key and would attach itself to the next key given this name.
        # The custodian's share goes last: without the vault's half it is
        # random bytes.
        self.registry.revoke_credential(name)
        if not self.vault.delete(name):
            return False
        if entry is not None and entry.split_custodian:
            try:
                CustodyClient.for_custodian(entry.split_custodian).call("forget", credential_id=entry.split_credential_id)
            except Exception:
                pass
        return True

    def rotate(self, name: str, new_secret: str) -> bool:
        """Rotate; a split credential is re-split (the new whole value is never
        stored): new shares, next epoch, same custodian."""
        from agent_keychain.custody.client import CustodyClient, policy_mirror
        from agent_keychain.custody.protocol import CustodyError
        from agent_keychain.custody.share import split as xor_split
        from agent_keychain.vault.keychain_vault import fingerprint, fingerprint_mode
        with self.vault.locked():
            self.vault.reload()
            entry = self.vault.get(name)
            if entry is None:
                return False
            if not entry.split_custodian:
                return self.vault.rotate(name, new_secret)
            k1, k2 = xor_split(new_secret.encode("utf-8"))
            epoch = entry.share_epoch + 1
            mirror = policy_mirror(entry, self.approvals.install_id)
            mirror["version"] = entry.version + 1
            client = CustodyClient.for_custodian(entry.split_custodian)
            try:
                # 1. stage the new k2 at the custodian (old share stays current)
                client.store_share(entry.split_credential_id, name, epoch, k2, mirror, staged=True)
            except CustodyError as exc:
                raise ServiceError(exc.code, f"custodian refused the new share: {exc.message}")
            sha, length = fingerprint(new_secret)
            try:
                # 2. persist k1 + metadata locally (rolls itself back on failure)
                self.vault.rotate_share(name, (sha, length, fingerprint_mode(new_secret)), k1, epoch)
            except Exception as exc:
                try:
                    client.call("refresh_abort", credential_id=entry.split_credential_id)
                except CustodyError:
                    pass
                raise ServiceError("rotate_failed", f"could not store the local share: {type(exc).__name__}")
            # 3. commit at the custodian; if this fails the helper retries via custody_sync
            try:
                client.call("refresh_commit", credential_id=entry.split_credential_id, epoch=epoch)
                client.call("refresh_ack", credential_id=entry.split_credential_id, epoch=epoch)
            except CustodyError:
                self.registry.custody_pending_add(entry.split_custodian, "refresh_commit",
                                                  {"credential_id": entry.split_credential_id, "epoch": epoch})
            return True

    def grant(self, name: str, seconds: int) -> bool:
        self.vault.reload()
        return self.vault.grant(name, int(seconds))

    def allow_domain(self, name: str, allowed_domains: list) -> bool:
        with self.vault.locked():
            self.vault.reload()
            entry = self.vault.get(name)
            if entry is None:
                return False
            merged = list(dict.fromkeys(list(entry.allowed_domains) + list(allowed_domains)))
            ok = self.vault.set_allowed_domains(name, merged)
        self._sync_if_split(name)
        return ok

    def set_domains(self, name: str, allowed_domains: list) -> bool:
        """Replace the list of domains the credential may be sent to (unlike
        ``allow_domain``, which only adds). Whether this needs a human is
        decided in authz: a list the present one already covers is narrowing."""
        from agent_keychain.helper.authz import clean_domains
        domains = clean_domains(allowed_domains)
        if domains is None:
            raise ServiceError("bad_args", "allowed_domains must be a list of host names")
        with self.vault.locked():
            self.vault.reload()
            ok = self.vault.set_allowed_domains(name, domains)
        self._sync_if_split(name)
        return ok

    def set_rate_limit(self, name: str, per_minute: Optional[int] = None) -> bool:
        """Requests a minute the credential may make; none or 0 = no limit."""
        from agent_keychain.helper.authz import MAX_RATE
        if per_minute is not None and (not isinstance(per_minute, int) or isinstance(per_minute, bool)
                                       or not 0 <= per_minute <= MAX_RATE):
            raise ServiceError("bad_args", f"per_minute must be a whole number up to {MAX_RATE}, or absent")
        with self.vault.locked():
            self.vault.reload()
            ok = self.vault.set_rate_limit(name, per_minute)
        self._sync_if_split(name)
        return ok

    def issue_surrogate(self, credential: str, service_type: str, source: str) -> dict:
        self.vault.reload()
        entry = self.vault.get(credential)
        if entry is None:
            raise ServiceError("not_found", f"credential '{credential}' not found")
        if entry.service_type != service_type:
            raise ServiceError("bad_args", "service_type must match the credential's")
        try:
            plaintext, binding = self.registry.issue(credential, service_type, source)
        except RegistryError as exc:
            raise ServiceError("bad_args", str(exc))
        profile = profile_for(service_type)
        return {"surrogate": plaintext, "handle": binding.handle,
                "base_url": profile.base_url(self.gateway_port) if profile and self.gateway_port else None,
                "base_url_env": profile.base_url_env if profile else None}

    def backfill(self) -> dict:
        self.vault.reload()
        domains = 0
        for c in self.vault.list_credentials():
            if not c.allowed_domains:
                inferred = infer_domains(c.service_type)
                if inferred:
                    self.vault.set_allowed_domains(c.name, inferred)
                    domains += 1
        return {"domains": domains, "fingerprints": self.vault.backfill_fingerprints()}


def outcome_text(credential_name: str, host: str, method: str, result: dict, rid: Optional[str] = None) -> str:
    """Audit and format an isolated-request result exactly as the MCP tool
    does. ``rid`` ties the outcome to the attempt recorded before sending."""
    extra = {"rid": rid} if rid else None
    if result.get("success"):
        audit_log.record(credential_name, host, method, audit_log.ALLOWED, "ok",
                         status=result.get("status"), success=True, extra=extra)
        redacted = result.get("redacted") or []
        header = ""
        if redacted:
            kinds = ", ".join(sorted(set(redacted)))
            header = f"[Response DLP: redacted {kinds} from the response]\n\n"
        return f"{header}Status: {result['status']}\n\n{result['body']}"
    if result.get("redirect_blocked"):
        target = result.get("redirect_host") or "?"
        audit_log.record(credential_name, host, method, audit_log.BLOCKED,
                         f"{audit_log.REDIRECT_BLOCKED_PREFIX} -> {target}", status=result.get("status"),
                         extra=extra)
        return f"Error: {result.get('error', 'Redirect blocked')}"
    audit_log.record(credential_name, host, method, audit_log.ALLOWED, result.get("error", "request failed"),
                     status=result.get("status"), success=False, extra=extra)
    return f"Error: {result.get('error', 'Request failed')}"
