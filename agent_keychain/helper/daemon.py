"""
The helper daemon: one process, two listeners, one event loop.

  * **Control** — Unix domain socket. Each connection is authenticated by
    kernel peer credentials (installation owner or root), then one framed
    request is authorized (authz) and executed (HelperService).
  * **Gateway** — loopback TCP, the surrogate-key gateway for third-party
    tools (gateway/server.py), served by the same process so there is one
    vault, one registry, one budget ledger and one audit log.

Both sockets are normally inherited from launchd / systemd (socket
activation, looked up *by name*, never by fd order); ``--control-socket`` /
``--gateway-port`` bind them directly for development and tests.

State paths come from the root-owned runtime config, not from ``$HOME``: the
daemon exports them as the AGENT_KEYCHAIN_* variables the rest of the code
already honours, before any vault/registry/audit module is imported.
"""

import argparse
import asyncio
import contextvars
import json
import os
import socket
import re
import sys
from typing import Optional

from agent_keychain.audit import audit_log
from agent_keychain.helper import authz
from agent_keychain.helper.peer import peer_info, peer_uid_or_none
from agent_keychain.helper.protocol import (
    Request, ProtocolError, read_frame, result, end, error, MAX_REQUEST_FRAME, REQUEST_DEADLINE,
)

CONTROL_NAME = "Control"
GATEWAY_NAME = "Gateway"


def apply_runtime_config(cfg: dict) -> None:
    """Export state locations from the runtime config as the env vars the
    vault/registry/audit modules read, so nothing resolves under $HOME."""
    state = cfg.get("state_dir")
    if state:
        os.environ.setdefault("AGENT_KEYCHAIN_BACKEND", "file")
        os.environ.setdefault("AGENT_KEYCHAIN_STORE", os.path.join(state, "store.json"))
        os.environ.setdefault("AGENT_KEYCHAIN_GATEWAY_DB", os.path.join(state, "gateway.db"))
        os.environ.setdefault("AGENT_KEYCHAIN_AUDIT_LOG", os.path.join(state, "audit.jsonl"))
        os.environ.setdefault("AGENT_KEYCHAIN_FINGERPRINTS", os.path.join(state, "fingerprints.json"))
        os.environ.setdefault("AGENT_KEYCHAIN_LOG_DIR", state)   # the service account has no usable $HOME
    if cfg.get("ca_bundle"):
        os.environ.setdefault("AGENT_KEYCHAIN_CA_BUNDLE", cfg["ca_bundle"])
    # the daemon is not a desktop process: alerts are persisted, shown by the user's CLI/hook
    os.environ.setdefault("AGENT_KEYCHAIN_NO_DESKTOP_NOTIFY", "1")


# --- inherited sockets ----------------------------------------------------------

def inherited_sockets() -> dict[str, socket.socket]:
    """Sockets handed over by systemd (LISTEN_FDNAMES) or launchd, by name."""
    found: dict[str, socket.socket] = {}
    if os.environ.get("LISTEN_PID") == str(os.getpid()):
        n = int(os.environ.get("LISTEN_FDS", "0") or 0)
        names = (os.environ.get("LISTEN_FDNAMES") or "").split(":")
        for i in range(n):
            name = names[i] if i < len(names) and names[i] else f"fd{3 + i}"
            found[name] = socket.socket(fileno=3 + i)
        return found
    if sys.platform == "darwin":
        try:
            import ctypes
            libc = ctypes.CDLL(None)
            for name in (CONTROL_NAME, GATEWAY_NAME):
                fds = ctypes.POINTER(ctypes.c_int)()
                count = ctypes.c_size_t(0)
                rc = libc.launch_activate_socket(name.encode(), ctypes.byref(fds), ctypes.byref(count))
                if rc == 0 and count.value >= 1:
                    found[name] = socket.socket(fileno=fds[0])
                    libc.free(fds)
        except (OSError, AttributeError):
            pass
    return found


def _check_socket(sock: socket.socket, family: int, name: str) -> None:
    if sock.family != family or sock.type != socket.SOCK_STREAM:
        raise RuntimeError(f"inherited socket {name!r} has the wrong family/type ({sock.family}, {sock.type})")
    if family == socket.AF_INET and sock.getsockname()[0] != "127.0.0.1":
        raise RuntimeError(f"gateway socket must be bound to 127.0.0.1, got {sock.getsockname()[0]}")


# --- control connections --------------------------------------------------------

class ControlServer:
    def __init__(self, service, owner_uid: int, peer_uid_fn=peer_uid_or_none, peer_info_fn=peer_info):
        self.service = service
        self.owner_uid = owner_uid
        self.peer_uid_fn = peer_uid_fn
        self.peer_info_fn = peer_info_fn
        self._conditional_lock = asyncio.Lock()
        # Refusals are cheap for a client to produce, so their rate is capped —
        # per (operation, credential, reason), not overall: 120 malformed calls
        # must not be able to keep the next refused policy change out of the
        # log. The key space is bounded: fixed operations x existing credentials.
        self._refusal_throttle = audit_log.KeyedThrottle(REFUSALS_PER_KEY_PER_MINUTE)

    async def _audit(self, op, args, decision: str, reason: str) -> None:
        """Record a control-channel event: a refusal of any operation, or the
        outcome of one that changes state. Reads and ordinary use are not
        recorded here (use is audited where the request is decided).

        Everything written is chosen by this daemon, never copied from the
        request: the operation only if it is a plain identifier, the
        credential only if it names one that exists, and ``reason`` built by
        the caller from codes and fixed text. Arguments and error messages
        can carry secrets and stay out of the log."""
        from agent_keychain.helper.protocol import OPS
        # Operations that exist are named. One that does not is still worth
        # seeing ("retrieve", "export": what was it after?), but only when it
        # is a plain lowercase identifier — too narrow to carry a key — and
        # marked with "?"; all unknown names share one rate-limit bucket.
        known = isinstance(op, str) and (op in OPS or op == "connect")
        if known:
            op_label = bucket = op
        elif isinstance(op, str) and _OP_NAME.fullmatch(op):
            op_label, bucket = f"{op}?", "?"
        else:
            op_label = bucket = "?"
        name = None
        if isinstance(args, dict):
            name = args.get("name") or args.get("credential") or args.get("credential_name")

        def write() -> None:
            credential = "-"
            if isinstance(name, str) and name:
                try:
                    credential = name if self.service.vault.get(name) is not None else "(unknown)"
                except Exception:
                    credential = "(unknown)"
            extra = {"control": True}
            if decision == audit_log.BLOCKED:
                ok, dropped = self._refusal_throttle.allow((bucket, credential, reason[:40]))
                if not ok:
                    return
                if dropped:
                    extra["suppressed"] = dropped
            audit_log.record(credential, f"helper:{op_label}", audit_log.CONTROL, decision, reason[:300], extra=extra)

        try:
            await self._in_thread(write)       # file I/O stays off the event loop
        except Exception:
            pass

    async def _in_thread(self, fn):
        """Run blocking service code in a worker thread, carrying this
        connection's audit context (the observed peer) with it."""
        ctx = contextvars.copy_context()
        return await asyncio.get_running_loop().run_in_executor(None, lambda: ctx.run(fn))

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            sock = writer.get_extra_info("socket")
            uid = self.peer_uid_fn(sock) if sock is not None else None
            if uid is None:
                writer.write(error("peer_unknown", "could not determine peer credentials"))
                return
            # Observed provenance for the audit log. The uid that authorizes is
            # the one above; pid / executable / parents are what the kernel
            # showed at connect time and prove nothing about intent.
            observed = {}
            try:
                # process lookups can be slow; never on the loop that also serves the gateway
                observed = dict(await asyncio.get_running_loop().run_in_executor(
                    None, self.peer_info_fn, sock) or {})
            except Exception:
                observed = {}
            observed["uid"] = uid
            audit_log.set_context({"peer": observed})
            peer = authz.Peer(uid=uid, owner_uid=self.owner_uid)
            if not peer.allowed:
                await self._audit("connect", None, audit_log.BLOCKED, f"uid {uid} is not allowed to use the helper")
                writer.write(error("forbidden", f"uid {uid} is not allowed to use the helper"))
                return
            try:
                frame = await asyncio.wait_for(read_frame(reader, MAX_REQUEST_FRAME), timeout=30)
            except asyncio.TimeoutError:
                writer.write(error("timeout", "no request received"))
                return
            if frame is None:
                return
            try:
                request = Request.decode(json.dumps(frame).encode("utf-8"))
            except ProtocolError as exc:
                if isinstance(frame, dict):
                    await self._audit(frame.get("op"), frame.get("args"), audit_log.BLOCKED, f"rejected ({exc.code})")
                writer.write(error(exc.code, exc.message))
                return
            except Exception:
                # whatever a client sends, it gets an answer and leaves a record
                await self._audit(None, None, audit_log.BLOCKED, "rejected (bad_request)")
                writer.write(error("bad_request", "malformed request"))
                return
            if request.op == "http_request":
                # What the caller says about the request travels with it into
                # the audit record and nowhere else: it is not an argument of
                # the request and never part of the decision.
                said = (request.args.pop("purpose", None), request.args.pop("project", None))
                try:
                    stated = await self._in_thread(lambda: self.service.stated(*said))
                except Exception:
                    stated = {}
                context = {"peer": observed, **stated}
                try:
                    if len(json.dumps(context)) > audit_log.MAX_EXTRA_BYTES:
                        context = {"peer": observed}       # what was observed outranks what was said
                except (TypeError, ValueError):
                    context = {"peer": observed}
                audit_log.set_context(context)
            await self._dispatch(request, peer, writer)
        except (ProtocolError, ConnectionError, asyncio.IncompleteReadError) as exc:
            try:
                writer.write(error("protocol", str(exc)))
            except Exception:
                pass
        finally:
            try:
                writer.write(end()) if not writer.is_closing() else None
                await writer.drain()
            except Exception:
                pass
            writer.close()

    async def _dispatch(self, request: Request, peer: authz.Peer, writer: asyncio.StreamWriter) -> None:
        """Authorize, possibly wait for a human, execute.

        Mutations share one serialization boundary with their verdicts (the
        verdict compares before/after state), but the boundary is never held
        while waiting for a human: authorize under the lock, release it while
        the challenge is pending, then re-check and execute under the lock.

        A change that needs nobody is authorized and carried out without
        letting go of the lock. Two "narrowing" changes judged against the
        same starting state, then applied one after the other, could
        otherwise leave more allowed than either was judged to (a domain put
        back after it was removed, a limit raised after it was lowered).
        """
        mutating = request.op in _MUTATING_OPS
        lock = self._conditional_lock if mutating else _NullLock()

        async with lock:
            verdict = await self._authorize(request, peer)
            if verdict is True:
                await self._execute(request, writer)
                return
        if verdict is None:                       # refused outright
            code, msg, status = request.refusal
            # authz reasons are fixed text; anything else is reduced to its code
            detail = f": {msg}" if code == "forbidden" and request.refusal_static else ""
            await self._audit(request.op, request.args, audit_log.BLOCKED, f"refused ({code}){detail}")
            writer.write(error(code, msg, status=status))
            return
        # verdict is a pending policy-change challenge: wait WITHOUT the lock,
        # then recheck the approved before-state, consume and execute under it
        status = await self._wait_decision(verdict["id"], APPROVAL_WAIT_SECONDS)
        if status != "approved":
            await self._audit(request.op, request.args, audit_log.BLOCKED, f"not approved by a human ({status})")
            writer.write(error("approval_required", _not_approved_message(status, verdict), status=403))
            return
        async with lock:
            record = self.service.approvals.get(verdict["id"])
            current = await self._in_thread(
                lambda: self.service.change_is_current(record, request.op, request.args))
            if not current:
                await self._audit(request.op, request.args, audit_log.BLOCKED, "approval went stale (credential changed)")
                writer.write(error("approval_required",
                                   "the credential changed while this approval was pending; ask again", status=403))
                return
            if not self.service.approvals.consume(verdict["id"]):
                await self._audit(request.op, request.args, audit_log.BLOCKED, "approval already used")
                writer.write(error("approval_required", "approval already used", status=403))
                return
            await self._execute(request, writer)

    async def _authorize(self, request: Request, peer: authz.Peer):
        """True = execute now; None = refused (error already written); a
        challenge dict = the user peer must obtain a signed approval first."""
        from agent_keychain.helper.service import ServiceError
        entry = None
        if request.op in authz.CONDITIONAL_OPS:
            name = request.args.get("name")
            self.service.vault.reload()
            entry = self.service.vault.get(name) if name else None
        try:
            authz.authorize(request.op, request.args, peer, entry)
            return True
        except authz.Denied as exc:
            # With an approver enrolled, a widening change is not refused but
            # turned into a signed policy-change challenge: the human approves
            # the exact change on their device, no sudo involved.
            if request.op in _CHANGE_OPS and self.service.approvals.has_active_approver():
                try:
                    return self.service.create_change_challenge(request.op, request.args)
                except ServiceError as err:
                    request.refusal = (err.code, err.message, err.status)
                    return None
            request.refusal = ("forbidden", exc.reason, 403)
            request.refusal_static = True
            return None

    async def _execute(self, request: Request, writer: asyncio.StreamWriter) -> None:
        from agent_keychain.helper.service import ServiceError
        method = getattr(self.service, request.op, None)
        recorded = request.op in _RECORDED_OPS          # successful state changes leave a trail too
        if method is None:
            await self._audit(request.op, request.args, audit_log.BLOCKED, "rejected (unknown_op)")
            writer.write(error("unknown_op", f"no handler for {request.op}"))
            return

        async def failed(code: str, message: str, status=None) -> None:
            # Every failed call leaves a trace, reads included: malformed or
            # probing requests are part of "what was tried". The message can
            # quote an argument (a handle, a name), so only the code is kept.
            await self._audit(request.op, request.args, audit_log.BLOCKED,
                              f"failed ({code if _OP_NAME.fullmatch(str(code)) else 'error'})")
            writer.write(error(code, message, status=status))

        try:
            # service calls are blocking (vault, sqlite, the isolated worker) -> thread
            data = await asyncio.wait_for(self._in_thread(lambda: method(**request.args)),
                                          timeout=REQUEST_DEADLINE)
            if request.op == "http_request" and isinstance(data, dict) and data.get("needs_approval"):
                data = await self._await_request_approval(request, data["challenge"])
        except ServiceError as exc:
            await failed(exc.code, exc.message, exc.status)
            return
        except TypeError as exc:
            await failed("bad_args", f"invalid arguments for {request.op}: {exc}")
            return
        except asyncio.TimeoutError:
            await failed("timeout", f"{request.op} did not complete in time")
            return
        except Exception as exc:
            await failed("internal", f"{request.op} failed: {type(exc).__name__}")
            return
        if recorded:
            await self._audit(request.op, request.args, audit_log.ALLOWED, "ok")
        writer.write(result(data))

    async def _wait_decision(self, challenge_id: str, timeout: float) -> str:
        """Wait (without blocking a worker thread) until the challenge is
        decided, expires, or the timeout passes. Returns the final status.
        Several callers may share one coalesced challenge; each gets its own
        event, and a decision that landed before registration is noticed."""
        waiters = self.service.waiters.setdefault(challenge_id, [])
        if len(waiters) >= MAX_WAITERS_PER_CHALLENGE:
            return "too_many_waiters"
        ev = asyncio.Event()
        waiters.append(ev)
        try:
            record = self.service.approvals.get(challenge_id) or {}
            if record.get("status", "pending") == "pending":
                try:
                    await asyncio.wait_for(ev.wait(), timeout=timeout)
                except asyncio.TimeoutError:
                    pass
            record = self.service.approvals.get(challenge_id) or {}
            status = record.get("status", "expired")
            return "expired" if status == "pending" else status
        finally:
            waiters.remove(ev)
            if not waiters:
                self.service.waiters.pop(challenge_id, None)
                # The last caller has stopped waiting. The challenge would
                # otherwise stay answerable until its own deadline, and a
                # late signature would be accepted for a request nobody is
                # making (a late "window" approval would open the key).
                if self.service.approvals.abandon(challenge_id):
                    audit_log.note(record.get("credential", "-") if isinstance(record, dict) else "-",
                                   audit_log.BLOCKED, "approval no longer wanted: the request stopped waiting")

    async def _await_request_approval(self, request: Request, challenge: dict) -> dict:
        from agent_keychain.helper.service import APPROVAL_WAIT
        status = await self._wait_decision(challenge["id"], APPROVAL_WAIT)
        args = request.args
        if status == "too_many_waiters":
            return {"text": "Error: too many identical requests are waiting for this approval.", "blocked": True}
        if status == "approved":
            record = self.service.approvals.get(challenge["id"])
            # The approval must still describe what is about to be sent: same
            # credential version (no rotation/policy change meanwhile) and,
            # per request, the same effective request digest.
            current = await self._in_thread(
                lambda: self.service.approval_is_current(record, args["credential_name"], args["url"],
                                                         args.get("method", "GET"), args.get("body", "")))
            if not current:
                return {"text": "Error: the credential changed while this approval was pending; ask again.",
                        "blocked": True}
            if challenge["kind"] == "request" and not self.service.approvals.consume(challenge["id"]):
                return {"text": "Error: this approval was already used.", "blocked": True}
            from agent_keychain.helper.approval import statement_of
            approved_version = statement_of(record).credential_version
            return await self._in_thread(
                lambda: self.service.dispatch_request(args["credential_name"], args["url"],
                                                      args.get("method", "GET"), args.get("body", ""),
                                                      expected_version=approved_version,
                                                      approved_request=(challenge["kind"] == "request"),
                                                      approval_record=record))
        if status == "denied":
            return {"text": "Error: the human denied this request.", "blocked": True}
        return {"text": "Error: no human approved this request within the wait. It was cancelled; nothing was "
                        "sent. Ask again when the human is ready to approve (in the Agent Keychain app).",
                "blocked": True}



def _not_approved_message(status: str, challenge: dict) -> str:
    if status == "too_many_waiters":
        return "too many identical changes are waiting for this approval"
    if status == "denied":
        return "the human denied this change"
    return (f"this change needs a human's approval and none arrived within {APPROVAL_WAIT_SECONDS}s; "
            "it was cancelled and nothing changed. Ask again when the human is ready to approve")


class _NullLock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


# Widening operations that may be approved by signature instead of sudo.
# Enrolling or revoking approver keys is deliberately NOT among them: one
# signed approval could otherwise enroll a user-readable software key that
# then signs everything forever. Approver changes stay on the root path.
_CHANGE_OPS = {"store", "delete", "rotate", "grant", "allow_domain", "issue_surrogate", "ack_alerts",
               "set_scope", "set_budget", "set_approval_mode", "set_disabled", "set_audit_retention",
               "set_domains", "set_rate_limit"}
MAX_WAITERS_PER_CHALLENGE = 8
APPROVAL_WAIT_SECONDS = 90
# Everything that changes vault/registry policy state (reads and http_request
# are excluded so a waiting approval never blocks them).
# `approve` is included: a window approval opens a grant (a mutation).
_MUTATING_OPS = _CHANGE_OPS | {"register_approver", "revoke_approver", "revoke", "revoke_key", "backfill",
                               "approve", "deny"}
# Operations whose outcome (success or failure) is written to the audit log by
# the control channel. `approve`, `deny` and `split` record themselves inside
# the service with more detail, as does `set_audit_retention` (old and new
# value); refusals of ANY operation are always recorded.
_RECORDED_OPS = (_MUTATING_OPS | {"unsplit", "custody_pair"}) - {"approve", "deny", "set_audit_retention"}
_OP_NAME = re.compile(r"[a-z_]{1,40}")       # used with fullmatch: `$` alone would accept a trailing newline
REFUSALS_PER_KEY_PER_MINUTE = 10


# --- main -------------------------------------------------------------------------

async def serve(service, owner_uid: int, control_sock: Optional[socket.socket] = None,
                control_path: Optional[str] = None, gateway_sock: Optional[socket.socket] = None,
                gateway_port: Optional[int] = None, peer_uid_fn=peer_uid_or_none, ready=None,
                peer_info_fn=peer_info) -> None:
    from aiohttp import web
    from agent_keychain.gateway.server import Gateway

    control = ControlServer(service, owner_uid, peer_uid_fn, peer_info_fn)
    service.attach_loop(asyncio.get_running_loop())
    if control_sock is not None:
        _check_socket(control_sock, socket.AF_UNIX, CONTROL_NAME)
        server = await asyncio.start_unix_server(control.handle, sock=control_sock)
    else:
        if control_path is None:
            raise RuntimeError("no control socket (inherited or --control-socket)")
        if len(control_path.encode()) > 100:
            raise RuntimeError(f"control socket path too long for AF_UNIX: {control_path}")
        try:
            os.unlink(control_path)
        except FileNotFoundError:
            pass
        server = await asyncio.start_unix_server(control.handle, path=control_path)
        os.chmod(control_path, 0o660)

    runner = None
    if gateway_sock is not None or gateway_port is not None:
        gateway = Gateway(service.registry, service.vault)
        runner = web.AppRunner(gateway.app())
        await runner.setup()
        if gateway_sock is not None:
            _check_socket(gateway_sock, socket.AF_INET, GATEWAY_NAME)
            site = web.SockSite(runner, gateway_sock)
        else:
            site = web.TCPSite(runner, "127.0.0.1", gateway_port, reuse_address=True)
        await site.start()

    if ready is not None:
        ready.set()
    pruning = asyncio.get_running_loop().create_task(_prune_daily())
    try:
        async with server:
            await server.serve_forever()
    finally:
        pruning.cancel()
        if runner is not None:
            await runner.cleanup()


PRUNE_INTERVAL = 24 * 3600


async def _prune_daily() -> None:
    """Remove audit records past the chosen retention: once at start, then
    daily. Does nothing while the setting is "keep everything"."""
    while True:
        try:
            await asyncio.to_thread(audit_log.prune)
        except Exception:
            pass                      # never take the helper down over housekeeping
        await asyncio.sleep(PRUNE_INTERVAL)


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(prog="agent-keychain-helper")
    parser.add_argument("--config", default=os.environ.get("AGENT_KEYCHAIN_HELPER_RUNTIME", "/etc/agent-keychain/runtime.json"))
    parser.add_argument("--control-socket", default=None, help="bind here instead of an inherited socket (dev)")
    parser.add_argument("--gateway-port", type=int, default=None, help="bind 127.0.0.1:PORT instead of an inherited socket (dev)")
    parser.add_argument("--owner-uid", type=int, default=None, help="installation owner UID (dev override)")
    args = parser.parse_args(argv)

    cfg = {}
    try:
        with open(args.config) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        if args.control_socket is None:
            print(f"runtime config {args.config} unreadable and no --control-socket given", file=sys.stderr)
            sys.exit(2)
    apply_runtime_config(cfg)
    os.environ.pop("AGENT_KEYCHAIN_METADATA_ONLY", None)   # the helper *is* the secret holder

    from agent_keychain.helper.service import HelperService
    owner_uid = args.owner_uid if args.owner_uid is not None else int(cfg.get("owner_uid", os.getuid()))
    gateway_port = args.gateway_port if args.gateway_port is not None else cfg.get("gateway_port")
    service = HelperService(owner_uid=owner_uid, gateway_port=gateway_port)

    inherited = inherited_sockets()
    control_sock = inherited.get(CONTROL_NAME)
    gateway_sock = inherited.get(GATEWAY_NAME)
    asyncio.run(serve(service, owner_uid, control_sock=control_sock, control_path=args.control_socket,
                      gateway_sock=gateway_sock,
                      gateway_port=None if gateway_sock is not None else gateway_port))


if __name__ == "__main__":
    main()
