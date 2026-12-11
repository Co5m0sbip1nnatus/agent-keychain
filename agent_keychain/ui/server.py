"""
The local management UI's server.

A human-facing front end to the same vault and audit log the CLI uses. It is
bound to 127.0.0.1 and has no login, so three checks stand in for one:

  * a per-launch random token, handed to the browser in the URL fragment and
    required (as a header) on every API call — another process or web page
    that merely knows the port cannot call the API;
  * the Host header must name this listener — a DNS-rebinding page cannot
    reach it under its own hostname;
  * a browser-sent Origin must be this listener — no cross-site requests.

Honest limit: in user mode, code already running as you can read the token
(or simply run the CLI). The token keeps *other origins* out; it does not
make the UI a boundary against your own account. In helper mode the UI is
read-only: changes there go through the administrator / approval path.

Secrets flow one way: the browser may send one to be stored; no endpoint
ever returns one.
"""

import asyncio
import calendar
import hmac
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from aiohttp import web

from agent_keychain import __version__
from agent_keychain.audit import audit_log
from agent_keychain.vault.domain_policy import infer_domains

TOKEN_HEADER = "X-AK-Token"
DEFAULT_PORT = 7421
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
WEEK_SECONDS = 7 * 24 * 3600

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_MAX_SECRET = 8192
# The approval endpoints stay usable in helper mode, where everything else is
# read-only: they grant nothing by themselves. Making a key stricter is open
# to the owner's account anyway, and everything else they do is carried out by
# the helper only after it has verified a Touch ID signature.
_APPROVAL_PATH = re.compile(r"^/api/(keys/[^/]+/approval|approvals/[^/]+/(approve|deny)|touch-id/enable|setup/[a-z]+(/[0-9a-f]+)?)$")
_NOT_SET_UP = 428      # "set approval up first": the page does that, then repeats the request
_LATE_MARGIN = 3       # seconds before the asker's wait ends after which an approval is no longer submitted
_UI_MODES = {"off": "quiet", "window": "window", "per-request": "per-request"}
_MODE_RANK = {"quiet": 0, "window": 1, "per-request": 2}
_TOUCH_ID_OFF = ("Approval is not set up on this Mac yet. Turning this on asks for your administrator "
                 "password once.")

_touch_lock = threading.Lock()       # one fingerprint prompt at a time


_replace_key = threading.Event()   # the next set-up makes a new key instead of keeping the enrolled one
_rekeyed = False       # an unusable approval key was already replaced once in this run


class _UiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
_STATIC = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/app.css": ("app.css", "text/css"),
}


class _StillApplying(Exception):
    """An approved change the helper has not finished applying (a slow
    custodian, say). Neither done nor failed: the caller must not claim
    either."""


_PENDING_MESSAGE = "Approved. The helper is still applying it; the list will show the result."


def _still_applying() -> web.Response:
    return web.json_response({"pending": True, "message": _PENDING_MESSAGE}, status=202)


@dataclass
class UiConfig:
    token: str
    vault_factory: Callable[[], object]
    allowed_hosts: set            # {"127.0.0.1:7421", "localhost:7421"}
    read_only: bool = False
    read_only_reason: str = ""
    backend_label: str = ""
    vault: object = None          # opened on first use, then shared
    # All audit events, oldest first. None = this process's own audit file;
    # helper mode supplies a reader that asks the daemon, whose log it is.
    events_reader: Optional[Callable[[], list]] = None
    # Helper mode only. ``helper_factory`` returns a client for the daemon;
    # ``approver_loader`` returns this machine's approver device (Touch ID).
    # With both, a human can change a key's approval setting and answer
    # waiting approvals from the app — each such act is a fingerprint.
    helper_factory: Optional[Callable[[], object]] = None
    approver_loader: Optional[Callable[[], object]] = None
    # Performs one helper operation as root after the human has answered the
    # system's administrator prompt; used once, to enroll this Mac's Touch ID.
    root_call: Optional[Callable] = None
    # First-run set-up (helper mode). ``setup_state`` is the file that says
    # it has been gone through; None = no first-run flow. The rest can be
    # replaced in tests.
    setup_state: Optional[str] = None
    setup_home: Optional[str] = None
    connect_agent: Optional[Callable] = None
    disconnect_agent: Optional[Callable] = None
    find_keys: Optional[Callable] = None
    list_sessions: Optional[Callable] = None     # tests: the agent sessions open right now
    list_processes: Optional[Callable] = None    # tests: this account's processes
    list_shadowed: Optional[Callable] = None     # tests: folders where another setting takes our place
    unshadow: Optional[Callable] = None
    events_cap: int = 5000                       # most events events_reader returns (the helper's MAX_AUDIT_EVENTS)


CFG = web.AppKey("cfg", UiConfig)


def _err(status: int, message: str) -> web.Response:
    return web.json_response({"error": message}, status=status)


def _event_ts(event: dict) -> Optional[float]:
    try:
        return calendar.timegm(time.strptime(event.get("ts", ""), "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


_events_cache: dict = {"key": None, "events": []}


def _local_events() -> list:
    """Every event in the local audit file, re-parsed only when the file has
    changed: the page polls, and an append-only log only grows."""
    path = audit_log.audit_path()
    try:
        st = os.stat(path)
        key = (path, st.st_ino, st.st_size, st.st_mtime_ns)      # the inode too: pruning replaces the file
    except OSError:
        return []
    if _events_cache["key"] != key:
        _events_cache["events"] = audit_log.read_events(limit=0)
        _events_cache["key"] = key
    return _events_cache["events"]


def _all_events(cfg) -> list:
    return cfg.events_reader() if cfg.events_reader is not None else _local_events()


def _usage(events: list, now: float) -> dict:
    """Per-credential 7-day counts and last successful use, from the audit log."""
    usage: dict = {}
    for e in events:
        if not audit_log.is_use(e):       # administration and client reports are not use of the key
            continue
        ts = _event_ts(e)
        if ts is None:
            continue
        u = usage.setdefault(e.get("credential", ""), {"week": 0, "blocked": 0, "last_used": None})
        if now - ts <= WEEK_SECONDS:
            u["week"] += 1
            if e.get("decision") == audit_log.BLOCKED:
                u["blocked"] += 1
        if e.get("decision") == audit_log.ALLOWED and (u["last_used"] is None or ts > u["last_used"]):
            u["last_used"] = ts
    return usage


def _public_key(entry, usage: dict) -> dict:
    """A credential as the UI sees it. Never the secret, nor its fingerprint."""
    u = usage.get(entry.name, {"week": 0, "blocked": 0, "last_used": None})
    return {
        "name": entry.name,
        "service_type": entry.service_type,
        "auth_type": entry.auth_type,
        "allowed_domains": list(entry.allowed_domains),
        "allowed_methods": list(entry.allowed_methods),
        "allowed_paths": list(entry.allowed_paths),
        "allowed_commands": list(entry.allowed_commands),
        "rate_limit_per_min": entry.rate_limit_per_min,
        "require_approval": bool(entry.require_approval),
        "approval_mode": _approval_mode(entry),
        "disabled": bool(getattr(entry, "disabled", False)),
        "created_at": entry.created_at,
        "last_rotated_at": entry.last_rotated_at,
        "week": u["week"],
        "blocked": u["blocked"],
        "last_used": u["last_used"],
    }


def _parse_domains(raw) -> Optional[list]:
    """Validated, lower-cased domain list; None if any item is not a plain
    hostname. The wildcard is refused: storing a key unrestricted is a loud
    CLI opt-out (`store --allow-any`), not a text field."""
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 20:
        return None
    out = []
    for item in raw:
        if not isinstance(item, str):
            return None
        d = item.strip().lower().rstrip(".")
        if not d:
            continue
        if not _DOMAIN_RE.match(d):
            return None
        if d not in out:
            out.append(d)
    return out


@web.middleware
async def _guard(request: web.Request, handler):
    cfg: UiConfig = request.app[CFG]
    if request.headers.get("Host", "") not in cfg.allowed_hosts:
        return _err(403, "bad host")
    origin = request.headers.get("Origin")
    if origin is not None and origin not in {f"http://{h}" for h in cfg.allowed_hosts}:
        return _err(403, "bad origin")
    if request.path.startswith("/api/"):
        given = request.headers.get(TOKEN_HEADER, "")
        if not hmac.compare_digest(given.encode(), cfg.token.encode()):
            return _err(401, "missing or wrong token")
        if cfg.read_only and request.method not in ("GET", "HEAD") and not _APPROVAL_PATH.match(request.path):
            return _err(403, cfg.read_only_reason or "read-only")
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        response = _err(exc.status, exc.reason or "error")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = _CSP
    return response


async def _static(request: web.Request) -> web.Response:
    name, ctype = _STATIC[request.path]
    with open(os.path.join(STATIC_DIR, name), "r", encoding="utf-8") as f:
        return web.Response(text=f.read(), content_type=ctype, charset="utf-8")


def _vault(request: web.Request):
    """One vault per app, opened on first use (a keychain prompt, if any,
    happens when the human first loads the list — not at server start)."""
    cfg = request.app[CFG]
    if cfg.vault is None:
        cfg.vault = cfg.vault_factory()
    cfg.vault.reload()
    return cfg.vault


async def _json_body(request: web.Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise web.HTTPBadRequest(reason="body must be JSON")
    if not isinstance(body, dict):
        raise web.HTTPBadRequest(reason="body must be a JSON object")
    return body


def _approval_mode(entry) -> str:
    """off / window / per-request, as the UI names the helper's modes."""
    from agent_keychain.helper.approval import approval_mode_for
    mode = approval_mode_for(entry)
    return "off" if mode == "quiet" else mode


def _touch_id(cfg: UiConfig) -> dict:
    """Whether a fingerprint can approve things from this app right now."""
    if cfg.helper_factory is None or cfg.approver_loader is None:
        return {"supported": False, "enabled": False,
                "reason": "Touch ID approval needs the separate-account helper (agent-keychain helper plan)."}
    try:
        approver = cfg.approver_loader()
        listed = [a for a in cfg.helper_factory().call("approvers") if not a.get("revoked_at")]
        active = {a["id"] for a in listed}
        enrolled = any(a.get("kind") == "secure-enclave" for a in listed)
    except Exception:
        return {"supported": True, "enabled": False, "enrolled": False, "reason": "The helper is not answering."}
    # Only the Secure Enclave device: its signature needs a fingerprint. The
    # demo software key would sign for anything running in this account.
    enabled = (approver is not None and getattr(approver, "kind", "") == "secure-enclave"
               and getattr(approver, "policy", "") == "presence"
               and bool(getattr(approver, "approver_id", None)) and approver.approver_id in active)
    # ``enrolled``: the helper still accepts a Touch ID approver, whether or
    # not this app can load the key for it. Enrolled but not enabled means
    # the key here went missing; that enrollment can still be taken away.
    return {"supported": True, "enabled": enabled, "enrolled": enrolled, "reason": "" if enabled else _TOUCH_ID_OFF}


def _pending(cfg: UiConfig) -> list:
    """Approvals waiting for a human, oldest first. The summary is the
    helper's own description of exactly what would be approved."""
    if cfg.helper_factory is None:
        return []
    try:
        rows = cfg.helper_factory().call("pending_approvals") or []
    except Exception:
        return []
    return [{"id": str(c.get("id", "")), "kind": str(c.get("kind", "")), "credential": str(c.get("credential", "")),
             "summary": str(c.get("summary", ""))[:400], "expires_at": c.get("expires_at")} for c in rows[:20]]


def _sign_and_approve(cfg: UiConfig, challenge: dict, still_wanted: Optional[Callable[[], bool]] = None) -> None:
    """Ask for the fingerprint and hand the signature to the helper. The
    signer shows the statement's own summary in the system prompt and signs
    exactly those bytes; the helper verifies them against what it stored."""
    import base64
    approver = cfg.approver_loader()
    if approver is None or not getattr(approver, "approver_id", None):
        raise _UiError(409, _TOUCH_ID_OFF)
    statement = challenge["statement"].encode("utf-8")
    with _touch_lock:
        try:
            signature = approver.sign(statement, challenge.get("summary", ""))
        except PermissionError as exc:
            if "unable to sign" in str(exc) or "load key" in str(exc):
                # the device refused the key itself; no prompt was ever shown
                if cfg.root_call is not None and not _rekeyed:
                    _replace_key.set()               # the set-up that follows makes a new key
                    raise _UiError(_NOT_SET_UP, "The approval key on this Mac has to be set up again.")
                raise _UiError(409, "This Mac could not use its approval key, so no prompt was shown. "
                                    "Nothing was changed.")
            raise _UiError(403, "Not approved: the Touch ID or password prompt was cancelled or did not match.")
    # The helper stops waiting for a change before the challenge itself
    # expires. A signature handed over after that would be accepted and then
    # apply to nothing; if the request that needed it is gone, do not submit.
    if still_wanted is not None and not still_wanted():
        raise _UiError(408, "That took too long and the request was dropped. Nothing was changed; try again.")
    try:
        cfg.helper_factory().call("approve", challenge_id=challenge["id"], approver_id=approver.approver_id,
                                  signature_b64=base64.b64encode(signature).decode(),
                                  statement_b64=base64.b64encode(statement).decode())
    except Exception as exc:
        raise _UiError(409, f"The helper did not accept the approval ({getattr(exc, 'code', 'error')}).")


def _approved_change(cfg: UiConfig, op: str, args: dict, before: dict) -> None:
    """Carry out one policy change that the helper only accepts with a
    human's signature, and obtain that signature here.

    The helper answers such a request by creating a challenge and waiting.
    Which challenge to sign is decided by content, never by arrival: only the
    one whose digest equals the digest of *this* change on *this* state is
    signed. Something else in the account asking for a different change at the
    same moment gets no signature from this click."""
    from agent_keychain.helper import approval as A
    state = _touch_id(cfg)
    if not state["enabled"]:
        raise _UiError(_NOT_SET_UP, state["reason"])
    expected = A.digest(A.change_descriptor(op, args, before))
    outcome: dict = {}

    def call() -> None:
        try:
            outcome["result"] = cfg.helper_factory().call(op, **args)
        except Exception as exc:
            outcome["error"] = exc
    worker = threading.Thread(target=call, daemon=True)
    worker.start()

    helper = cfg.helper_factory()
    challenge = None
    deadline = time.monotonic() + 10
    while challenge is None and worker.is_alive() and time.monotonic() < deadline:
        for c in helper.call("pending_approvals") or []:
            try:
                if c.get("kind") == "policy_change" and A.statement_of(c).digest == expected:
                    challenge = c
                    break
            except Exception:
                continue
        if challenge is None:
            time.sleep(0.15)
    if challenge is None:
        worker.join(2)
        if "result" in outcome:
            return                                   # the helper applied it without asking
        code = getattr(outcome.get("error"), "code", "")
        raise _UiError(409, "The helper did not offer this change for approval"
                            + (f" ({code})." if code else "."))
    try:
        _sign_and_approve(cfg, challenge, still_wanted=worker.is_alive)
    except _UiError:
        try:
            helper.call("deny", challenge_id=challenge["id"])      # release the waiting request, void the challenge
        except Exception:
            pass
        worker.join(5)
        raise
    worker.join(20)
    if worker.is_alive():
        # approved and still running (a slow custodian, say): the outcome is not known yet, not a failure
        raise _StillApplying()
    if "error" in outcome:
        raise _UiError(409, "Approved, but the helper did not apply the change. Try again.")


async def api_state(request: web.Request) -> web.Response:
    cfg: UiConfig = request.app[CFG]

    def work():
        return {"version": __version__, "backend": cfg.backend_label,
                "read_only": cfg.read_only, "read_only_reason": cfg.read_only_reason,
                "touch_id": _touch_id(cfg), "pending": _pending(cfg)}
    return web.json_response(await asyncio.to_thread(work))


# What this app needs from the helper beyond what the first helpers had. One
# that lacks any of these was installed before this app and is said to be older.
_NEEDS_OPS = ("audit_retention", "set_audit_retention", "set_domains", "set_rate_limit")


def _status(cfg: UiConfig) -> dict:
    """What a person needs to know to tell whether this installation is
    working, and the few things about it they can change from here."""
    from agent_keychain.helper import install as hinst
    out = {"version": __version__, "mode": "helper" if cfg.helper_factory is not None else "local",
           "helper": None, "approval": _touch_id(cfg), "standins": [], "alerts": [],
           "app_installed": os.path.isdir(hinst.APP_BUNDLE), "removable": cfg.root_call is not None}
    if cfg.helper_factory is None:
        return out
    try:
        helper = cfg.helper_factory()
        hello = helper.call("hello")
    except Exception as exc:
        out["helper"] = {"answering": False, "reason": getattr(exc, "code", type(exc).__name__)}
        return out
    ops = hello.get("ops") if isinstance(hello.get("ops"), list) else []
    out["helper"] = {"answering": True, "version": str(hello.get("package") or ""), "keys": hello.get("credentials"),
                     "outdated": any(op not in ops for op in _NEEDS_OPS)}
    # Each list on its own: one that cannot be read must not empty the other,
    # and an unread list is said to be unread, not shown as "none".
    out["unread"] = []
    try:
        out["standins"] = [{"handle": str(k.get("handle", "")), "key": str(k.get("credential", "")),
                            "source": str(k.get("source", ""))[:200], "requests": k.get("request_count") or 0,
                            "today": (k.get("today") or {}).get("requests") or 0}
                           for k in helper.call("keys") or [] if not k.get("revoked")][:100]
    except Exception:
        out["unread"].append("stand-in keys")
    try:
        out["alerts"] = [{"ts": a.get("ts"), "kind": str(a.get("kind", ""))[:40], "message": str(a.get("message", ""))[:300]}
                         for a in helper.call("alerts") or []][:50]
    except Exception:
        out["unread"].append("alerts")
    return out


async def api_status(request: web.Request) -> web.Response:
    return web.json_response(await asyncio.to_thread(_status, request.app[CFG]))


async def api_touch_id_disable(request: web.Request) -> web.Response:
    """Stop this Mac's Touch ID or password from approving changes. From then
    on, changes that allow more need an administrator in a terminal. macOS
    asks for the administrator password, as for turning it on."""
    cfg: UiConfig = request.app[CFG]

    def work():
        if cfg.helper_factory is None or cfg.root_call is None:
            raise _UiError(409, _touch_id(cfg)["reason"])
        from agent_keychain.approvers import touch_id
        with _touch_lock:
            # What counts is what the helper has enrolled, not whether this
            # Mac's key can be loaded right now: a key that has gone missing
            # here must not leave its enrollment standing and called "off".
            enrolled = [a for a in cfg.helper_factory().call("approvers") or []
                        if not a.get("revoked_at") and a.get("kind") == "secure-enclave"]
            if enrolled:
                try:
                    cfg.root_call("disable")
                except touch_id.SetupError as exc:
                    raise _UiError(403 if "Cancelled" in str(exc) else 409, str(exc))
        return {"touch_id": _touch_id(cfg)}
    try:
        return web.json_response(await asyncio.to_thread(work))
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")


async def api_standin_revoke(request: web.Request) -> web.Response:
    """Stop a stand-in key from working. The tool that was given it stops
    being able to use the real key through it; the real key is untouched.
    Taking access away needs nobody's approval."""
    cfg: UiConfig = request.app[CFG]
    handle = request.match_info["handle"]
    if cfg.helper_factory is None:
        return _err(409, "Stand-in keys are managed by the helper.")
    try:
        done = await asyncio.to_thread(lambda: cfg.helper_factory().call("revoke_key", handle=handle))
    except Exception as exc:
        code = getattr(exc, "code", type(exc).__name__)
        return _err(404 if code in ("not_found", "ambiguous") else 502,
                    "No active stand-in key matches that." if code in ("not_found", "ambiguous")
                    else f"The helper refused or did not answer ({code}).")
    return web.json_response({"revoked": str(done.get("handle", handle))})


async def api_alerts_ack(request: web.Request) -> web.Response:
    """Mark the helper's alerts as seen. An alert is how the helper tells the
    human something happened; clearing them is the human's to do, so it is
    approved like a change."""
    cfg: UiConfig = request.app[CFG]
    if cfg.helper_factory is None:
        return _err(409, "Alerts come from the helper.")
    try:
        await asyncio.to_thread(_approved_change, cfg, "ack_alerts", {}, {})
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    return web.json_response({"acknowledged": True})


async def api_uninstall(request: web.Request) -> web.Response:
    """Remove Agent Keychain from this Mac: first what it put into the user's
    own agents (their registrations and the guard hook), then, after the
    administrator dialog, the helper, its code and the app. The stored keys
    are deleted only if asked for in so many words."""
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    purge = body.get("delete_keys") is True
    if purge and body.get("confirm") != "DELETE":
        return _err(400, "Type DELETE to confirm deleting the stored keys.")
    if cfg.root_call is None:
        return _err(409, "This installation is removed from a terminal (see the README).")

    def work():
        from agent_keychain.approvers import touch_id
        from agent_keychain.ui import setup
        # Loaded now, used afterwards: when this app runs from the installed
        # copy, the administrator step deletes the very files these come from.
        import contextlib, io                                   # noqa: E401,F401
        from agent_keychain import cli                          # noqa: F401
        notes = []
        try:
            result = cfg.root_call("remove-all" if purge else "remove")
        except touch_id.SetupError as exc:
            raise _UiError(403 if "Cancelled" in str(exc) else 409, str(exc))
        # only once the helper is really gone: taking the agents' set-up away
        # first would leave them without it if the administrator dialog is cancelled
        for agent in setup.AGENTS:
            try:
                (cfg.disconnect_agent or (lambda a: setup.disconnect(a, cfg.setup_home)))(agent.id)
            except Exception:
                notes.append(f"{agent.label} still lists Agent Keychain; remove it there by hand.")
        try:
            _remove_hook()
        except Exception:
            notes.append("The Claude Code guard hook could not be removed; remove it from Claude Code's settings.")
        return {"removed": True, "keys_deleted": bool(isinstance(result, dict) and result.get("purged")), "notes": notes}
    try:
        return web.json_response(await asyncio.to_thread(work))
    except _UiError as exc:
        return _err(exc.status, exc.message)


def _remove_hook() -> None:
    import contextlib
    import io
    from agent_keychain import cli
    with contextlib.redirect_stdout(io.StringIO()):
        cli.cmd_uninstall(None)


async def api_touch_id_enable(request: web.Request) -> web.Response:
    """Make this Mac's fingerprint an approver: create the Secure Enclave key
    if there is none, then enroll it with the helper. The enrollment is the
    helper's root-only operation; macOS asks the human for the administrator
    password, and only then does it happen."""
    cfg: UiConfig = request.app[CFG]

    def work():
        if cfg.helper_factory is None or cfg.root_call is None:
            raise _UiError(409, _touch_id(cfg)["reason"])
        from agent_keychain.approvers import touch_id
        with _touch_lock:
            try:
                global _rekeyed
                replace = _replace_key.is_set()
                touch_id.enable(cfg.helper_factory(), cfg.root_call, replace=replace)
                if replace:
                    # only now: a cancelled administrator dialog leaves the
                    # request standing, so the next try offers set-up again.
                    # A key replaced once is not replaced again in this run:
                    # never loop on the administrator dialog.
                    _replace_key.clear()
                    _rekeyed = True
            except touch_id.SetupError as exc:
                raise _UiError(409, str(exc))
        return _touch_id(cfg)
    try:
        state = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    return web.json_response({"touch_id": state})


async def api_set_approval(request: web.Request) -> web.Response:
    """Per key: whether using it needs a fingerprint (each request, or once
    per window). Stricter takes effect at once; looser is itself a change
    that needs the fingerprint."""
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    target = _UI_MODES.get(body.get("mode")) if isinstance(body.get("mode"), str) else None
    if target is None:
        return _err(400, "mode must be off, window or per-request")
    name = request.match_info["name"]

    def work():
        state = _touch_id(cfg)
        if not state["enabled"]:
            raise _UiError(_NOT_SET_UP, state["reason"])
        from agent_keychain.helper.approval import approval_mode_for
        from types import SimpleNamespace
        helper = cfg.helper_factory()
        before = helper.call("get", name=name)
        if not isinstance(before, dict):
            raise _UiError(404, "no such key")
        current = approval_mode_for(SimpleNamespace(**before))
        if target != current:
            args = {"name": name, "mode": target}
            if _MODE_RANK[target] > _MODE_RANK[current]:
                helper.call("set_approval_mode", **args)
            else:
                _approved_change(cfg, "set_approval_mode", args, before)
        vault = _vault(request)
        return _public_key(vault.get(name), _usage(_all_events(cfg), time.time()))
    try:
        key = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    return web.json_response({"key": key})


async def api_decide(request: web.Request) -> web.Response:
    """Approve (with a fingerprint) or deny one waiting approval."""
    cfg: UiConfig = request.app[CFG]
    challenge_id = request.match_info["id"]
    approve = request.match_info["decision"] == "approve"

    def work():
        if cfg.helper_factory is None:
            raise _UiError(409, _TOUCH_ID_OFF)
        helper = cfg.helper_factory()
        if not approve:
            helper.call("deny", challenge_id=challenge_id)
            return "denied"
        if not _touch_id(cfg)["enabled"]:
            raise _UiError(409, _TOUCH_ID_OFF)
        challenge = next((c for c in helper.call("pending_approvals") or [] if c.get("id") == challenge_id), None)
        if challenge is None:
            raise _UiError(404, "That approval is no longer waiting.")
        # The request that asked stops waiting before the challenge itself
        # expires. An approval arriving after that would open a window (or
        # sit approved) for nothing that is still asking: only approve while
        # the asker can still be there, and check again once the prompt is answered.
        from agent_keychain.helper.service import APPROVAL_WAIT
        created = challenge.get("created_at")
        deadline = (float(created) if isinstance(created, (int, float)) else time.time()) + APPROVAL_WAIT - _LATE_MARGIN

        def in_time() -> bool:
            return time.time() < deadline
        if not in_time():
            raise _UiError(408, "That request stopped waiting. Nothing was approved; it can be asked again.")
        _sign_and_approve(cfg, challenge, still_wanted=in_time)
        return "approved"
    try:
        status = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    return web.json_response({"id": challenge_id, "status": status})


async def api_keys(request: web.Request) -> web.Response:
    def work():
        entries = _vault(request).list_credentials()
        usage = _usage(_all_events(request.app[CFG]), time.time())
        return sorted((_public_key(e, usage) for e in entries), key=lambda k: k["name"].lower())
    return web.json_response({"keys": await asyncio.to_thread(work)})


def _checked_key_fields(body: dict):
    """(name, service_type, domains) or a 400 response."""
    name = body.get("name")
    service_type = body.get("service_type")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return _err(400, "Name: letters, digits, dot, dash or underscore, up to 64 characters.")
    if not isinstance(service_type, str) or not _TYPE_RE.match(service_type.strip().lower()):
        return _err(400, "Service: a short lower-case name such as github or openai.")
    service_type = service_type.strip().lower()
    domains = _parse_domains(body.get("allowed_domains"))
    if domains is None:
        return _err(400, "Allowed domain: plain host names only, such as api.github.com.")
    if not domains:
        domains = infer_domains(service_type)
    if not domains:
        return _err(400, f"No default domain is known for '{service_type}'. Enter the domain this key may be sent to.")
    return name, service_type, domains


def _store_new_key(request: web.Request, name: str, secret: str, service_type: str, domains: list):
    """Store a key that does not exist yet. Returns its public form, or None
    if the name is taken."""
    cfg: UiConfig = request.app[CFG]
    vault = _vault(request)
    if cfg.helper_factory is not None:
        # Helper mode: registering a key is the helper's to do, and it does
        # it only for a human. The secret goes to the helper with the
        # request; what the human is shown and signs names the key, its
        # service and its domains, never the value.
        if vault.get(name) is not None:
            return None
        _approved_change(cfg, "store", {"name": name, "secret": secret, "service_type": service_type,
                                        "allowed_domains": domains}, None)
        vault.reload()
        return _public_key(vault.get(name), {})
    with vault.locked():
        vault.reload()
        if vault.get(name) is not None:
            return None
        vault.store(name, secret, service_type, allowed_domains=domains)
    return _public_key(vault.get(name), {})


async def api_add_key(request: web.Request) -> web.Response:
    body = await _json_body(request)
    name = body.get("name")
    service_type = body.get("service_type")
    secret = body.get("secret")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        return _err(400, "Name: letters, digits, dot, dash or underscore, up to 64 characters.")
    if not isinstance(service_type, str) or not _TYPE_RE.match(service_type.strip().lower()):
        return _err(400, "Service: a short lower-case name such as github or openai.")
    service_type = service_type.strip().lower()
    if not isinstance(secret, str) or not secret or len(secret) > _MAX_SECRET or secret != secret.strip():
        return _err(400, "Secret: required, with no leading or trailing spaces.")
    domains = _parse_domains(body.get("allowed_domains"))
    if domains is None:
        return _err(400, "Allowed domain: plain host names only, such as api.github.com.")
    if not domains:
        domains = infer_domains(service_type)
    if not domains:
        return _err(400, f"No default domain is known for '{service_type}'. Enter the domain this key may be sent to.")

    try:
        created = await asyncio.to_thread(_store_new_key, request, name, secret, service_type, domains)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    if created is None:
        return _err(409, f"A key named '{name}' already exists.")
    return web.json_response({"key": created}, status=201)


async def api_set_disabled(request: web.Request) -> web.Response:
    body = await _json_body(request)
    disabled = body.get("disabled")
    if not isinstance(disabled, bool):
        return _err(400, "disabled must be true or false")
    name = request.match_info["name"]

    cfg: UiConfig = request.app[CFG]

    def work():
        vault = _vault(request)
        if cfg.helper_factory is not None and not disabled:
            # switching a key back on gives access back: a human approves it
            before = cfg.helper_factory().call("get", name=name)
            if not isinstance(before, dict):
                return None
            if before.get("disabled"):
                _approved_change(cfg, "set_disabled", {"name": name, "disabled": False}, before)
            vault.reload()
        elif not vault.set_disabled(name, disabled):       # off: immediate, in either mode
            return None
        return _public_key(vault.get(name), _usage(_all_events(cfg), time.time()))
    try:
        key = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    if key is None:
        return _err(404, "no such key")
    return web.json_response({"key": key})


_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_PATH_RE = re.compile(r"^/[\x21-\x7e]{0,199}$")          # starts with a slash; printable, no spaces


def _rule_change(body: dict):
    """One rule of a key, as asked for: (helper operation, its arguments,
    does-it-widen function, local setter), or an error message. Exactly one
    rule per request, so that one approval is about one change."""
    from agent_keychain.helper import authz
    given = [k for k in ("allowed_domains", "allowed_methods", "allowed_paths", "rate_limit_per_min") if k in body]
    if len(given) != 1:
        return "Change one rule at a time."
    field, value = given[0], body[given[0]]
    if field == "allowed_domains":
        domains = _parse_domains(value)
        if domains is None:
            return "Allowed domains: plain host names only, such as api.github.com."
        if not domains:
            # an empty list would block every request, silently; the switch says that out loud
            return "Keep at least one domain. To stop a key being used, switch it off instead."
        return ("set_domains", {"allowed_domains": domains}, authz.domains_widen,
                lambda vault, name: vault.set_allowed_domains(name, domains))
    if field == "allowed_methods":
        if not isinstance(value, list) or len(value) > len(_METHODS) or not all(isinstance(m, str) for m in value):
            return "Methods: a list such as GET, POST."
        methods = list(dict.fromkeys(m.strip().upper() for m in value if m.strip()))
        if any(m not in _METHODS for m in methods):
            return "Methods: " + ", ".join(_METHODS) + "."
        return ("set_scope", {"allowed_methods": methods}, authz._scope_widens,
                lambda vault, name: vault.set_scope(name, allowed_methods=methods))
    if field == "allowed_paths":
        if not isinstance(value, list) or len(value) > 20 or not all(isinstance(p, str) for p in value):
            return "Paths: a list such as /repos/*."
        paths = list(dict.fromkeys(p.strip() for p in value if p.strip()))
        if any(not _PATH_RE.match(p) for p in paths):
            return "Paths: each starts with / and has no spaces, such as /repos/*."
        return ("set_scope", {"allowed_paths": paths}, authz._scope_widens,
                lambda vault, name: vault.set_scope(name, allowed_paths=paths))
    if value is not None and (not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= authz.MAX_RATE):
        return f"Rate limit: a whole number from 1 to {authz.MAX_RATE}, or none."
    return ("set_rate_limit", {"per_minute": value}, authz.rate_widens,
            lambda vault, name: vault.set_rate_limit(name, value))


def _change_domains(cfg: UiConfig, helper, name: str, wanted: list, before: dict) -> None:
    """Bring a key's domain list to ``wanted``, in one change.

    Taking domains away needs nobody. Adding some and keeping the rest is
    approved as the addition alone, so the human reads only what is new,
    however long the list already is. Adding and removing at once is approved
    as the whole new list: one change, so the key is never left reaching both
    the old places and the new ones."""
    from types import SimpleNamespace
    from agent_keychain.helper import approval as A, authz
    current = list(before.get("allowed_domains") or [])
    if not authz.domains_widen({"allowed_domains": wanted}, SimpleNamespace(**before)):
        helper.call("set_domains", name=name, allowed_domains=wanted)
        return
    added = [d for d in wanted if d not in current]
    if all(d in wanted for d in current):          # nothing dropped, whatever order the list was typed in
        op, args = "allow_domain", {"name": name, "allowed_domains": added}
    else:
        op, args = "set_domains", {"name": name, "allowed_domains": wanted}
    try:
        A.change_summary(op, args)
    except A.ApprovalError:
        raise _UiError(400, "That is too much to show on one approval prompt. Add the new domains first, "
                            "a few at a time, then remove the others.")
    _approved_change(cfg, op, args, before)


async def api_set_rule(request: web.Request) -> web.Response:
    """Change where, how or how often a key may be used. A change that only
    takes away (a domain removed, a method dropped, a lower limit) applies at
    once. One that allows more is approved by the human, with the helper."""
    from types import SimpleNamespace
    cfg: UiConfig = request.app[CFG]
    name = request.match_info["name"]
    change = _rule_change(await _json_body(request))
    if isinstance(change, str):
        return _err(400, change)
    op, args, widens, local = change

    def work():
        vault = _vault(request)
        if cfg.helper_factory is not None:
            helper = cfg.helper_factory()
            before = helper.call("get", name=name)
            if not isinstance(before, dict):
                return None
            full = {"name": name, **args}
            if op == "set_domains":
                _change_domains(cfg, helper, name, args["allowed_domains"], before)
            elif widens(full, SimpleNamespace(**before)):
                _approved_change(cfg, op, full, before)
            else:
                helper.call(op, **full)
            vault.reload()
        elif not local(vault, name):
            return None
        entry = vault.get(name)
        return _public_key(entry, _usage(_all_events(cfg), time.time())) if entry is not None else None
    try:
        key = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        if getattr(exc, "code", "") == "unknown_op":
            return _err(409, "The installed helper is older than this app. Reinstall the helper to change this.")
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    if key is None:
        return _err(404, "no such key")
    return web.json_response({"key": key})


async def api_replace_secret(request: web.Request) -> web.Response:
    """Put a new value into an existing key. Its name, the domains it may be
    sent to, its other rules and its history stay as they are. This is what
    follows "replace this key at its provider": the new value goes in here
    and the old one is revoked there.

    A new value changes whose account requests are made with, so with the
    helper it is approved by the human like any change that gives access."""
    cfg: UiConfig = request.app[CFG]
    name = request.match_info["name"]
    body = await _json_body(request)
    secret = body.get("secret")
    if not isinstance(secret, str) or not secret or len(secret) > _MAX_SECRET or secret != secret.strip():
        return _err(400, "Secret: required, with no leading or trailing spaces.")

    def work():
        vault = _vault(request)
        if cfg.helper_factory is not None:
            before = cfg.helper_factory().call("get", name=name)
            if not isinstance(before, dict):
                return None
            _approved_change(cfg, "rotate", {"name": name, "new_secret": secret}, before)
            vault.reload()
        elif not vault.rotate(name, secret):
            return None
        entry = vault.get(name)
        return _public_key(entry, _usage(_all_events(cfg), time.time())) if entry is not None else None
    try:
        key = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except ValueError:
        return _err(400, "That value cannot be stored for this key.")
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    if key is None:
        return _err(404, "no such key")
    return web.json_response({"key": key})


async def api_delete_key(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    cfg: UiConfig = request.app[CFG]

    def work():
        if cfg.helper_factory is not None:
            before = cfg.helper_factory().call("get", name=name)
            if not isinstance(before, dict):
                return False
            _approved_change(cfg, "delete", {"name": name}, before)
            return True
        return _vault(request).delete(name)
    try:
        deleted = await asyncio.to_thread(work)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    if not deleted:
        return _err(404, "no such key")
    return web.json_response({"deleted": name})


def _retention(cfg: UiConfig, preview_days=None) -> dict:
    """How long audit records are kept. ``protected`` says whether shortening
    it takes a human's approval (helper mode) or whether anything running in
    this account could do the same (no helper)."""
    if cfg.helper_factory is None:
        return {**audit_log.retention_info(preview_days), "protected": False}
    outdated = {"days": None, "oldest": None, "supported": False, "protected": True, "outdated": True}
    if _old_helper["yes"]:
        return outdated
    args = {} if preview_days is None else {"preview_days": preview_days}
    try:
        info = cfg.helper_factory().call("audit_retention", **args)
    except Exception as exc:
        if getattr(exc, "code", "") == "unknown_op":
            # A helper installed before this setting existed: it never deletes.
            # Remembered until the app restarts, so the page's polling does not
            # keep asking it for something it will refuse (and log) each time.
            _old_helper["yes"] = True
            return outdated
        raise
    return {**info, "protected": True}


_old_helper = {"yes": False}


def _days_param(raw):
    """A request's ``days``: None (keep everything) or a whole number in bounds."""
    if raw is None:
        return None
    if not audit_log.valid_retention(raw):
        raise _UiError(400, f"Choose {audit_log.MIN_RETENTION_DAYS} to {audit_log.MAX_RETENTION_DAYS} days, "
                            "or never delete.")
    return raw


async def api_retention(request: web.Request) -> web.Response:
    cfg: UiConfig = request.app[CFG]
    raw = request.query.get("preview")
    try:
        preview = _days_param(int(raw)) if raw not in (None, "") else None
    except (ValueError, _UiError):
        return _err(400, "preview must be a number of days")
    try:
        return web.json_response(await asyncio.to_thread(_retention, cfg, preview))
    except Exception as exc:
        return _err(502, f"The helper did not answer ({getattr(exc, 'code', type(exc).__name__)}).")


async def api_set_retention(request: web.Request) -> web.Response:
    """Choose how long audit records are kept. Keeping them longer is
    immediate. Keeping them for less time deletes records, so in helper mode
    it is approved by the human like any change that gives something away."""
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    try:
        days = _days_param(body.get("days"))
    except _UiError as exc:
        return _err(exc.status, exc.message)

    def work():
        if cfg.helper_factory is None:
            if days is not None and not audit_log.retention_supported():
                raise _UiError(400, "Automatic removal is not available on this system.")
            try:
                audit_log.apply_retention(days)
            except OSError:
                raise _UiError(500, "Couldn’t save the setting. Nothing was changed on purpose; check it again.")
            return _retention(cfg)
        current = _retention(cfg)
        if current.get("outdated"):
            raise _UiError(409, "The installed helper is older than this app. Reinstall the helper to use this setting.")
        before = current.get("days")
        if days is not None and (before is None or days < before):
            _approved_change(cfg, "set_audit_retention", {"days": days}, {"audit_retention_days": before})
        else:
            cfg.helper_factory().call("set_audit_retention", days=days)
        return _retention(cfg)
    try:
        return web.json_response(await asyncio.to_thread(work))
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")


async def _local_pruning(app: web.Application):
    """Without a helper the log is this account's own file and nothing else
    tends it: remove records past the retention when the app starts, then
    daily while it runs."""
    async def loop():
        while True:
            try:
                await asyncio.to_thread(audit_log.prune)
            except Exception:
                pass
            await asyncio.sleep(24 * 3600)
    task = asyncio.get_running_loop().create_task(loop())
    yield
    task.cancel()


async def api_monitor(request: web.Request) -> web.Response:
    """The Monitoring page for one set of filters (see ui/monitor.py)."""
    from agent_keychain.ui import monitor, setup
    cfg: UiConfig = request.app[CFG]
    query = request.query

    def number(name):
        raw = query.get(name)
        if raw in (None, ""):
            return None
        value = float(raw)
        if value != value or abs(value) > 1e12:
            raise ValueError(name)
        return value
    try:
        since, until = number("from"), number("to")
        limit = int(query.get("limit", "200"))
    except ValueError:
        return _err(400, "from, to and limit must be numbers")
    res = query.get("result", "")
    if res not in ("",) + monitor.RESULTS:
        return _err(400, "unknown result")

    def work():
        live = set()
        try:
            for pid, _ppid, _tty, started, exe in (cfg.list_processes or setup._processes)():
                agent = setup.observed_agent({"exe": exe})
                if agent is not None and started:
                    live.add(f"{agent.id}:{pid}:{monitor._epoch(started)}")
        except Exception:
            live = set()
        events = _all_events(cfg)
        # the helper answers with its newest events only; say so rather than call that "all"
        partial = cfg.events_reader is not None and len(events) >= cfg.events_cap
        return monitor.view(events, partial=partial, rng=query.get("range", "7d"), key=query.get("key", "")[:200],
                            session_id=query.get("session", "")[:200], res=res, q=query.get("q", "")[:200],
                            since=since, until=until, limit=limit, live=live)
    return web.json_response(await asyncio.to_thread(work))


# --- first-run set-up ------------------------------------------------------------------

FINDINGS = web.AppKey("findings", dict)
COPIES = web.AppKey("copies", dict)          # copies of stored keys found in files, by id; values stay here


def _setup_view(cfg: UiConfig) -> dict:
    from agent_keychain.ui import setup
    answering, connections = False, []
    if cfg.helper_factory is not None:
        try:
            connections = cfg.helper_factory().call("connections") or []
            answering = True
        except Exception:
            answering = False
    since = setup.registrations(cfg.setup_state) if cfg.setup_state is not None else {}
    agents = setup.status(connections, cfg.setup_home, since)
    done = cfg.setup_state is None or setup.finished(cfg.setup_state)
    # Only the exceptions are shown: sessions of a set-up agent that were opened
    # too early to use the vault. One opened a moment ago is still starting.
    settled = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 20))
    old: dict = {}
    for row in (cfg.list_sessions or setup.sessions)(connections, cfg.setup_home):
        if not row["connected"] and row["started"] and row["started"] < settled:
            old.setdefault(row["agent"], []).append({"folder": row["folder"], "started": row["started"]})
    # A connection is known from a record in the audit log. Once records are
    # removed after some days, an agent set up longer ago than that has no
    # such record left: that is "not seen lately", not "set-up unfinished".
    days = None
    if answering:
        try:
            days = _retention(cfg).get("days")
        except Exception:
            days = None
    horizon = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - days * 86400)) if days else ""
    for a in agents:
        a["old_sessions"] = old.get(a["id"], []) if a["connected"] else []
        mark = since.get(a["id"], "")
        a["shadowed"] = []
        if a["id"] == "claude-code" and a.get("configured"):
            try:
                rows = (cfg.list_shadowed or setup.shadowed)(cfg.setup_home)
            except Exception:
                rows = []
            a["shadowed"] = [{"folder": r["folder"], "path": r["path"], "where": r["where"]} for r in rows]
        a["unseen"] = bool(horizon and a.get("configured") and not a["connected"] and mark and mark < horizon)
    return {"needed": not done, "helper": {"answering": answering}, "approval": _touch_id(cfg),
            "agents": agents, "connected": any(a["connected"] for a in agents)}


async def api_setup(request: web.Request) -> web.Response:
    cfg: UiConfig = request.app[CFG]
    return web.json_response(await asyncio.to_thread(_setup_view, cfg))


async def api_setup_connect(request: web.Request) -> web.Response:
    """Register our MCP server with the chosen agent. Whether the agent then
    really connects is not taken from this answer: the helper has to see it."""
    from agent_keychain.ui import setup
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    agent = body.get("agent")
    if not isinstance(agent, str):
        return _err(400, "Choose an agent.")

    def work():
        connect = cfg.connect_agent or (lambda a: setup.connect(a, cfg.setup_home, install_hook=_install_hook))
        if cfg.setup_state is not None and agent in setup._BY_ID:
            setup.note_registration(cfg.setup_state, agent)     # before: what it starts now must count
        return connect(agent)
    try:
        result = await asyncio.to_thread(work)
    except setup.SetupError as exc:
        known = setup._BY_ID.get(agent)
        return web.json_response({"error": str(exc), "manual": setup.manual_instructions(known) if known else ""},
                                 status=409)
    return web.json_response({"result": result, "setup": await asyncio.to_thread(_setup_view, cfg)})


async def api_setup_disconnect(request: web.Request) -> web.Response:
    """Undo a registration: what Cancel does while an agent is still unverified,
    and Remove afterwards."""
    from agent_keychain.ui import setup
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    agent = body.get("agent")
    if not isinstance(agent, str):
        return _err(400, "Choose an agent.")
    try:
        result = await asyncio.to_thread(cfg.disconnect_agent or (lambda a: setup.disconnect(a, cfg.setup_home)), agent)
    except setup.SetupError as exc:
        return _err(409, str(exc))
    return web.json_response({"result": result, "setup": await asyncio.to_thread(_setup_view, cfg)})


async def api_setup_unshadow(request: web.Request) -> web.Response:
    """Remove a per-folder Claude Code setting that takes our place there."""
    from agent_keychain.ui import setup
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    path = body.get("path")
    if not isinstance(path, str) or not path:
        return _err(400, "Choose a folder.")
    try:
        await asyncio.to_thread(cfg.unshadow or setup.unshadow, path, cfg.setup_home)
    except setup.SetupError as exc:
        return _err(409, str(exc))
    return web.json_response({"setup": await asyncio.to_thread(_setup_view, cfg)})


def _install_hook() -> None:
    import contextlib
    import io
    from agent_keychain import cli
    with contextlib.redirect_stdout(io.StringIO()):
        cli.cmd_install(None)


async def api_setup_scan(request: web.Request) -> web.Response:
    """Look for keys in the usual places. The page is told where each one is
    and what it is called; the values stay here until one is chosen."""
    from agent_keychain.ui import setup
    cfg: UiConfig = request.app[CFG]

    def work():
        found = (cfg.find_keys or (lambda: setup.find_keys(cfg.setup_home)))()
        vault = _vault(request)
        vault.reload()
        rows = [f.public(infer_domains(f.service) if f.service else [], vault.get(f.name) is not None) for f in found]
        return {f.id: f for f in found}, rows
    try:
        kept, rows = await asyncio.to_thread(work)
    except Exception as exc:
        return _err(502, f"The search could not be completed ({type(exc).__name__}).")
    request.app[FINDINGS].clear()
    request.app[FINDINGS].update(kept)
    return web.json_response({"findings": rows})


async def api_setup_import(request: web.Request) -> web.Response:
    """Store one found key under the name, service and domains the human
    settled on. In helper mode this is a change like any other: approved by
    the human, signed, carried out by the helper."""
    finding = request.app[FINDINGS].get(request.match_info["id"])
    if finding is None:
        return _err(404, "That search result is gone. Search again.")
    body = await _json_body(request)
    checked = _checked_key_fields(body)
    if isinstance(checked, web.Response):
        return checked
    name, service_type, domains = checked
    secret = finding.value.strip()
    if not secret or len(secret) > _MAX_SECRET:
        return _err(400, "That value cannot be stored as a key.")
    try:
        created = await asyncio.to_thread(_store_new_key, request, name, secret, service_type, domains)
    except _StillApplying:
        return _still_applying()
    except _UiError as exc:
        return _err(exc.status, exc.message)
    except Exception as exc:
        return _err(502, f"The helper refused or did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    if created is None:
        return _err(409, f"A key named '{name}' already exists.")
    request.app[FINDINGS].pop(finding.id, None)
    # Stored is half of it: the copy that was found is still where it was, and
    # an agent can read it there. Take it out if asked; say which it is, every time.
    original = {"source": finding.source, "removed": False, "why": "", "tracked": False}
    if body.get("remove") is True:
        original.update(await asyncio.to_thread(_remove_original, request.app, finding, name))
    answer = {"key": created, "original": original}
    if not original["removed"]:
        answer["still_in"] = finding.source
    return web.json_response(answer, status=201)


# One removal at a time. Each rewrites a whole file from what it read; two at
# once on the same file would each write back the other's line, key included.
_FILE_EDIT = threading.Lock()


def _remove_original(app: web.Application, finding, name: str) -> dict:
    """Take a just-imported key out of the file it was found in: every line
    that assigns it, and only if the file is still the one that was searched."""
    from agent_keychain.ui import copies
    home = app[CFG].setup_home or os.path.expanduser("~")
    changed = {"removed": False, "why": "The file changed since it was searched. Check it by hand."}
    tracked, done = False, 0
    try:
        with _FILE_EDIT:
            for _ in range(20):                    # the same assignment may be in the file more than once
                copy = copies.copy_of(finding.path, finding.key, finding.value, name, home)
                if copy is None:
                    break
                if not finding.digest or copy.file_id != finding.file_id or copy.digest != finding.digest:
                    return changed
                _file_rewritten(app, finding.path, finding.digest, copies.remove(copy))    # moves finding.digest on too
                tracked, done = copy.tracked, done + 1
            else:
                if copies.copy_of(finding.path, finding.key, finding.value, name, home) is not None:
                    return {"removed": False, "why": "The key is on more lines of that file than were changed. "
                                                     "Remove the rest by hand."}
    except copies.CopyError as exc:
        return {"removed": False, "why": str(exc)}
    except Exception as exc:
        return {"removed": False, "why": f"The file could not be changed ({type(exc).__name__})."}
    return {"removed": True, "tracked": tracked} if done else changed


def _file_rewritten(app: web.Application, path: str, old: str, new: str) -> None:
    """This process just changed a file: other results about the same file,
    read when it had the old contents, are about the new contents now."""
    for item in list(app[FINDINGS].values()) + list(app[COPIES].values()):
        if item.path == path and item.digest == old:
            item.digest = new


def _fingerprint_match(request: web.Request, only: Optional[str] = None):
    """A function that names the stored key with a given value, or None. The
    vault is asked by fingerprint; nothing comes out of it but a name. With
    ``only``, the answer is that key's name or None.

    With the helper, the question it answers is "which key of this service
    has this value", and it names one. If two keys of one service hold the
    same value, a copy is reported under the one the helper names and not
    under the other: the helper is not asked to confirm a value key by key."""
    from agent_keychain.vault.keychain_vault import fingerprint
    vault = _vault(request)
    vault.reload()
    entries = vault.list_credentials()
    services = sorted({c.service_type for c in entries if only is None or c.name == only})
    ask = getattr(vault, "lookup_by_fingerprint", None)       # helper mode: the helper compares, and answers with a name

    def match(value: str):
        sha, length = fingerprint(value)
        if ask is None:                                        # no helper: this process holds the fingerprints itself
            names = [c.name for c in entries if c.secret_sha256 == sha and c.secret_len == length]
            return (only if only in names else None) if only is not None else (names[0] if names else None)
        for service in services:
            name = ask(sha, length, service)
            if name and (only is None or name == only):
                return name
        return None
    return match


async def api_copies_check(request: web.Request) -> web.Response:
    """Look in the usual files for copies of stored keys (of one key, if
    named). Says where each is and what was looked at; never a value."""
    from agent_keychain.ui import copies
    cfg: UiConfig = request.app[CFG]
    body = await _json_body(request)
    only = body.get("name")
    if only is not None and (not isinstance(only, str) or not _NAME_RE.match(only)):
        return _err(400, "Unknown key.")

    def work():
        return copies.find(_fingerprint_match(request, only), cfg.setup_home)
    try:
        found = await asyncio.to_thread(work)
    except Exception as exc:
        return _err(502, f"The check could not be completed ({getattr(exc, 'code', type(exc).__name__)}).")
    kept = request.app[COPIES]
    for old in [k for k, c in kept.items() if only is None or c.name == only]:
        kept.pop(old, None)
    kept.update({c.id: c for c in found["copies"]})
    return web.json_response({"copies": [c.public() for c in found["copies"]], "checked": found["checked"],
                              "unread": found["unread"], "unread_count": found["unread_count"],
                              "complete": found["complete"], "marker": copies.MARKER})


async def api_copies_remove(request: web.Request) -> web.Response:
    """Take one found copy out of its file. Only a copy this process found and
    showed, and only if the file is still exactly what was looked at."""
    from agent_keychain.ui import copies
    copy = request.app[COPIES].get(request.match_info["id"])
    if copy is None:
        return _err(404, "That result is gone. Check again.")
    def work():
        # The result may be old: only a key the vault still holds, with this
        # very value, is a reason to take anything out of a file.
        if _fingerprint_match(request, copy.name)(copy.value) != copy.name:
            raise copies.CopyError("This key is no longer in the vault with that value. Check again.")
        with _FILE_EDIT:
            _file_rewritten(request.app, copy.path, copy.digest, copies.remove(copy))
    try:
        await asyncio.to_thread(work)
    except copies.CopyError as exc:
        request.app[COPIES].pop(copy.id, None)
        return _err(409, str(exc))
    except Exception as exc:
        return _err(502, f"The helper did not answer ({getattr(exc, 'code', type(exc).__name__)}).")
    request.app[COPIES].pop(copy.id, None)
    return web.json_response({"removed": True, "source": copy.source, "name": copy.name, "tracked": copy.tracked})


async def api_setup_finish(request: web.Request) -> web.Response:
    """Leave the first-run flow. Everything in it can be skipped except
    one thing: without an agent connected there is nothing to protect."""
    from agent_keychain.ui import setup
    cfg: UiConfig = request.app[CFG]

    def work():
        view = _setup_view(cfg)
        if cfg.setup_state is not None and not view["connected"]:
            raise _UiError(409, "Connect an AI agent first. This step cannot be skipped.")
        if cfg.setup_state is not None:
            setup.mark_finished(cfg.setup_state)
        return _setup_view(cfg)
    try:
        view = await asyncio.to_thread(work)
    except _UiError as exc:
        return _err(exc.status, exc.message)
    request.app[FINDINGS].clear()
    return web.json_response({"setup": view})


def create_app(cfg: UiConfig) -> web.Application:
    app = web.Application(middlewares=[_guard], client_max_size=64 * 1024)
    app[CFG] = cfg
    for path in _STATIC:
        app.router.add_get(path, _static)
    app.router.add_get("/api/state", api_state)
    app.router.add_get("/api/keys", api_keys)
    app.router.add_post("/api/keys", api_add_key)
    app.router.add_put("/api/keys/{name}/disabled", api_set_disabled)
    app.router.add_put("/api/keys/{name}/approval", api_set_approval)
    app.router.add_put("/api/keys/{name}/secret", api_replace_secret)
    app.router.add_put("/api/keys/{name}/rules", api_set_rule)
    app.router.add_post("/api/touch-id/enable", api_touch_id_enable)
    app.router.add_post("/api/touch-id/disable", api_touch_id_disable)
    app.router.add_get("/api/status", api_status)
    app.router.add_post("/api/standins/{handle}/revoke", api_standin_revoke)
    app.router.add_post("/api/alerts/ack", api_alerts_ack)
    app.router.add_post("/api/uninstall", api_uninstall)
    app.router.add_post("/api/approvals/{id}/{decision:approve|deny}", api_decide)
    app.router.add_delete("/api/keys/{name}", api_delete_key)
    app[FINDINGS] = {}
    app[COPIES] = {}
    app.router.add_post("/api/copies/check", api_copies_check)
    app.router.add_post("/api/copies/{id}/remove", api_copies_remove)
    app.router.add_get("/api/setup", api_setup)
    app.router.add_get("/api/monitor", api_monitor)
    app.router.add_get("/api/retention", api_retention)
    app.router.add_put("/api/retention", api_set_retention)
    if cfg.helper_factory is None:
        app.cleanup_ctx.append(_local_pruning)        # with a helper, the helper does this for its own log
    app.router.add_post("/api/setup/connect", api_setup_connect)
    app.router.add_post("/api/setup/disconnect", api_setup_disconnect)
    app.router.add_post("/api/setup/unshadow", api_setup_unshadow)
    app.router.add_post("/api/setup/scan", api_setup_scan)
    app.router.add_post("/api/setup/import/{id}", api_setup_import)
    app.router.add_post("/api/setup/finish", api_setup_finish)
    return app


def _setup_state_path() -> str:
    from agent_keychain.ui import setup
    return setup.state_path()


def _default_config(port: int) -> UiConfig:
    from agent_keychain.helper import client as helper_client
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    token = secrets.token_urlsafe(32)
    if helper_client.helper_mode():
        from agent_keychain.helper.proxy import VaultProxy
        from agent_keychain.approvers import touch_id
        return UiConfig(
            helper_factory=helper_client.HelperClient.from_config,
            # found from the helper's approver list and the root-owned key directory, never from a file here
            approver_loader=lambda: touch_id.device(helper_client.HelperClient.from_config()),
            root_call=touch_id.gui_root_call,
            setup_state=_setup_state_path(),
            events_reader=lambda: helper_client.HelperClient.from_config().call("audit", limit=0),
            token=token, allowed_hosts=hosts, backend_label="Helper account",
            vault_factory=lambda: VaultProxy(helper_client.HelperClient.from_config()))
    from agent_keychain.vault.keychain_vault import KeychainVault
    kind = os.environ.get("AGENT_KEYCHAIN_BACKEND", "keyring").lower()
    label = "File store" if kind == "file" else "OS keychain"
    return UiConfig(token=token, allowed_hosts=hosts, backend_label=label, vault_factory=KeychainVault)


async def _serve(cfg: UiConfig, port: int, on_ready: Callable[[str], None]) -> None:
    runner = web.AppRunner(create_app(cfg), access_log=None)
    await runner.setup()
    try:
        await web.TCPSite(runner, "127.0.0.1", port).start()   # loopback only, never 0.0.0.0
        on_ready(f"http://127.0.0.1:{port}/#t={cfg.token}")
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()


def run(port: int = DEFAULT_PORT, open_browser: bool = True) -> int:
    """Serve the UI until interrupted. Returns a process exit code."""
    if not 1 <= port <= 65535:
        # Port 0 would bind an OS-chosen port the printed URL and the Host
        # check know nothing about.
        print("Error: --port must be between 1 and 65535.")
        return 2
    cfg = _default_config(port)

    def ready(url: str) -> None:
        print(f"Agent Keychain UI on http://127.0.0.1:{port}/ (this machine only). Ctrl-C to stop.", flush=True)
        if open_browser:
            import webbrowser
            webbrowser.open(url)
        else:
            print(f"Open: {url}", flush=True)

    try:
        asyncio.run(_serve(cfg, port, ready))
    except OSError as exc:
        print(f"Error: could not listen on 127.0.0.1:{port} ({exc.strerror or exc}). Try --port.")
        return 1
    except KeyboardInterrupt:
        pass
    return 0
