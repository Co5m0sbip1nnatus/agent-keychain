"""
Audit log for credential usage.

Every attempt to use a stored credential through the proxy is recorded as a
single JSON line so that a user can later answer "which credential was sent
where, when, and was it allowed?". This makes credential misuse — for example
a prompt-injected agent probing a blocked host — visible after the fact.

What is recorded: timestamp, credential name, destination host, HTTP method,
the allow/block decision and reason, and (for completed requests) the response
status. What is NEVER recorded: the secret value, the full URL, query strings,
request bodies, or response bodies — so the audit log itself can't leak a
credential.

The log lives at ~/.agent-keychain/audit.jsonl with owner-only permissions.
The path can be overridden with the AGENT_KEYCHAIN_AUDIT_LOG env var (used by
tests and for routing to a central location).
"""

import calendar
import collections
import contextvars
import json
import os
import secrets
import threading
import time
from collections import Counter
from typing import Optional

AUDIT_DIR = os.path.expanduser("~/.agent-keychain")
DEFAULT_AUDIT_PATH = os.path.join(AUDIT_DIR, "audit.jsonl")

# Decision constants.
ALLOWED = "allowed"
BLOCKED = "blocked"
# Written (and verified) BEFORE a credential is sent, by callers that must not
# send unrecorded. The outcome event that follows carries the same ``rid``;
# readers hide an attempt once its outcome exists, so an attempt that is still
# visible means "this was sent and what happened next was not recorded".
ATTEMPT = "attempt"
ATTEMPT_REASON = "sent; outcome was not recorded"


# Fields added to every event recorded while the context is set. The helper
# daemon sets it per connection to the kernel-observed peer (uid, pid,
# executable, parent chain), so events written deep inside the service carry
# who was on the other end of the socket without threading it through calls.
_context: contextvars.ContextVar = contextvars.ContextVar("agent_keychain_audit_context", default=None)

MAX_EXTRA_BYTES = 2048


def set_context(fields: Optional[dict]):
    """Attach ``fields`` to events recorded in the current context. Returns a
    token for ``reset_context``."""
    return _context.set(dict(fields) if fields else None)


def reset_context(token) -> None:
    _context.reset(token)


def audit_path() -> str:
    """Return the active audit log path (env override or default)."""
    return os.environ.get("AGENT_KEYCHAIN_AUDIT_LOG", DEFAULT_AUDIT_PATH)


def record(
    credential: str,
    host: str,
    method: str,
    decision: str,
    reason: str = "",
    status: Optional[int] = None,
    success: Optional[bool] = None,
    extra: Optional[dict] = None,
) -> dict:
    """Append one audit event and return it.

    Never raises on I/O problems — auditing must not break the request path.
    Callers that must not act unaudited check ``is_writable()`` first.

    ``extra`` (and the ambient context, see ``set_context``) adds provenance
    fields such as ``peer`` or ``observer``; they never replace the core
    fields and are dropped if they would bloat the line.
    """
    event = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "credential": credential,
        "host": host,
        "method": method,
        "decision": decision,
        "reason": reason,
    }
    # Optional actor label: set AGENT_KEYCHAIN_ACTOR on the server/CLI process
    # to record which agent/deployment a request came from.
    actor = os.environ.get("AGENT_KEYCHAIN_ACTOR", "")
    if actor:
        event["actor"] = actor
    if status is not None:
        event["status"] = status
    if success is not None:
        event["success"] = success
    for fields in (_context.get(), extra):
        if not fields:
            continue
        try:
            if len(json.dumps(fields)) > MAX_EXTRA_BYTES:
                continue
        except (TypeError, ValueError):
            continue
        for key, value in fields.items():
            event.setdefault(key, value)

    try:
        path = audit_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Open with owner-only perms; O_APPEND keeps concurrent writers safe.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps(event) + "\n")
    except OSError:
        # Auditing is best-effort; a logging failure must not block the request.
        pass

    return event


def record_attempt(credential: str, host: str, method: str) -> Optional[str]:
    """Durably record that a credential is about to be sent. Returns the
    request id to pass to the outcome record, or None if the event could not
    be written — in which case the caller must not send."""
    rid = secrets.token_hex(8)
    event = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "credential": credential, "host": host, "method": method,
        "decision": ATTEMPT, "reason": ATTEMPT_REASON, "rid": rid,
    }
    fields = _context.get()
    if fields:
        try:
            if len(json.dumps(fields)) <= MAX_EXTRA_BYTES:
                for key, value in fields.items():
                    event.setdefault(key, value)
        except (TypeError, ValueError):
            pass
    try:
        path = audit_path()
        directory = os.path.dirname(path)
        os.makedirs(directory, exist_ok=True)
        created = not os.path.exists(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            data = (json.dumps(event) + "\n").encode("utf-8")
            if os.write(fd, data) != len(data):
                return None
            os.fsync(fd)
        finally:
            os.close(fd)
        if created:
            # a new file's directory entry is not durable until the directory is synced
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except OSError:
        return None
    return rid


class Throttle:
    """At most ``limit`` events per ``window`` seconds, for records whose
    volume an untrusted caller controls. ``allow()`` returns (ok, dropped):
    ``dropped`` is how many were refused since the last one let through, so
    the next record can say what is missing."""

    def __init__(self, limit: int, window: float = 60.0):
        self.limit, self.window = limit, window
        self._lock = threading.Lock()
        self._start = 0.0
        self._count = 0
        self._dropped = 0

    def allow(self, now: Optional[float] = None) -> tuple:
        now = time.monotonic() if now is None else now
        with self._lock:
            if now - self._start >= self.window:
                self._start, self._count = now, 0
            if self._count >= self.limit:
                self._dropped += 1
                return False, 0
            self._count += 1
            dropped, self._dropped = self._dropped, 0
            return True, dropped


CONTROL = "CONTROL"      # method of helper control-channel events (administration, refusals)


def is_use(event: dict) -> bool:
    """True for events about a credential being used (or refused use) by a
    decision made here. Control-channel events and client-reported
    observations describe other things — who changed a policy, what a hook
    saw — and must not feed rate limits or "last used" figures: the agent
    can produce both at will."""
    # Decided by flags only this code sets. A method or host value proves
    # nothing: a request through the gateway may carry any method token.
    return not (event.get("reported") or event.get("control") or event.get("note"))


def last_matching(predicate, limit: int) -> list:
    """The newest ``limit`` events for which ``predicate`` holds, oldest
    first. One pass, and never more than ``limit`` events held: for small
    questions asked often of a log that may be very long."""
    from collections import deque
    kept: deque = deque(maxlen=max(1, limit))
    try:
        with open(audit_path(), "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict) and predicate(event):
                    kept.append(event)
    except OSError:
        return []
    return list(kept)


def process_label(path) -> str:
    """Short name for an executable path in a process chain. The last path
    component is usually it; when that is only a version ("2.1.339", as in
    .../claude/versions/2.1.339) the nearest meaningful directory is used."""
    parts = [p for p in str(path or "").split("/") if p]
    if not parts:
        return "?"
    name = parts[-1]
    if name.replace(".", "").replace("-", "").isdigit():
        for parent in reversed(parts[:-1]):
            if parent.lower() not in ("versions", "version", "bin", "current"):
                return f"{parent} {name}"[:60]
    return name[:60]


class KeyedThrottle:
    """One ``Throttle`` per key, so that flooding one kind of event cannot
    use up the allowance of another: a burst of malformed calls must not be
    able to keep a refused policy change out of the log. The key space has to
    be bounded by the caller's design; past ``max_keys`` everything new shares
    one overflow bucket rather than growing without limit."""

    def __init__(self, limit: int, window: float = 60.0, max_keys: int = 4096):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._lock = threading.Lock()
        self._buckets: dict = {}
        self._overflow = Throttle(limit, window)

    def allow(self, key, now: Optional[float] = None) -> tuple:
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_keys:
                    bucket = self._overflow
                else:
                    bucket = self._buckets[key] = Throttle(self.limit, self.window)
        return bucket.allow(now)


def note(credential: str, decision: str, reason: str) -> dict:
    """Record something that happened *about* a credential — an approval
    given, cancelled, gone stale — which is not a use of it."""
    return record(credential, "-", "-", decision, reason, extra={"note": True})


def is_writable() -> bool:
    """Probe whether an event could be appended right now.

    Ordinary auditing is best-effort (a logging failure must not break the
    request path), but approval-gated credentials invert that: unauditable
    use of a sensitive secret is exactly what must not happen, so their
    callers check this first and fail closed.
    """
    try:
        path = audit_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
        return True
    except OSError:
        return False


def read_events(
    limit: int = 20,
    credential: Optional[str] = None,
    blocked_only: bool = False,
    reported: Optional[bool] = None,
) -> list[dict]:
    """Return the most recent audit events, newest last, after filtering.

    A pre-send attempt is dropped once the outcome with the same ``rid`` is
    in the log; one without an outcome stays visible. ``reported`` selects
    client-reported observations only (True), decided events only (False), or
    both (None).

    Only what is returned is kept in memory: the log is read twice (first for
    the ids of completed attempts, then for the events), never materialized
    whole — a caller asking for 20 events, or for one credential's history to
    apply a rate limit, must not pay for everything every client ever wrote.
    """
    path = audit_path()
    if not os.path.isfile(path):
        return []

    completed: set = set()
    with open(path, "r") as f:
        for line in f:
            if '"rid"' not in line:          # cheap pre-filter: most lines never need parsing here
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(event, dict) and event.get("rid") and event.get("decision") != ATTEMPT \
                    and not event.get("reported"):
                completed.add(event["rid"])

    events = collections.deque(maxlen=limit) if limit and limit > 0 else []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(event, dict):
                continue
            if event.get("decision") == ATTEMPT and event.get("rid") in completed:
                continue
            if credential is not None and event.get("credential") != credential:
                continue
            if blocked_only and event.get("decision") != BLOCKED:
                continue
            if reported is not None and bool(event.get("reported")) != reported:
                continue
            events.append(event)

    return list(events)


def _parse_ts(ts: str) -> Optional[float]:
    """Parse an audit event's ISO-UTC timestamp into epoch seconds."""
    try:
        return calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


def count_recent(credential: str, window_seconds: int, decision: str = ALLOWED, now: Optional[float] = None) -> int:
    """Count this credential's events with the given decision in the last window.

    Used by the rate limiter. Best-effort: events with unparseable timestamps
    are skipped.
    """
    if now is None:
        now = time.time()
    cutoff = now - window_seconds
    count = 0
    for event in read_events(limit=0, credential=credential):
        if event.get("decision") != decision or not is_use(event):
            continue
        ts = _parse_ts(event.get("ts", ""))
        if ts is not None and ts >= cutoff:
            count += 1
    return count


REDIRECT_BLOCKED_PREFIX = "redirect blocked"


def count_sent(credential: str, window_seconds: int, now: Optional[float] = None,
               exclude_reason_prefix: Optional[str] = None) -> int:
    """Count events in which the credential actually left the machine.

    That is every ALLOWED event plus blocked redirects: a 3xx is refused, but
    the credential had already been sent to the allowed host that answered it,
    so the request must count toward the rate limit even though its audit
    decision is BLOCKED. An attempt whose outcome was never recorded counts
    too (it was sent). Events a client merely *reported* never count: they
    were not decided here, and whoever can report could otherwise spend
    another credential's allowance without sending anything.
    """
    if now is None:
        now = time.time()
    cutoff = now - window_seconds
    count = 0
    for event in read_events(limit=0, credential=credential):
        if not is_use(event):
            continue
        decision = event.get("decision")
        reason = event.get("reason", "") or ""
        if exclude_reason_prefix and reason.startswith(exclude_reason_prefix):
            continue
        sent = decision in (ALLOWED, ATTEMPT) or (
            decision == BLOCKED and reason.startswith(REDIRECT_BLOCKED_PREFIX))
        if not sent:
            continue
        ts = _parse_ts(event.get("ts", ""))
        if ts is not None and ts >= cutoff:
            count += 1
    return count


def summarize_blocked(min_count: int = 1, events: Optional[list] = None) -> list[dict]:
    """Group blocked events by (credential, reason) for anomaly review.

    Returns a list of {"credential", "reason", "count", "hosts"} sorted by
    count (descending), filtered to groups with at least ``min_count`` hits.
    Repeated blocks are a signal of probing or misuse. ``events`` lets a
    caller that read the log elsewhere (the helper) reuse the grouping.
    """
    counts: Counter = Counter()
    hosts: dict = {}
    if events is None:
        events = read_events(limit=0, blocked_only=True)
    for event in events:
        # only refused uses of a key, decided here: a client could report the
        # same thing twice to make any credential look probed, and a declined
        # approval or a refused settings change is not a probe of the key
        if event.get("decision") != BLOCKED or not is_use(event):
            continue
        key = (event.get("credential", ""), event.get("reason", ""))
        counts[key] += 1
        hosts.setdefault(key, set()).add(event.get("host", ""))

    summary = [
        {"credential": cred, "reason": reason, "count": n, "hosts": sorted(h for h in hosts[(cred, reason)] if h)}
        for (cred, reason), n in counts.items()
        if n >= min_count
    ]
    summary.sort(key=lambda r: r["count"], reverse=True)
    return summary
