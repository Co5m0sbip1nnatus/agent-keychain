"""
Gateway registry: surrogate bindings, usage reservations, alerts.

SQLite, owner-only file at ~/.agent-keychain/gateway.db (override with
AGENT_KEYCHAIN_GATEWAY_DB). It never holds a real credential: a binding stores
the SHA-256 of its surrogate and the *name* of the vault credential it maps to.

Why reservations: a request's cost is only known after the provider answers
(or never, if the stream is cut). To keep the daily budget honest under
concurrency, the gateway reserves a conservative maximum inside one SQLite
transaction *before* dispatch; the request is admitted only if the day's
settled usage plus outstanding reservations stays under the cap. Afterwards the
reservation is settled to the real usage, or retained as-is when usage is
missing -- an interrupted stream is never counted as free.
"""

import os
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from agent_keychain.gateway import surrogate as surrogate_mod
from agent_keychain.gateway.profiles import ServiceProfile, profile_for

DEFAULT_DB = os.path.expanduser("~/.agent-keychain/gateway.db")

STATE_RESERVED = "reserved"
STATE_SETTLED = "settled"
STATE_RETAINED = "retained"


class RegistryError(Exception):
    pass


class BudgetExceeded(RegistryError):
    def __init__(self, dimension: str, used: float, limit: float):
        super().__init__(f"{dimension} budget exceeded: {used:g} of {limit:g}")
        self.dimension = dimension
        self.used = used
        self.limit = limit


@dataclass
class Binding:
    id: int
    surrogate_sha256: str
    handle: str              # display prefix, non-secret
    credential: str
    service_type: str
    origin: str
    source: str
    created_at: float
    verified_at: Optional[float]
    revoked_at: Optional[float]
    last_used_at: Optional[float]
    request_count: int

    @property
    def active(self) -> bool:
        return self.revoked_at is None

    @property
    def profile(self) -> ServiceProfile:
        p = profile_for(self.service_type)
        if p is None:
            raise RegistryError(f"no gateway profile for service type '{self.service_type}'")
        return p


def db_path() -> str:
    return os.environ.get("AGENT_KEYCHAIN_GATEWAY_DB", DEFAULT_DB)


def utc_day(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc).strftime("%Y-%m-%d")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS bindings (
    id INTEGER PRIMARY KEY,
    surrogate_sha256 TEXT NOT NULL UNIQUE,
    handle TEXT NOT NULL,
    credential TEXT NOT NULL,
    service_type TEXT NOT NULL,
    origin TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at REAL NOT NULL,
    verified_at REAL,
    revoked_at REAL,
    last_used_at REAL,
    request_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS usage (
    id INTEGER PRIMARY KEY,
    binding_id INTEGER NOT NULL,
    credential TEXT NOT NULL,
    day TEXT NOT NULL,
    ts REAL NOT NULL,
    state TEXT NOT NULL,
    reserved_tokens INTEGER NOT NULL,
    reserved_usd REAL NOT NULL,
    tokens INTEGER,
    usd REAL,
    model TEXT,
    request_id TEXT
);
CREATE INDEX IF NOT EXISTS usage_cred_day ON usage(credential, day);
CREATE INDEX IF NOT EXISTS usage_binding_ts ON usage(binding_id, ts);
CREATE TABLE IF NOT EXISTS custody_pending (
    id INTEGER PRIMARY KEY, custodian TEXT NOT NULL, op TEXT NOT NULL, args TEXT NOT NULL, ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
"""


class Registry:
    def __init__(self, path: Optional[str] = None):
        self.path = path or db_path()
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        existed = os.path.exists(self.path)
        self._conn = sqlite3.connect(self.path, timeout=5.0, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        if not existed:
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def close(self) -> None:
        self._conn.close()

    # --- bindings -----------------------------------------------------------

    def issue(self, credential: str, service_type: str, source: str) -> tuple[str, Binding]:
        """Mint a surrogate for (credential, source). Returns (plaintext, binding).

        The plaintext is returned exactly once and never stored.
        """
        profile = profile_for(service_type)
        if profile is None:
            raise RegistryError(f"service type '{service_type}' is not gateway-capable")
        plaintext = surrogate_mod.generate(profile)
        now = time.time()
        cur = self._conn.execute(
            "INSERT INTO bindings (surrogate_sha256, handle, credential, service_type, origin, source, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (surrogate_mod.digest(plaintext), surrogate_mod.display_prefix(plaintext),
             credential, profile.service_type, profile.origin, source, now),
        )
        return plaintext, self.get(cur.lastrowid)

    def get(self, binding_id: int) -> Binding:
        row = self._conn.execute("SELECT * FROM bindings WHERE id = ?", (binding_id,)).fetchone()
        if row is None:
            raise RegistryError(f"binding {binding_id} not found")
        return _binding(row)

    def lookup(self, surrogate: str) -> Optional[Binding]:
        """Active binding for a presented surrogate, or None (unknown or revoked)."""
        if not surrogate_mod.looks_like_surrogate(surrogate):
            return None
        row = self._conn.execute(
            "SELECT * FROM bindings WHERE surrogate_sha256 = ? AND revoked_at IS NULL",
            (surrogate_mod.digest(surrogate),)).fetchone()
        return _binding(row) if row else None

    def is_registered_surrogate(self, candidate: str) -> bool:
        """True if the string is a surrogate this registry issued (active or revoked)."""
        if not surrogate_mod.looks_like_surrogate(candidate):
            return False
        row = self._conn.execute("SELECT 1 FROM bindings WHERE surrogate_sha256 = ?",
                                 (surrogate_mod.digest(candidate),)).fetchone()
        return row is not None

    def list_bindings(self, include_revoked: bool = False) -> list[Binding]:
        q = "SELECT * FROM bindings" + ("" if include_revoked else " WHERE revoked_at IS NULL") + " ORDER BY id"
        return [_binding(r) for r in self._conn.execute(q)]

    def find_by_handle(self, handle: str) -> list[Binding]:
        return [_binding(r) for r in self._conn.execute(
            "SELECT * FROM bindings WHERE handle = ? OR handle LIKE ?", (handle, handle + "%"))]

    def revoke(self, binding_id: int) -> bool:
        cur = self._conn.execute("UPDATE bindings SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                                 (time.time(), binding_id))
        return cur.rowcount == 1

    def revoke_credential(self, credential: str) -> int:
        cur = self._conn.execute("UPDATE bindings SET revoked_at = ? WHERE credential = ? AND revoked_at IS NULL",
                                 (time.time(), credential))
        return cur.rowcount

    def mark_used(self, binding_id: int) -> None:
        now = time.time()
        self._conn.execute(
            "UPDATE bindings SET last_used_at = ?, request_count = request_count + 1,"
            " verified_at = COALESCE(verified_at, ?) WHERE id = ?", (now, now, binding_id))

    # --- usage / budgets ----------------------------------------------------

    def recent_requests(self, binding_id: int, window_seconds: int = 60, now: Optional[float] = None) -> int:
        now = time.time() if now is None else now
        return self._conn.execute("SELECT COUNT(*) FROM usage WHERE binding_id = ? AND ts >= ?",
                                  (binding_id, now - window_seconds)).fetchone()[0]

    def recent_requests_credential(self, credential: str, window_seconds: int = 60,
                                   now: Optional[float] = None) -> int:
        now = time.time() if now is None else now
        return self._conn.execute("SELECT COUNT(*) FROM usage WHERE credential = ? AND ts >= ?",
                                  (credential, now - window_seconds)).fetchone()[0]

    def daily_totals(self, credential: str, day: Optional[str] = None) -> tuple[int, float]:
        """(tokens, usd) counted against today's budget: settled actuals plus
        outstanding/retained reservations."""
        day = day or utc_day()
        row = self._conn.execute(
            "SELECT COALESCE(SUM(CASE WHEN state = ? THEN tokens ELSE reserved_tokens END), 0),"
            "       COALESCE(SUM(CASE WHEN state = ? THEN usd ELSE reserved_usd END), 0.0)"
            " FROM usage WHERE credential = ? AND day = ?",
            (STATE_SETTLED, STATE_SETTLED, credential, day)).fetchone()
        return int(row[0]), float(row[1])

    def reserve(self, binding: Binding, tokens: int, usd: float, model: Optional[str],
                request_id: str, now: Optional[float] = None, limits=None) -> int:
        """Admit a request by reserving its conservative maximum, atomically.

        ``limits`` are the effective limits for this credential (profile
        defaults overridden by the user's budget); the profile is used if none
        are given. Raises BudgetExceeded if admitting the request would push
        the credential over its daily token or estimated-spend cap, or either
        rate limit.
        """
        from agent_keychain.gateway.profiles import limits_for
        now = time.time() if now is None else now
        lim = limits or limits_for(binding.profile)
        day = utc_day(now)
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            if self.recent_requests(binding.id, 60, now) >= lim.rpm_per_surrogate:
                raise BudgetExceeded("requests/min (surrogate)", lim.rpm_per_surrogate, lim.rpm_per_surrogate)
            if self.recent_requests_credential(binding.credential, 60, now) >= lim.rpm_per_credential:
                raise BudgetExceeded("requests/min (credential)", lim.rpm_per_credential, lim.rpm_per_credential)
            used_tokens, used_usd = self.daily_totals(binding.credential, day)
            if used_tokens + tokens > lim.daily_tokens:
                raise BudgetExceeded("daily tokens", used_tokens + tokens, lim.daily_tokens)
            if used_usd + usd > lim.daily_usd:
                raise BudgetExceeded("daily estimated USD", used_usd + usd, lim.daily_usd)
            cur = conn.execute(
                "INSERT INTO usage (binding_id, credential, day, ts, state, reserved_tokens, reserved_usd, model, request_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (binding.id, binding.credential, day, now, STATE_RESERVED, tokens, usd, model, request_id))
            conn.execute("COMMIT")
            return cur.lastrowid
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def settle(self, reservation_id: int, tokens: int, usd: float) -> None:
        self._conn.execute("UPDATE usage SET state = ?, tokens = ?, usd = ? WHERE id = ?",
                           (STATE_SETTLED, tokens, usd, reservation_id))

    def retain(self, reservation_id: int) -> None:
        """Usage unknown (stream cut, provider error after dispatch): keep the
        reservation counted at its full conservative value."""
        self._conn.execute("UPDATE usage SET state = ? WHERE id = ? AND state = ?",
                           (STATE_RETAINED, reservation_id, STATE_RESERVED))

    def release(self, reservation_id: int) -> None:
        """The request never reached the provider (e.g. worker failed to start):
        nothing was spent, drop the reservation."""
        self._conn.execute("DELETE FROM usage WHERE id = ? AND state = ?", (reservation_id, STATE_RESERVED))

    def usage_summary(self, binding_id: int, day: Optional[str] = None) -> tuple[int, int, float]:
        """(requests, tokens, usd) for one binding today."""
        day = day or utc_day()
        row = self._conn.execute(
            "SELECT COUNT(*),"
            "       COALESCE(SUM(CASE WHEN state = ? THEN tokens ELSE reserved_tokens END), 0),"
            "       COALESCE(SUM(CASE WHEN state = ? THEN usd ELSE reserved_usd END), 0.0)"
            " FROM usage WHERE binding_id = ? AND day = ?",
            (STATE_SETTLED, STATE_SETTLED, binding_id, day)).fetchone()
        return int(row[0]), int(row[1]), float(row[2])

    # --- pending custodian operations (retried; releases blocked meanwhile) --

    def custody_pending_add(self, custodian: str, op: str, args: dict) -> None:
        import json as _json
        self._conn.execute("INSERT INTO custody_pending (custodian, op, args, ts) VALUES (?, ?, ?, ?)",
                           (custodian, op, _json.dumps(args), time.time()))

    def custody_pending(self, custodian: Optional[str] = None) -> list[dict]:
        import json as _json
        q = "SELECT id, custodian, op, args FROM custody_pending" + (" WHERE custodian = ?" if custodian else "") + " ORDER BY id"
        rows = self._conn.execute(q, (custodian,) if custodian else ()).fetchall()
        return [{"id": r[0], "custodian": r[1], "op": r[2], "args": _json.loads(r[3])} for r in rows]

    def custody_pending_done(self, pending_id: int) -> None:
        self._conn.execute("DELETE FROM custody_pending WHERE id = ?", (pending_id,))

    # --- alerts -------------------------------------------------------------

    def alert_once(self, kind: str, dedupe_key: str, message: str) -> bool:
        """Record an alert unless one with the same dedupe key exists. Returns
        True if this call created it (caller should deliver it)."""
        try:
            self._conn.execute("INSERT INTO alerts (ts, kind, dedupe_key, message) VALUES (?, ?, ?, ?)",
                               (time.time(), kind, dedupe_key, message))
            return True
        except sqlite3.IntegrityError:
            return False

    def pending_alerts(self) -> list[dict]:
        return [dict(r) for r in self._conn.execute(
            "SELECT id, ts, kind, message FROM alerts WHERE acknowledged = 0 ORDER BY ts")]

    def acknowledge_alerts(self) -> int:
        return self._conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0").rowcount


def _binding(row: sqlite3.Row) -> Binding:
    return Binding(
        id=row["id"], surrogate_sha256=row["surrogate_sha256"], handle=row["handle"],
        credential=row["credential"], service_type=row["service_type"], origin=row["origin"],
        source=row["source"], created_at=row["created_at"], verified_at=row["verified_at"],
        revoked_at=row["revoked_at"], last_used_at=row["last_used_at"], request_count=row["request_count"],
    )
