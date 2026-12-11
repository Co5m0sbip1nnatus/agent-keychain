"""
Agent Keychain Vault
Credential storage behind a pluggable backend (OS keychain by default; a file
backend for headless/CI). See agent_keychain.vault.backends.
"""

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Optional

from agent_keychain.logging.logger import get_logger
from agent_keychain.vault.secure_string import SecureString
from agent_keychain.vault.backends import get_backend, BackendError

log = get_logger("vault")

VALID_AUTH_TYPES = {"bearer", "basic", "api-key"}


def fingerprint(secret: str) -> tuple[str, int]:
    """(sha256 hex, utf-8 byte length) of a secret value."""
    data = secret.encode("utf-8")
    return hashlib.sha256(data).hexdigest(), len(data)


def fingerprint_mode(secret: str) -> str:
    """How the DLP matcher must search for this value: "run" for a single
    whitespace/quote-free token (API keys), "any" for values containing
    spaces or quotes (passphrases), which need whole-line windows."""
    if "\n" in secret or "\r" in secret:
        return "multiline"
    return "any" if any(ch.isspace() or ch in "\"'`" for ch in secret) else "run"


FINGERPRINT_CACHE = os.path.expanduser("~/.agent-keychain/fingerprints.json")


def fingerprint_cache_path() -> str:
    return os.path.abspath(os.environ.get("AGENT_KEYCHAIN_FINGERPRINTS", FINGERPRINT_CACHE))


def load_fingerprint_cache() -> list[tuple[str, int, str]]:
    """Fingerprints of every stored secret, from the cache the vault writes on
    each metadata save. Lets the per-tool-call hook recognise registered
    values without touching the keychain (fast) or holding a value (safe)."""
    try:
        with open(fingerprint_cache_path()) as f:
            data = json.load(f)
        entries = data.get("fingerprints", []) if isinstance(data, dict) else []
        return [(d["sha256"], int(d["len"]), d.get("mode") or "run")
                for d in entries if isinstance(d, dict) and d.get("sha256")]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return []


@dataclass
class CredentialEntry:
    """Represents metadata for a stored credential. Secret values are never held here."""
    name: str
    service_type: str
    created_at: float
    description: str = ""
    auth_type: str = "bearer"  # bearer, basic, api-key
    expires_at: Optional[float] = None  # Unix timestamp; None means no expiry
    # Domains this credential may be used against (suffix match). Empty means
    # the credential is blocked from all outbound requests (deny-by-default).
    # The special value ["*"] marks the credential as explicitly unrestricted.
    allowed_domains: list[str] = field(default_factory=list)
    # Rotation tracking. last_rotated_at defaults to created_at on first store.
    # rotate_after_days is an optional policy used to flag overdue credentials.
    last_rotated_at: Optional[float] = None
    rotate_after_days: Optional[int] = None
    rotation_count: int = 0
    # Least-privilege request scope. Empty lists mean "unrestricted" for that
    # dimension. allowed_methods is a set of HTTP verbs; allowed_paths is a list
    # of URL path globs (e.g. "/repos/*"). Enforced at request time.
    allowed_methods: list[str] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=list)
    # Optional rate limit: max allowed requests per 60s window. None = no limit.
    rate_limit_per_min: Optional[int] = None
    # Commands this credential may be injected into via `exec` (basename glob).
    # Empty means the credential cannot be used with exec at all (deny-by-default).
    allowed_commands: list[str] = field(default_factory=list)
    # Human-in-the-loop: if require_approval is set, the credential is blocked
    # unless a human has opened a time-limited grant window (grant_until).
    require_approval: bool = False
    grant_until: Optional[float] = None
    # Human approval mode: "quiet" (policy only), "window" (approve once for a
    # bounded time), "per-request" (approve each exact request). None means
    # legacy: require_approval -> window, else quiet.
    approval_mode: Optional[str] = None
    # Bumped on every policy change; approvals bind to the version they saw.
    version: int = 1
    # Fingerprint of the secret value: SHA-256 hex and byte length. Lets a
    # process that must never hold the secret (the gateway daemon) recognise
    # the exact value if it ever appears in a response, by hashing candidate
    # windows of the same length. A hash of a high-entropy secret is not
    # itself sensitive; low-entropy secrets gain no protection from it.
    secret_sha256: Optional[str] = None
    secret_len: Optional[int] = None
    secret_mode: Optional[str] = None   # "run" | "any", see fingerprint_mode()
    # Split custody: the stored value is k1 (hex); k2 lives at this custodian.
    split_custodian: Optional[str] = None
    split_credential_id: Optional[str] = None
    share_epoch: int = 0
    # Gateway budget overrides (None = the service profile's default).
    gateway_daily_usd: Optional[float] = None
    gateway_daily_tokens: Optional[int] = None
    gateway_rpm: Optional[int] = None
    gateway_rpm_credential: Optional[int] = None
    gateway_max_output_tokens: Optional[int] = None
    # Switched off by a human (the local UI): every use is refused until it is
    # switched back on. Unlike delete, the secret and its policy are kept.
    disabled: bool = False

def _locked(method):
    """Run a mutating vault method under the vault lock."""
    import functools

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class KeychainVault:
    """
    OS-native keychain-backed credential store.

    Secret values are encrypted at rest by the OS keychain.
    Only non-sensitive metadata (name, type, timestamp) is kept in memory.
    """

    METADATA_KEY = "_metadata"

    cache_repaired = False   # set when loading metadata had to rebuild the fingerprint cache

    def locked(self):
        """Hold the vault's lock across a read-modify-write sequence (reload +
        mutation). Reads from other threads cannot replace the metadata in
        between and lose the change."""
        return self._lock

    def __init__(self, backend=None):
        import threading
        self._lock = threading.RLock()
        self._backend = backend if backend is not None else get_backend()
        self._metadata: dict[str, CredentialEntry] = {}
        self._load_metadata()

    def _save_metadata(self):
        """Serialize credential metadata to the backend (and refresh the
        fingerprint cache the hook reads)."""
        with self._lock:
            self._save_metadata_unlocked()

    def _save_metadata_unlocked(self):
        self._write_fingerprint_cache()
        data = {}
        for name, entry in self._metadata.items():
            data[name] = {
                "service_type": entry.service_type,
                "created_at": entry.created_at,
                "description": entry.description,
                "auth_type": entry.auth_type,
                "expires_at": entry.expires_at,
                "allowed_domains": entry.allowed_domains,
                "last_rotated_at": entry.last_rotated_at,
                "rotate_after_days": entry.rotate_after_days,
                "rotation_count": entry.rotation_count,
                "allowed_methods": entry.allowed_methods,
                "allowed_paths": entry.allowed_paths,
                "rate_limit_per_min": entry.rate_limit_per_min,
                "allowed_commands": entry.allowed_commands,
                "require_approval": entry.require_approval,
                "grant_until": entry.grant_until,
                "approval_mode": entry.approval_mode,
                "version": entry.version,
                "secret_sha256": entry.secret_sha256,
                "secret_len": entry.secret_len,
                "secret_mode": entry.secret_mode,
                "split_custodian": entry.split_custodian,
                "split_credential_id": entry.split_credential_id,
                "share_epoch": entry.share_epoch,
                "gateway_daily_usd": entry.gateway_daily_usd,
                "gateway_daily_tokens": entry.gateway_daily_tokens,
                "gateway_rpm": entry.gateway_rpm,
                "gateway_rpm_credential": entry.gateway_rpm_credential,
                "gateway_max_output_tokens": entry.gateway_max_output_tokens,
                "disabled": entry.disabled,
            }
        self._backend.set(self.METADATA_KEY, json.dumps(data))
    
    def _write_fingerprint_cache(self) -> None:
        """Atomically replace the cache (readers never see a partial file) with
        owner-only permissions enforced on the final path."""
        path = fingerprint_cache_path()
        try:
            directory = os.path.dirname(path)
            os.makedirs(directory, mode=0o700, exist_ok=True)
            payload = {"fingerprints": [{"sha256": e.secret_sha256, "len": e.secret_len, "mode": e.secret_mode or "run"}
                                        for e in self._metadata.values() if e.secret_sha256 and e.secret_len]}
            tmp = os.path.join(directory, f".fingerprints.{os.getpid()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(payload, f)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except OSError:
            pass  # the cache is an accelerator; the hook degrades to shape matching

    def fingerprint_cache_current(self) -> bool:
        """True when the cache holds exactly the fingerprints in the metadata."""
        expected = sorted((sha, int(length), mode) for sha, length, mode in self.secret_fingerprints())
        return sorted(load_fingerprint_cache()) == expected

    def ensure_fingerprint_cache(self) -> bool:
        """Rebuild the cache if it is missing, malformed or stale (it is what the
        per-call hook reads; a damaged cache must not silently turn exact-match
        protection off). Returns True if a repair was made."""
        if self.secret_fingerprints() and not self.fingerprint_cache_current():
            self._write_fingerprint_cache()
            self.cache_repaired = True
            return True
        return False

    def reload(self):
        with self._lock:
            self._reload_unlocked()

    def _reload_unlocked(self):
        """Refresh in-memory metadata from the keychain.

        Metadata is cached in memory at construction, so a long-lived process
        (e.g. the MCP server) won't otherwise see credentials added, rotated,
        or deleted by a separate process (e.g. the CLI) after it started. Call
        this before reads that must reflect the current on-disk state.
        """
        self._metadata = {}
        self._load_metadata()

    def _load_metadata(self):
        """Load credential metadata from the backend."""
        raw = self._backend.get(self.METADATA_KEY)
        if raw is None:
            return
        try:
            data = json.loads(raw)
            for name, info in data.items():
                self._metadata[name] = CredentialEntry(
                    name=name,
                    service_type=info["service_type"],
                    created_at=info["created_at"],
                    description=info.get("description", ""),
                    auth_type=info.get("auth_type", "bearer"),
                    expires_at=info.get("expires_at"),
                    allowed_domains=info.get("allowed_domains", []),
                    last_rotated_at=info.get("last_rotated_at"),
                    rotate_after_days=info.get("rotate_after_days"),
                    rotation_count=info.get("rotation_count", 0),
                    allowed_methods=info.get("allowed_methods", []),
                    allowed_paths=info.get("allowed_paths", []),
                    rate_limit_per_min=info.get("rate_limit_per_min"),
                    allowed_commands=info.get("allowed_commands", []),
                    require_approval=info.get("require_approval", False),
                    grant_until=info.get("grant_until"),
                    approval_mode=info.get("approval_mode"),
                    version=int(info.get("version", 1) or 1),
                    secret_sha256=info.get("secret_sha256"),
                    secret_len=info.get("secret_len"),
                    secret_mode=info.get("secret_mode"),
                    split_custodian=info.get("split_custodian"),
                    split_credential_id=info.get("split_credential_id"),
                    share_epoch=int(info.get("share_epoch", 0) or 0),
                    gateway_daily_usd=info.get("gateway_daily_usd"),
                    gateway_daily_tokens=info.get("gateway_daily_tokens"),
                    gateway_rpm=info.get("gateway_rpm"),
                    gateway_rpm_credential=info.get("gateway_rpm_credential"),
                    gateway_max_output_tokens=info.get("gateway_max_output_tokens"),
                    disabled=bool(info.get("disabled", False)),
                )
        except (json.JSONDecodeError, KeyError):
            pass
        self.ensure_fingerprint_cache()
    
    @_locked
    def store(self, name: str, secret: str, service_type: str, description: str = "", auth_type: str = "bearer", ttl: Optional[int] = None, allowed_domains: Optional[list[str]] = None, rotate_after_days: Optional[int] = None, allowed_methods: Optional[list[str]] = None, allowed_paths: Optional[list[str]] = None, rate_limit_per_min: Optional[int] = None, allowed_commands: Optional[list[str]] = None, require_approval: bool = False) -> None:
        """Store a credential. The secret is encrypted by the OS keychain.

        Args:
            ttl: Optional time-to-live in seconds. If provided, the credential
                 will automatically expire after this duration.
            allowed_domains: Optional list of domains the credential may be used
                 against (suffix match). Empty/None means the credential is
                 blocked from outbound requests until domains are set; the
                 special value ["*"] marks it as explicitly unrestricted.
                 Enforcement happens at request time, not here.
            rotate_after_days: Optional rotation policy. If set, the credential
                 is flagged as overdue once this many days pass since it was
                 last rotated (or created).
        """
        if not name or not secret:
            raise ValueError("Credential name and secret must not be empty")
        if auth_type not in VALID_AUTH_TYPES:
            raise ValueError(f"auth_type must be one of {', '.join(sorted(VALID_AUTH_TYPES))}")

        now = time.time()
        expires_at = now + ttl if ttl is not None else None

        try:
            self._backend.set(name, secret)
        except BackendError as e:
            log.error("Failed to store credential '%s'", name)
            raise RuntimeError(f"Failed to store credential '{name}'") from e

        if expires_at is not None:
            log.info("Stored credential '%s' (type: %s, auth: %s, expires in %ds)", name, service_type, auth_type, ttl)
        else:
            log.info("Stored credential '%s' (type: %s, auth: %s, no expiry)", name, service_type, auth_type)

        previous = self._metadata.get(name)
        self._metadata[name] = CredentialEntry(
            name=name,
            service_type=service_type,
            created_at=now,
            version=(int(getattr(previous, "version", 1) or 1) + 1) if previous is not None else 1,
            description=description,
            auth_type=auth_type,
            expires_at=expires_at,
            allowed_domains=list(allowed_domains) if allowed_domains else [],
            last_rotated_at=now,
            rotate_after_days=rotate_after_days,
            rotation_count=0,
            allowed_methods=[m.upper() for m in allowed_methods] if allowed_methods else [],
            allowed_paths=list(allowed_paths) if allowed_paths else [],
            rate_limit_per_min=rate_limit_per_min,
            allowed_commands=list(allowed_commands) if allowed_commands else [],
            require_approval=require_approval,
        )
        self._metadata[name].secret_sha256, self._metadata[name].secret_len = fingerprint(secret)
        self._metadata[name].secret_mode = fingerprint_mode(secret)
        self._save_metadata()

    @_locked
    def grant(self, name: str, seconds: int) -> bool:
        """Open an approval window of ``seconds`` for a credential. False if missing."""
        entry = self._metadata.get(name)
        if entry is None:
            return False
        entry.grant_until = time.time() + seconds
        self._save_metadata()
        log.info("Granted '%s' for %ds", name, seconds)
        return True

    @_locked
    def revoke(self, name: str) -> bool:
        """Close any open approval window immediately. False if credential missing."""
        entry = self._metadata.get(name)
        if entry is None:
            return False
        entry.grant_until = None
        self._save_metadata()
        log.info("Revoked grant for '%s'", name)
        return True

    @_locked
    def rotate(self, name: str, new_secret: str) -> bool:
        """Replace the secret for an existing credential, keeping its metadata.

        Updates the keychain entry and records the rotation (last_rotated_at,
        rotation_count). Returns False if the credential does not exist.
        Raises ValueError on an empty secret.
        """
        if not new_secret:
            raise ValueError("New secret must not be empty")
        entry = self._metadata.get(name)
        if entry is None:
            return False
        if entry.split_custodian:
            raise ValueError("split credentials are rotated through the helper (re-split), not stored whole")

        snapshot = (entry.last_rotated_at, entry.rotation_count, entry.version, entry.secret_sha256,
                    entry.secret_len, entry.secret_mode)
        entry.last_rotated_at = time.time()
        entry.rotation_count += 1
        self._bump(entry)
        entry.secret_sha256, entry.secret_len = fingerprint(new_secret)
        entry.secret_mode = fingerprint_mode(new_secret)
        # Metadata (new version + new fingerprint) first, then the secret: an
        # approval bound to the old version can never pick up the new secret.
        self._save_metadata()
        try:
            self._backend.set(name, new_secret)
        except BackendError as e:
            # the old secret is still stored: put its metadata back so they match
            (entry.last_rotated_at, entry.rotation_count, entry.version, entry.secret_sha256,
             entry.secret_len, entry.secret_mode) = snapshot
            self._save_metadata()
            log.error("Failed to rotate credential '%s'", name)
            raise RuntimeError(f"Failed to rotate credential '{name}'") from e
        log.info("Rotated credential '%s' (rotation #%d)", name, entry.rotation_count)
        return True

    def retrieve(self, name: str) -> Optional[SecureString]:
        """Retrieve a secret value from the keychain wrapped in a SecureString.

        Returns None if the credential is not found or has expired.
        The returned SecureString should be used as a context manager
        so the secret is automatically scrubbed from memory after use::

            with vault.retrieve("my-cred") as secret:
                do_something(secret.value)
            # secret is now zeroed in memory
        """
        if name not in self._metadata:
            return None

        entry = self._metadata[name]
        if entry.expires_at is not None and time.time() > entry.expires_at:
            log.warning("Credential '%s' has expired — auto-deleting", name)
            self.delete(name)
            return None

        raw = self._backend.get(name)
        if raw is None:
            return None
        return SecureString(raw)

    @_locked
    def delete(self, name: str) -> bool:
        """Remove a credential from the store. Returns True if deleted."""
        if name not in self._metadata:
            return False
        self._backend.delete(name)
        del self._metadata[name]
        self._save_metadata()
        log.info("Deleted credential '%s'", name)
        return True
    
    def list_credentials(self) -> list[CredentialEntry]:
        """Return metadata for all stored credentials. No secrets are included."""
        return list(self._metadata.values())

    def get(self, name: str) -> Optional[CredentialEntry]:
        """Return the metadata entry for a credential, or None if not found."""
        return self._metadata.get(name)

    @_locked
    def set_allowed_domains(self, name: str, allowed_domains: list[str]) -> bool:
        """Replace the allowed-domain list for an existing credential.

        Returns True if the credential exists and was updated. The secret
        itself is untouched -- only metadata is rewritten.
        """
        entry = self._metadata.get(name)
        if entry is None:
            return False
        entry.allowed_domains = list(allowed_domains)
        self._bump(entry)
        self._save_metadata()
        log.info("Updated allowed domains for '%s': %s", name, ", ".join(allowed_domains) or "(none)")
        return True

    @_locked
    def set_rate_limit(self, name: str, per_minute: Optional[int]) -> bool:
        """Set how many requests a minute the credential may make; None or 0
        removes the limit. Returns False if the credential does not exist."""
        entry = self._metadata.get(name)
        if entry is None:
            return False
        entry.rate_limit_per_min = int(per_minute) if per_minute else None
        self._bump(entry)
        self._save_metadata()
        log.info("Updated rate limit for '%s': %s", name, entry.rate_limit_per_min or "none")
        return True

    @_locked
    def set_scope(self, name: str, allowed_methods: Optional[list[str]] = None, allowed_paths: Optional[list[str]] = None) -> bool:
        """Set the request scope (methods/paths) for an existing credential.

        Only the dimensions passed (non-None) are replaced. Returns False if
        the credential does not exist.
        """
        entry = self._metadata.get(name)
        if entry is None:
            return False
        if allowed_methods is not None:
            entry.allowed_methods = [m.upper() for m in allowed_methods]
        if allowed_paths is not None:
            entry.allowed_paths = list(allowed_paths)
        self._bump(entry)
        self._save_metadata()
        log.info("Updated request scope for '%s' (methods: %s, paths: %s)", name,
                 ", ".join(entry.allowed_methods) or "any", ", ".join(entry.allowed_paths) or "any")
        return True

    @_locked
    def set_allowed_commands(self, name: str, allowed_commands: list[str]) -> bool:
        """Set the exec command allowlist for an existing credential."""
        entry = self._metadata.get(name)
        if entry is None:
            return False
        entry.allowed_commands = list(allowed_commands)
        self._bump(entry)
        self._save_metadata()
        log.info("Updated allowed commands for '%s': %s", name, ", ".join(allowed_commands) or "(none)")
        return True

    @_locked
    @_locked
    def mark_split(self, name: str, custodian_id: str, credential_id: str, k1: bytes, epoch: int = 1) -> bool:
        """Replace the stored secret with its k1 share. The fingerprint stays that
        of the whole secret (response DLP needs it); the metadata records where
        k2 lives. Metadata first, then the value, so a reader never pairs a
        whole-secret interpretation with a share."""
        entry = self._metadata.get(name)
        if entry is None:
            return False
        snapshot = (entry.split_custodian, entry.split_credential_id, entry.share_epoch, entry.version)
        entry.split_custodian = custodian_id
        entry.split_credential_id = credential_id
        entry.share_epoch = int(epoch)
        self._bump(entry)
        self._save_metadata()
        try:
            self._backend.set(name, k1.hex())
        except BackendError:
            # the whole value is still stored: metadata must say so
            entry.split_custodian, entry.split_credential_id, entry.share_epoch, entry.version = snapshot
            self._save_metadata()
            raise
        return True

    @_locked
    def rotate_share(self, name: str, new_fingerprint: tuple, k1: bytes, epoch: int) -> bool:
        """Rotation of a split credential: the new whole value was split by the
        service; store the new k1 and the new whole-value fingerprint."""
        entry = self._metadata.get(name)
        if entry is None or not entry.split_custodian:
            return False
        snapshot = (entry.last_rotated_at, entry.rotation_count, entry.share_epoch, entry.version,
                    entry.secret_sha256, entry.secret_len, entry.secret_mode)
        entry.last_rotated_at = time.time()
        entry.rotation_count += 1
        entry.share_epoch = int(epoch)
        self._bump(entry)
        entry.secret_sha256, entry.secret_len, entry.secret_mode = new_fingerprint
        self._save_metadata()
        try:
            self._backend.set(name, k1.hex())
        except BackendError:
            (entry.last_rotated_at, entry.rotation_count, entry.share_epoch, entry.version,
             entry.secret_sha256, entry.secret_len, entry.secret_mode) = snapshot
            self._save_metadata()
            raise
        return True

    @_locked
    def set_share_epoch(self, name: str, epoch: int, k1: Optional[bytes] = None) -> bool:
        entry = self._metadata.get(name)
        if entry is None or not entry.split_custodian:
            return False
        if k1 is not None:
            self._backend.set(name, k1.hex())
        entry.share_epoch = int(epoch)
        self._save_metadata()
        return True

    @_locked
    def set_disabled(self, name: str, disabled: bool) -> bool:
        """Switch a credential off (or back on) without touching its secret
        or policy. While off, every request path refuses it."""
        entry = self._metadata.get(name)
        if entry is None:
            return False
        entry.disabled = bool(disabled)
        self._bump(entry)
        self._save_metadata()
        log.info("%s credential '%s'", "Disabled" if disabled else "Enabled", name)
        return True

    def set_approval_mode(self, name: str, mode: Optional[str]) -> bool:
        from agent_keychain.helper.approval import APPROVAL_MODES
        entry = self._metadata.get(name)
        if entry is None:
            return False
        if mode is not None and mode not in APPROVAL_MODES:
            raise ValueError(f"approval mode must be one of {', '.join(APPROVAL_MODES)}")
        entry.approval_mode = mode
        entry.require_approval = mode in ("window", "per-request")
        self._bump(entry)
        self._save_metadata()
        return True

    @staticmethod
    def _bump(entry) -> None:
        entry.version = int(getattr(entry, "version", 1) or 1) + 1

    @_locked
    def set_budget(self, name: str, daily_usd: Optional[float] = None, daily_tokens: Optional[int] = None,
                   rpm: Optional[int] = None, rpm_credential: Optional[int] = None,
                   max_output_tokens: Optional[int] = None, reset: bool = False) -> bool:
        """Set gateway budget overrides for a credential (None keeps the current
        value; ``reset`` returns everything to the profile defaults). Values
        must be finite and non-negative; 0 is a real limit (blocks use).
        Raises ValueError for anything that would silently disable a check."""
        import math
        entry = self._metadata.get(name)
        if entry is None:
            return False
        for label, value in (("daily_usd", daily_usd), ("daily_tokens", daily_tokens), ("rpm", rpm),
                             ("rpm_credential", rpm_credential), ("max_output_tokens", max_output_tokens)):
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                raise ValueError(f"{label} must be a finite, non-negative number (got {value!r})")
        if reset:
            entry.gateway_daily_usd = entry.gateway_daily_tokens = None
            entry.gateway_rpm = entry.gateway_rpm_credential = entry.gateway_max_output_tokens = None
        if daily_usd is not None:
            entry.gateway_daily_usd = float(daily_usd)
        if daily_tokens is not None:
            entry.gateway_daily_tokens = int(daily_tokens)
        if rpm is not None:
            entry.gateway_rpm = int(rpm)
        if rpm_credential is not None:
            entry.gateway_rpm_credential = int(rpm_credential)
        if max_output_tokens is not None:
            entry.gateway_max_output_tokens = int(max_output_tokens)
        self._bump(entry)
        self._save_metadata()
        log.info("Updated gateway budget for '%s'", name)
        return True

    def secret_fingerprints(self) -> list[tuple[str, int]]:
        """Fingerprints of every stored secret that has one (no values)."""
        return [(e.secret_sha256, e.secret_len, e.secret_mode or "run") for e in self._metadata.values()
                if e.secret_sha256 and e.secret_len]

    @_locked
    def backfill_fingerprints(self) -> int:
        """Compute fingerprints for credentials stored before they existed.

        Reads each secret once; meant for the human-run ``migrate`` command.
        Returns the number of entries updated.
        """
        updated = 0
        for name, entry in list(self._metadata.items()):
            if entry.secret_sha256 and entry.secret_len:
                continue
            raw = self._backend.get(name)
            if raw is None:
                continue
            entry.secret_sha256, entry.secret_len = fingerprint(raw)
            entry.secret_mode = fingerprint_mode(raw)
            updated += 1
        if updated:
            self._save_metadata()
        return updated

    def has(self, name: str) -> bool:
        """Check whether a credential exists."""
        return name in self._metadata