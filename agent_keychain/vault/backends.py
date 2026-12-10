"""
Pluggable secret-storage backends.

The vault's *policy* (domain binding, scoping, DLP, audit, approval) is valuable
everywhere, but its default storage — the OS keychain via ``keyring`` — isn't
available in headless/CI environments. This module abstracts storage behind a
tiny key/value interface so the same policy engine can run on a desktop keychain
or a CI-friendly file.

Backends:
  - KeyringBackend (default): OS keychain / SecretService / Credential Manager.
  - FileBackend: a single 0600 JSON file — for headless/CI where no keychain
    exists. Less protected than a keychain (plaintext on disk), so use it where
    the host filesystem is already the trust boundary (ephemeral CI runners).

Selection: AGENT_KEYCHAIN_BACKEND=keyring|file (default keyring); the file path
comes from AGENT_KEYCHAIN_STORE (default ~/.agent-keychain/store.json).

Extension point: a HashiCorp Vault / AWS Secrets Manager / 1Password backend is
just a class with get/set/delete against that service — drop it in and select it
here. Those integrations are intentionally not bundled (extra dependencies and
credentials), but the interface is stable.
"""

import json
import os
import tempfile
import threading
from typing import Optional

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None


class BackendError(Exception):
    """Raised when a backend fails to persist a secret."""


class KeyringBackend:
    """OS-native keychain storage (default). Wraps the ``keyring`` library."""

    SERVICE = "agent-keychain"

    def __init__(self):
        import keyring  # imported lazily so the file backend works without it
        self._keyring = keyring

    def get(self, key: str) -> Optional[str]:
        return self._keyring.get_password(self.SERVICE, key)

    def set(self, key: str, value: str) -> None:
        import keyring.errors
        try:
            self._keyring.set_password(self.SERVICE, key, value)
        except keyring.errors.PasswordSetError as exc:
            raise BackendError(str(exc)) from exc

    def delete(self, key: str) -> None:
        import keyring.errors
        try:
            self._keyring.delete_password(self.SERVICE, key)
        except keyring.errors.PasswordDeleteError:
            pass  # already absent


METADATA_KEY = "_metadata"


def metadata_only() -> bool:
    """Explicit opt-in only: "1"/"true"/"yes". Anything else (including "0") is off."""
    return os.environ.get("AGENT_KEYCHAIN_METADATA_ONLY", "").strip().lower() in ("1", "true", "yes")

_THREAD_LOCKS: dict = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class _StoreLock:
    """Thread lock + advisory file lock for one store path."""

    def __init__(self, lock_path: str):
        self.lock_path = lock_path
        with _THREAD_LOCKS_GUARD:
            self._tlock = _THREAD_LOCKS.setdefault(lock_path, threading.RLock())
        self._fd = None

    def __enter__(self):
        self._tlock.acquire()
        try:
            self._fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            if fcntl is not None:
                fcntl.flock(self._fd, fcntl.LOCK_EX)
        except OSError:
            self._fd = None   # locking is best-effort across processes; threads are still serialized
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
                os.close(self._fd)
            except OSError:
                pass
        self._tlock.release()
        return False


class FileBackend:
    """JSON file storage for headless/CI use (mode 0600).

    Secrets live in ``<path>``; the vault's metadata document lives next to it
    in ``<path>.meta`` so that a process which only needs metadata -- the
    gateway daemon, which must never hold a real key -- never parses the
    secrets file at all. Stores written by earlier versions kept metadata in
    the main file; it is moved out on first access.
    """

    def __init__(self, path: str):
        self.path = os.path.abspath(os.path.expanduser(path))
        self.meta_path = self.path + ".meta"

    def _load(self, path: Optional[str] = None) -> dict:
        """Load a store file. A missing file is an empty store; a corrupt one is
        an error — silently treating it as empty would look like every
        credential vanished and the next save would make that permanent."""
        path = path or self.path
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r") as f:
                raw = f.read()
        except OSError as exc:
            raise BackendError(f"cannot read {path}: {exc}") from exc
        if not raw.strip():
            raise BackendError(f"{path} exists but is empty; refusing to treat it as an empty store")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise BackendError(f"{path} is corrupt (not valid JSON); refusing to continue: {exc}") from exc
        if not isinstance(data, dict):
            raise BackendError(f"{path} is corrupt (not a JSON object); refusing to continue")
        return data

    def _save(self, data: dict, path: Optional[str] = None) -> None:
        """Atomic replace: readers never see a partial file and a crash never
        leaves a truncated store behind."""
        path = path or self.path
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _locked(self):
        """Serialize read-modify-write across threads (one daemon) and
        processes (CLI + daemon) with a per-store lock file."""
        return _StoreLock(self.path + ".lock")

    def _migrate_metadata(self) -> None:
        """Move a legacy in-file metadata document into the sidecar."""
        if os.path.isfile(self.meta_path):
            return
        data = self._load()
        if METADATA_KEY in data:
            self._save({METADATA_KEY: data.pop(METADATA_KEY)}, self.meta_path)
            self._save(data)

    def get(self, key: str) -> Optional[str]:
        if key == METADATA_KEY:
            if os.path.isfile(self.meta_path):
                return self._load(self.meta_path).get(key)
            if metadata_only():
                # A metadata-only process (the user-mode gateway daemon) must
                # never parse the secrets file, so it cannot perform the legacy
                # migration. `agent-keychain migrate` (or any CLI vault access) does it.
                return None
            with self._locked():
                self._migrate_metadata()
            return self._load(self.meta_path).get(key)
        return self._load().get(key)

    def set(self, key: str, value: str) -> None:
        try:
            with self._locked():
                if key == METADATA_KEY:
                    self._migrate_metadata()
                    self._save({key: value}, self.meta_path)
                    return
                data = self._load()
                data[key] = value
                self._save(data)
        except OSError as exc:
            raise BackendError(str(exc)) from exc

    def delete(self, key: str) -> None:
        with self._locked():
            if key == METADATA_KEY:
                if os.path.isfile(self.meta_path):
                    os.remove(self.meta_path)
                return
            data = self._load()
            if key in data:
                del data[key]
                self._save(data)


def default_store_path() -> str:
    return os.environ.get(
        "AGENT_KEYCHAIN_STORE",
        os.path.expanduser("~/.agent-keychain/store.json"),
    )


def get_backend():
    """Return the backend selected by AGENT_KEYCHAIN_BACKEND (default keyring)."""
    kind = os.environ.get("AGENT_KEYCHAIN_BACKEND", "keyring").lower()
    if kind == "file":
        return FileBackend(default_store_path())
    return KeyringBackend()
