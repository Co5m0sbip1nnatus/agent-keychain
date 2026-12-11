"""
Vault/registry look-alikes that forward to the helper daemon.

The CLI was written against KeychainVault and Registry. In helper mode it
must not open either (the agent's account has no vault any more), so it gets
these proxies instead: same method names, same return shapes, every call a
control-socket request. Operations the user peer may not perform surface as
``NeedsRoot`` so the CLI can print the exact sudo command to run.
"""

from typing import Optional

from agent_keychain.helper.client import HelperClient, HelperError
from agent_keychain.vault.keychain_vault import CredentialEntry


class NeedsRoot(Exception):
    def __init__(self, op: str, message: str):
        super().__init__(message)
        self.op = op


def _entry(d: dict) -> CredentialEntry:
    fields = {k: v for k, v in d.items() if k in CredentialEntry.__dataclass_fields__}
    return CredentialEntry(**fields)


def _forward(client: HelperClient, op: str, **args):
    try:
        return client.call(op, **args)
    except HelperError as exc:
        if exc.code == "forbidden" and exc.status == 403:
            raise NeedsRoot(op, exc.message) from exc
        raise


class VaultProxy:
    def __init__(self, client: HelperClient):
        self._c = client

    def reload(self) -> None:
        pass

    def locked(self):
        import contextlib
        return contextlib.nullcontext()

    def list_credentials(self) -> list[CredentialEntry]:
        return [_entry(d) for d in _forward(self._c, "list")]

    def get(self, name: str) -> Optional[CredentialEntry]:
        d = _forward(self._c, "get", name=name)
        return _entry(d) if d else None

    def has(self, name: str) -> bool:
        return self.get(name) is not None

    def store(self, name, secret, service_type, description="", auth_type="bearer", ttl=None, allowed_domains=None,
              rotate_after_days=None, allowed_methods=None, allowed_paths=None, rate_limit_per_min=None,
              allowed_commands=None, require_approval=False) -> None:
        _forward(self._c, "store", name=name, secret=secret, service_type=service_type, description=description,
                 auth_type=auth_type, ttl=ttl, allowed_domains=allowed_domains, rotate_after_days=rotate_after_days,
                 allowed_methods=allowed_methods, allowed_paths=allowed_paths, rate_limit_per_min=rate_limit_per_min,
                 allowed_commands=allowed_commands, require_approval=require_approval)

    def delete(self, name: str) -> bool:
        return bool(_forward(self._c, "delete", name=name))

    def set_disabled(self, name: str, disabled: bool) -> bool:
        return bool(_forward(self._c, "set_disabled", name=name, disabled=bool(disabled)))

    def rotate(self, name: str, new_secret: str) -> bool:
        return bool(_forward(self._c, "rotate", name=name, new_secret=new_secret))

    def grant(self, name: str, seconds: int) -> bool:
        return bool(_forward(self._c, "grant", name=name, seconds=int(seconds)))

    def revoke(self, name: str) -> bool:
        return bool(_forward(self._c, "revoke", name=name))

    def set_scope(self, name: str, allowed_methods=None, allowed_paths=None) -> bool:
        return bool(_forward(self._c, "set_scope", name=name, allowed_methods=allowed_methods,
                             allowed_paths=allowed_paths))

    def set_allowed_domains(self, name: str, allowed_domains: list) -> bool:
        return bool(_forward(self._c, "allow_domain", name=name, allowed_domains=list(allowed_domains)))

    def set_budget(self, name: str, daily_usd=None, daily_tokens=None, rpm=None, rpm_credential=None,
                   max_output_tokens=None, reset=False) -> bool:
        return bool(_forward(self._c, "set_budget", name=name, daily_usd=daily_usd, daily_tokens=daily_tokens,
                             rpm=rpm, rpm_credential=rpm_credential, max_output_tokens=max_output_tokens, reset=reset))

    def set_approval_mode(self, name: str, mode) -> bool:
        return bool(_forward(self._c, "set_approval_mode", name=name, mode=mode))

    def set_allowed_commands(self, name: str, allowed_commands: list) -> bool:
        raise NeedsRoot("allow_command", "helper credentials cannot be used with exec (the full key would be "
                                         "handed to a process in the agent's account)")

    def lookup_by_fingerprint(self, sha256: str, length: int, service_type: str) -> Optional[str]:
        return _forward(self._c, "lookup_by_fingerprint", sha256=sha256, length=length, service_type=service_type)

    def backfill_fingerprints(self) -> int:
        return int(_forward(self._c, "backfill").get("fingerprints", 0))

    def secret_fingerprints(self) -> list:
        return []           # never leave the helper

    def fingerprint_cache_current(self) -> bool:
        return True         # not applicable: matching happens in the daemon

    def ensure_fingerprint_cache(self) -> bool:
        return False


class _BindingView:
    """Attribute view of a `keys` row, shaped like registry.Binding for the CLI."""

    def __init__(self, row: dict):
        self.id = row["handle"]
        self.handle = row["handle"]
        self.credential = row["credential"]
        self.service_type = row["service_type"]
        self.source = row["source"]
        self.verified_at = 1.0 if row.get("verified") else None
        self.revoked_at = 1.0 if row.get("revoked") else None
        self.request_count = int(row.get("request_count") or 0)
        self.today = row.get("today") or {"requests": 0, "tokens": 0, "usd": 0.0}

    @property
    def active(self) -> bool:
        return self.revoked_at is None


class RegistryProxy:
    def __init__(self, client: HelperClient):
        self._c = client
        self._rows: dict[str, _BindingView] = {}

    def list_bindings(self, include_revoked: bool = False) -> list[_BindingView]:
        views = [_BindingView(r) for r in _forward(self._c, "keys", include_revoked=include_revoked)]
        self._rows.update({v.handle: v for v in views})
        return views

    def usage_summary(self, binding_id) -> tuple[int, int, float]:
        v = self._rows.get(binding_id)
        t = v.today if v else {"requests": 0, "tokens": 0, "usd": 0.0}
        return int(t["requests"]), int(t["tokens"]), float(t["usd"])

    def find_by_handle(self, handle: str) -> list[_BindingView]:
        return [v for v in self.list_bindings(include_revoked=True) if v.handle.startswith(handle)]

    def revoke(self, binding_id) -> bool:
        return bool(_forward(self._c, "revoke_key", handle=binding_id))

    def revoke_key(self, handle: str) -> dict:
        return _forward(self._c, "revoke_key", handle=handle)

    def pending_alerts(self) -> list[dict]:
        return _forward(self._c, "alerts")

    def acknowledge_alerts(self) -> int:
        return int(_forward(self._c, "ack_alerts"))

    def issue(self, credential: str, service_type: str, source: str):
        """(plaintext, view) like Registry.issue."""
        d = _forward(self._c, "issue_surrogate", credential=credential, service_type=service_type, source=source)
        view = _BindingView({"handle": d["handle"], "credential": credential, "service_type": service_type,
                             "source": source, "verified": False, "revoked": False})
        return d["surrogate"], view

    def is_registered_surrogate(self, candidate: str) -> bool:
        return bool(_forward(self._c, "is_surrogate", candidates=[candidate]))
