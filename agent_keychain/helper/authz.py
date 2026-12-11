"""
Who may do what over the control socket.

Two peers exist until Stage 4 adds a human approval channel:

  * the **user peer** (the installation owner's UID) — the account the agent
    also runs as. It may look, use within policy, and *narrow*: list, audit,
    alerts, MCP requests, hook redaction/alerts, closing a grant, revoking a
    surrogate, tightening scope, lowering a limit.
  * the **root peer** (UID 0, reached through sudo) — may *widen*: store or
    import, rotate, open a grant, add domains, widen or clear scope (an empty
    list means unrestricted), raise or reset limits, issue surrogates, delete,
    acknowledge alerts.

Decisions are made on the *effective* permission before and after a change,
not on the command's name: `set_scope` that removes a restriction is widening
even though the same command can also tighten.

A root peer is an interim privilege gate, not proof of a human: a passwordless
sudo rule reachable by the agent would remove it.
"""

from dataclasses import dataclass

ROOT_UID = 0

# Operations a user peer may always perform.
USER_OPS = {
    "hello", "list", "get", "fingerprints_count", "lookup_by_fingerprint", "http_request", "redact",
    "is_surrogate", "alert",
    # a client-side observation (the hook blocked a command, the CLI refused an
    # exec) lands in the helper's log, marked as reported rather than decided
    "observe",
    # a client says it has started (the MCP server an agent launched); the
    # record carries who connected as the kernel reports it, which is how the
    # app tells that an agent is really wired up
    "announce", "connections",
    "audit", "audit_summary", "audit_retention", "alerts", "keys", "revoke_key", "revoke",
    # approvals: listing is read-only; approve is gated by the approver's
    # signature inside the handler; deny only cancels work
    "pending_approvals", "approve", "deny", "approvers", "wait_approval",
    # splitting a credential and syncing policy to its custodian only tighten
    "split", "custodians", "custody_sync", "custody_refresh",
}
# Operations only a root peer may perform directly. With an approver enrolled,
# a user peer may instead have them approved as a signed policy change.
ROOT_ONLY_OPS = {"store", "delete", "rotate", "grant", "allow_domain", "issue_surrogate", "ack_alerts", "backfill",
                 "register_approver", "revoke_approver",
                 # trusting a custodian, or bringing a split credential back whole, are trust decisions
                 "custody_pair", "unsplit"}
# Operations whose verdict depends on whether they widen or narrow.
CONDITIONAL_OPS = {"set_scope", "set_budget", "set_approval_mode", "set_disabled", "set_audit_retention",
                   "set_domains", "set_rate_limit"}
MAX_DOMAINS = 20
MAX_RATE = 100000


@dataclass
class Peer:
    uid: int
    owner_uid: int

    @property
    def is_root(self) -> bool:
        return self.uid == ROOT_UID

    @property
    def is_owner(self) -> bool:
        return self.uid == self.owner_uid

    @property
    def allowed(self) -> bool:
        return self.is_root or self.is_owner


class Denied(Exception):
    def __init__(self, op: str, reason: str):
        super().__init__(f"{op}: {reason}")
        self.op = op
        self.reason = reason


def authorize(op: str, args: dict, peer: Peer, entry=None) -> None:
    """Raise Denied unless this peer may perform op with these args.

    ``entry`` is the current CredentialEntry for operations that compare
    before/after permissions.
    """
    if not peer.allowed:
        raise Denied(op, f"uid {peer.uid} is neither the installation owner nor root")
    if peer.is_root:
        return
    if op in USER_OPS:
        return
    if op in ROOT_ONLY_OPS:
        raise Denied(op, "widens access; run it with sudo (a human-approval channel replaces this in a later stage)")
    if op == "set_scope":
        if _scope_widens(args, entry):
            raise Denied(op, "would widen the credential's method/path scope; run it with sudo")
        return
    if op == "set_budget":
        if _budget_widens(args, entry):
            raise Denied(op, "would raise a limit; run it with sudo")
        return
    if op == "set_approval_mode":
        if _approval_mode_widens(args, entry):
            raise Denied(op, "would require less human approval; run it with sudo")
        return
    if op == "set_disabled":
        # switching a key off only takes away; switching it back on gives it back
        if args.get("disabled") is not True:
            raise Denied(op, "would switch a disabled credential back on; run it with sudo")
        return
    if op == "set_domains":
        if domains_widen(args, entry):
            raise Denied(op, "would let the credential be sent to more places; run it with sudo")
        return
    if op == "set_rate_limit":
        if rate_widens(args, entry):
            raise Denied(op, "would raise or remove the rate limit; run it with sudo")
        return
    if op == "set_audit_retention":
        # keeping records longer only adds; keeping them for less time deletes
        # evidence of what an agent tried, which the agent must not decide
        if _retention_shortens(args):
            raise Denied(op, "would delete audit records sooner; run it with sudo")
        return
    raise Denied(op, "not permitted for the user peer")


def _retention_shortens(args: dict) -> bool:
    from agent_keychain.audit import audit_log
    new = args.get("days")
    if new is None:
        return False                        # keep everything
    if not audit_log.valid_retention(new):
        return True
    current = audit_log.get_retention()
    return current is None or new < current


def clean_domains(raw) -> "list | None":
    """The list as it will be stored (lower case, no duplicates), or None if
    it is not a short list of host names. ``*`` (any host) is a host name
    here: it is as wide as a list gets, and is treated as such below."""
    import re
    if not isinstance(raw, list) or len(raw) > MAX_DOMAINS:
        return None
    out = []
    for item in raw:
        if not isinstance(item, str):
            return None
        d = item.strip().lower().rstrip(".")
        if d != "*" and not re.fullmatch(r"(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", d):
            return None
        if d not in out:
            out.append(d)
    return out


def domains_widen(args: dict, entry) -> bool:
    """Narrowing = every domain in the new list is one the present list
    already lets the credential reach (the same domain, or a part of it).
    An empty list reaches nothing, which is as narrow as it gets."""
    from agent_keychain.vault.domain_policy import WILDCARD, host_allowed
    new = clean_domains(args.get("allowed_domains"))
    if new is None or entry is None:
        return True
    current = list(getattr(entry, "allowed_domains", []) or [])
    for d in new:
        if d == WILDCARD:
            if WILDCARD not in current:
                return True
        elif not host_allowed(d[2:] if d.startswith("*.") else d, current):
            return True
    return False


def rate_widens(args: dict, entry) -> bool:
    """Lowering a limit, or setting one where there was none, narrows."""
    new = args.get("per_minute")
    if entry is None or (new is not None and (not isinstance(new, int) or isinstance(new, bool) or new < 0)):
        return True
    if getattr(entry, "split_custodian", None):
        # The custodian of a split credential enforces a limit of its own: the
        # one written down (0 lets nothing through), else the service's
        # default, else the custodian's (custody.client.policy_mirror,
        # custody.custodian). Only a positive number no higher than that limit
        # is certain to take nothing away; everything else is for a human.
        try:
            from agent_keychain.custody.custodian import DEFAULT_RPM
            from agent_keychain.gateway.profiles import profile_for, limits_for
            written = getattr(entry, "rate_limit_per_min", None)
            if written is not None:
                in_force = int(written)
            else:
                profile = profile_for(getattr(entry, "service_type", ""))
                default = limits_for(profile, entry).rpm_per_credential if profile else None
                in_force = int(default) if default is not None else int(DEFAULT_RPM)
        except Exception:
            return True
        return not (isinstance(new, int) and 0 < new <= in_force)
    current = getattr(entry, "rate_limit_per_min", None) or 0
    new = new or 0
    if current == 0:
        return False                       # nothing was limited: any limit, or none still, gives nothing away
    return new == 0 or new > current


_MODE_RANK = {"quiet": 0, "window": 1, "per-request": 2}


def _approval_mode_widens(args: dict, entry) -> bool:
    from agent_keychain.helper.approval import approval_mode_for
    new = args.get("mode")
    if new not in _MODE_RANK:
        return True
    current = approval_mode_for(entry) if entry is not None else "quiet"
    return _MODE_RANK[new] < _MODE_RANK[current]


def _scope_widens(args: dict, entry) -> bool:
    """Tightening = the new allowlist is a non-empty subset of the effective
    current one. Anything else (clearing, adding) is widening."""
    for key, attr in (("allowed_methods", "allowed_methods"), ("allowed_paths", "allowed_paths")):
        if key not in args or args[key] is None:
            continue
        new = list(args[key])
        if not new:
            return True                     # empty list = unrestricted
        current = list(getattr(entry, attr, []) or []) if entry is not None else []
        if not current:
            continue                        # was unrestricted: any non-empty list narrows
        if key == "allowed_methods":
            if not {m.upper() for m in new} <= {m.upper() for m in current}:
                return True
        else:
            if not set(new) <= set(current):
                return True
    return False


def _budget_widens(args: dict, entry) -> bool:
    if args.get("reset"):
        return True
    from agent_keychain.gateway.profiles import profile_for, limits_for
    profile = profile_for(getattr(entry, "service_type", "")) if entry is not None else None
    if profile is None:
        return True
    current = limits_for(profile, entry)
    checks = (("daily_usd", current.daily_usd), ("daily_tokens", current.daily_tokens),
              ("rpm", current.rpm_per_surrogate), ("rpm_credential", current.rpm_per_credential),
              ("max_output_tokens", current.max_output_tokens))
    for key, now in checks:
        value = args.get(key)
        if value is not None and value > now:
            return True
    return False
