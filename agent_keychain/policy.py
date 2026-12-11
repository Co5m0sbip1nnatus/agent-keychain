"""
The request policy gauntlet, shared by every path that sends a credential:
the MCP tool in user mode, the helper daemon's `http_request`, and (for the
entry-level checks) the gateway.

Order matters and is the same everywhere:
  1. https only                       6. method scope
  2. credential exists                7. path scope
  3. approval window / auditability   8. outbound secret smuggling
  4. domain binding                   9. per-credential rate limit
  5. (gateway only) origin binding

Each rejection carries the audit reason the adversarial tests assert on, so a
defense that stops firing breaks the suite rather than being masked.
"""

import time
from dataclasses import dataclass
from typing import Optional

from agent_keychain.audit import audit_log
from agent_keychain.guard.credential_guard import scan
from agent_keychain.vault.approval import is_blocked_pending_approval
from agent_keychain.vault.domain_policy import host_allowed, extract_host
from agent_keychain.vault.request_scope import method_allowed, path_allowed, extract_path

ALLOWED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH"}


@dataclass
class Rejection:
    audit_reason: str      # structured reason recorded in the audit log
    message: str           # what the caller (agent) is told
    audited: bool = True   # some early rejections are not worth an audit line
    needs_approval: bool = False   # the only thing missing is a human's approval


def evaluate(vault, credential_name: str, url: str, method: str, body: str,
             now: Optional[float] = None, defer_approval: bool = False
             ) -> tuple[Optional[Rejection], Optional[object], str, str]:
    """Run the gauntlet. Returns (rejection or None, entry, host, method).

    With ``defer_approval`` the approval check is run *last*, so a request
    that fails only on approval is reported as ``needs_approval`` — eligible
    to ask a human — instead of being rejected outright.
    """
    method = (method or "GET").upper()
    host = extract_host(url)
    if not url.startswith("https://"):
        return Rejection("non-https url", "Error: Only HTTPS URLs are allowed for security."), None, host, method
    if method not in ALLOWED_METHODS:
        return Rejection("bad method", f"Error: Method must be one of {', '.join(sorted(ALLOWED_METHODS))}",
                         audited=False), None, host, method

    vault.reload()
    entry = vault.get(credential_name)
    if entry is None:
        return Rejection("credential not found",
                         f"Error: Credential '{credential_name}' not found. Use list_available_credentials "
                         f"to see available options."), None, host, method
    if getattr(entry, "disabled", False):
        return Rejection("credential disabled",
                         f"Error: credential '{credential_name}' is disabled. Only a human can switch it back "
                         f"on, in the Agent Keychain app (agent-keychain ui)."), entry, host, method
    if not host:
        return Rejection("unparseable url", f"Error: Could not parse a hostname from '{url}'."), entry, host, method

    now = time.time() if now is None else now
    if not defer_approval and is_blocked_pending_approval(entry, now):
        return Rejection("awaiting approval",
                         f"Error: credential '{credential_name}' requires human approval and no grant window is "
                         f"open. A human must run: agent-keychain grant {credential_name} --for 5m"), entry, host, method
    if entry.require_approval and not audit_log.is_writable():
        return Rejection("audit log not writable",
                         f"Error: the audit log is not writable and credential '{credential_name}' requires an "
                         f"audit trail — refusing to proceed (fail-closed). Fix the audit log path and retry.",
                         audited=False), entry, host, method

    if not host_allowed(host, entry.allowed_domains):
        if not entry.allowed_domains:
            return Rejection("no allowed domains",
                             f"Error: credential '{credential_name}' has no allowed domains, so it is blocked "
                             f"from all requests (deny-by-default). Run: agent-keychain migrate  (to backfill "
                             f"from service type)  or  agent-keychain allow-domain {credential_name} "
                             f"--allowed-domain {host}"), entry, host, method
        return Rejection("host not in allowed domains",
                         f"Error: credential '{credential_name}' is not allowed to call '{host}'. "
                         f"Allowed: {', '.join(entry.allowed_domains)}. To permit: agent-keychain allow-domain "
                         f"{credential_name} --allowed-domain {host}"), entry, host, method

    if not method_allowed(method, entry.allowed_methods):
        return Rejection("method not in scope",
                         f"Error: credential '{credential_name}' is not allowed to use method '{method}'. "
                         f"Allowed: {', '.join(entry.allowed_methods)}."), entry, host, method
    path = extract_path(url)
    if not path_allowed(path, entry.allowed_paths):
        return Rejection("path not in scope",
                         f"Error: credential '{credential_name}' is not allowed to access path '{path}'. "
                         f"Allowed: {', '.join(entry.allowed_paths)}."), entry, host, method

    smuggled = scan(url + "\n" + (body or ""))
    if smuggled:
        kinds = ", ".join(f["type"] for f in smuggled)
        return Rejection(f"secret in request ({kinds})",
                         f"Error: request blocked — it contains what looks like credential material ({kinds}) "
                         f"in the URL or body. Secrets must not be sent through this proxy."), entry, host, method

    if entry.rate_limit_per_min:
        recent = audit_log.count_sent(credential_name, 60)
        if recent >= entry.rate_limit_per_min:
            return Rejection("rate limit exceeded",
                             f"Error: credential '{credential_name}' has exceeded its rate limit of "
                             f"{entry.rate_limit_per_min} requests/min. Try again shortly."), entry, host, method
    if defer_approval:
        from agent_keychain.helper.approval import approval_mode_for
        mode = approval_mode_for(entry)
        if mode == "per-request" or (mode == "window" and is_blocked_pending_approval(entry, now)):
            return Rejection("awaiting approval", "Error: this request needs a human's approval.",
                             needs_approval=True), entry, host, method
    return None, entry, host, method
