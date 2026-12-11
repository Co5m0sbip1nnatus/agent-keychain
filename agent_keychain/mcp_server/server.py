"""
Agent Keychain MCP Server
Exposes credential-proxied tools to AI agents via the Model Context Protocol.
Agents can make authenticated API calls without ever seeing the raw secrets.
"""

# mcp 2.0 renamed FastMCP -> MCPServer (mcp.server.mcpserver); the decorator
# and run(transport=...) API are unchanged. Support both major lines.
try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from agent_keychain.vault.keychain_vault import KeychainVault
from agent_keychain.guard.credential_guard import redact, scan
from agent_keychain.proxy.process_pool import run_isolated_request
from agent_keychain.audit import audit_log
from agent_keychain.logging.logger import get_logger

log = get_logger("mcp")
mcp = FastMCP("agent-keychain")


class _LazyVault:
    """User-mode vault, opened on first use. In helper mode it is never
    opened: a broken or absent local keyring must not stop the MCP server
    when the helper is the credential holder."""

    def __init__(self):
        self._vault = None

    def _real(self):
        if self._vault is None:
            self._vault = KeychainVault()
        return self._vault

    def __getattr__(self, name):
        return getattr(self._real(), name)


vault = _LazyVault()

def _helper():
    """In helper mode every credential operation goes to the daemon (fail closed)."""
    from agent_keychain.helper import client as helper_client
    if not helper_client.helper_mode():
        return None
    return helper_client.HelperClient.from_config()


@mcp.tool()
def check_connection() -> str:
    """Check if the Agent Keychain proxy is running and accessible."""
    try:
        h = _helper()
    except Exception as exc:
        return f"Agent Keychain helper mode is configured but the helper is unreachable: {exc}"
    if h is not None:
        try:
            info = h.hello()
        except Exception as exc:
            return f"Agent Keychain helper mode is configured but the helper is unreachable: {exc}"
        return f"Agent Keychain is active (helper mode). {info.get('credentials', 0)} credential(s) available."
    vault.reload()
    count = len(vault.list_credentials())
    return f"Agent Keychain is active. {count} credential(s) available."

@mcp.tool()
def list_available_credentials() -> str:
    """
    List all stored credential names and their service types.
    No secret values are ever returned -- only names and types.
    Use this to discover which credentials are available before making requests.
    """
    try:
        h = _helper()
        if h is not None:
            creds = [(c["name"], c["service_type"]) for c in h.call("list")]
        else:
            vault.reload()
            creds = [(c.name, c.service_type) for c in vault.list_credentials()]
    except Exception as exc:
        return f"Error: Agent Keychain helper unreachable — {exc}"
    if not creds:
        return ("No keys are stored yet. Ask the human to add one in the Agent Keychain app "
                "(Keys, then Add Key). You cannot add keys yourself.")
    return "Available credentials:\n" + "\n".join(f"- {name} (type: {service})" for name, service in creds)

@mcp.tool()
def secure_http_request(credential_name: str, url: str, method: str = "GET", body: str = "", *,
                        purpose: str) -> str:
    """
    Make an authenticated HTTP request using a stored credential.
    The credential is injected into the Authorization header by the proxy --
    it never appears in the request or response visible to the agent.

    Use this tool whenever you need to call an external API that requires
    authentication, instead of reading tokens or API keys directly.

    Args:
        credential_name: Name of the stored credential to use (see list_available_credentials)
        url: The HTTPS URL to request
        purpose: In one sentence, say what this request will do for the user. Include the
            task or resource when useful, for example "Fetch open pull requests for the
            site repository." Do not include secrets, full URLs, or request bodies.
            The human reads this later next to the request.
        method: HTTP method (GET, POST, PUT, DELETE, PATCH)
        body: Optional JSON request body for POST/PUT/PATCH requests
    """
    purpose = " ".join(str(purpose or "").split())
    if not purpose:
        # Asked for before anything reaches the vault: this is not a decision
        # about the key, and it is not counted as a blocked request.
        return ("Error: add a purpose before requesting this key. For example: "
                "'Fetch open pull requests for the site repository.'")
    project = _project()
    # Helper mode: the daemon owns the vault, the policy decision, the worker
    # and the audit trail; this process never touches a secret. If the helper
    # is configured but down, refuse rather than fall back to a local vault.
    try:
        h = _helper()
    except Exception as exc:
        return f"Error: Agent Keychain helper unreachable (fail-closed) — {exc}"
    if h is not None:
        from agent_keychain.helper.client import HelperUnavailable
        try:
            return h.http_request(credential_name, url, method, body, purpose=purpose, project=project)
        except HelperUnavailable as exc:
            return f"Error: Agent Keychain helper unreachable (fail-closed; no user-mode fallback) — {exc}"
        except Exception as exc:
            return f"Error: Agent Keychain helper request failed — {exc}"

    # User mode: the same gauntlet, run here.
    token = audit_log.set_context(_stated(purpose, project))
    try:
        return _user_mode_request(credential_name, url, method, body)
    finally:
        audit_log.reset_context(token)


def _stated(purpose: str, project: str) -> dict:
    """The agent's words as they may be kept in the audit log: the whole value
    redacted first, then bounded; left out if that could not be done."""
    out = {}
    for key, value, limit in (("purpose", purpose, 200), ("project", project, 120)):
        if not value or len(value) > 4096:
            continue
        try:
            from agent_keychain.gateway.dlp_stream import SecretMatcher
            vault.reload()
            text = SecretMatcher(vault.secret_fingerprints()).redact(value)[0]    # the stored keys themselves
            text = redact(text)[0]                                                # and anything key-shaped
        except Exception:
            continue
        text = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())[:limit]
        if text:
            out[key] = text
    return out


def _project() -> str:
    """The folder this server was started in — the agent session's project —
    written with ~. Reported by this process, so a claim, not an observation."""
    try:
        path, home = os.getcwd(), os.path.expanduser("~")
    except OSError:
        return ""
    if path == home or path.startswith(home + os.sep):
        path = "~" + path[len(home):]
    return path[:120]


def _user_mode_request(credential_name: str, url: str, method: str, body: str) -> str:
    from agent_keychain import policy
    from agent_keychain.helper.service import outcome_text
    rejection, entry, host, method = policy.evaluate(vault, credential_name, url, method, body)
    if rejection is not None:
        if rejection.audited:
            audit_log.record(credential_name, host, method, audit_log.BLOCKED, rejection.audit_reason)
            log.warning("Blocked request: %s %s (%s)", method, host, rejection.audit_reason)
        return rejection.message

    import json
    raw = run_isolated_request(credential_name=credential_name, url=url, method=method, body=body,
                               auth_type=entry.auth_type)
    return outcome_text(credential_name, host, method, json.loads(raw))

@mcp.tool()
def safe_read_file(file_path: str) -> str:
    """
    Read a file with automatic credential redaction.
    Any detected credentials (API keys, tokens, passwords, private keys)
    are replaced with [REDACTED] before the content reaches the agent.

    Use this instead of reading files directly when the file might contain secrets.

    Args:
        file_path: Absolute or relative path to the file to read
    """
    import os
    if not os.path.isfile(file_path):
        return f"Error: File '{file_path}' not found."

    try:
        with open(file_path, "r", errors="replace") as f:
            content = f.read()
    except PermissionError:
        return f"Error: Permission denied for '{file_path}'."

    redacted_content, findings = redact(content)

    if findings:
        summary = ", ".join(f"{f['count']} {f['type']}" for f in findings)
        log.info("Redacted credentials in '%s': %s", file_path, summary)
        header = f"[Credential Guard: redacted {summary}]\n\n"
        return header + redacted_content

    log.debug("No credentials found in '%s'", file_path)
    return redacted_content


@mcp.tool()
def scan_file_for_secrets(file_path: str) -> str:
    """
    Scan a file for credential patterns without returning its contents.
    Returns a report of what types of credentials were detected.

    Use this to check if a file contains secrets before reading it.

    Args:
        file_path: Absolute or relative path to the file to scan
    """
    import os
    if not os.path.isfile(file_path):
        return f"Error: File '{file_path}' not found."

    try:
        with open(file_path, "r", errors="replace") as f:
            content = f.read()
    except PermissionError:
        return f"Error: Permission denied for '{file_path}'."

    findings = scan(content)

    if not findings:
        return f"No credentials detected in '{file_path}'."

    result = f"Credentials detected in '{file_path}':\n"
    for f in findings:
        result += f"- {f['type']}: {f['count']} occurrence(s)\n"
    return result


def _announce() -> None:
    """Tell the helper this server has started. The helper records who
    connected as the operating system reports it (this process and the agent
    that launched it); the app shows that as "your agent is connected".
    Best effort: a helper that is down is reported by the tools themselves."""
    try:
        h = _helper()
        if h is not None:
            h.call("announce", client="mcp")
    except Exception:
        pass


if __name__ == "__main__":
    _announce()
    mcp.run(transport="stdio")