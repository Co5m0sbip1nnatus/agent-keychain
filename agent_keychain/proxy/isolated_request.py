"""
Isolated credential-bearing HTTP request subprocess.

This script is designed to be spawned as a short-lived subprocess by the MCP
server (via process_pool.run_isolated_request). It:

  1. Reads request parameters from stdin (JSON)
  2. Retrieves the credential from the OS keychain
  3. Makes the HTTP request with the proper auth header
  4. Scrubs the credential from the response
  5. Prints the result as JSON to stdout
  6. Exits -- releasing all memory that held the credential

By running in a separate process, the credential never resides in the
long-lived MCP server's address space.
"""

import json
import sys
import os
import base64
import urllib.request
import urllib.error
from urllib.parse import urlparse

# Allow imports from project root regardless of working directory
_project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, _project_root)

from agent_keychain.vault.keychain_vault import KeychainVault
from agent_keychain.vault.domain_policy import host_allowed, extract_host
from agent_keychain.vault.request_scope import method_allowed, path_allowed, extract_path
from agent_keychain.guard.credential_guard import scrub_response
from agent_keychain.proxy.tls import outbound_context


def _build_auth_header(auth_type: str, secret: str) -> tuple[str, str]:
    """Return (header_name, header_value) for the given auth type."""
    if auth_type == "basic":
        encoded = base64.b64encode(secret.encode("utf-8")).decode("utf-8")
        return ("Authorization", f"Basic {encoded}")
    elif auth_type == "api-key":
        return ("X-API-Key", secret)
    else:
        # Default: bearer token
        return ("Authorization", f"Bearer {secret}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects.

    urllib's default handler copies the original request's headers -- including
    the injected Authorization header -- onto the redirected request. Domain and
    scope policy is enforced once, on the URL the agent asked for, so following
    a redirect would let an allowed host forward the credential to any other
    host (and potentially change the method). Returning None makes urllib
    surface the 3xx as an HTTPError, which we report as a blocked redirect.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener() -> urllib.request.OpenerDirector:
    """Built per request: the process is short-lived, and the trust settings
    are read when the request is made rather than when the module loads."""
    return urllib.request.build_opener(
        _NoRedirectHandler(), urllib.request.HTTPSHandler(context=outbound_context()))


def _redirect_target_host(headers, secret: str) -> str:
    """Hostname of the Location header, or "" if it carries credential material.

    The redirect target is reported back to the agent and written to the audit
    log, so it must pass the same outbound DLP as a response body: if the
    server reflected the injected secret (or anything secret-shaped) into the
    Location, we drop the target entirely rather than echo it anywhere. The
    raw header is scrubbed before parsing because urlparse lowercases hostnames,
    which would defeat the exact-match layer.
    """
    location = headers.get("Location", "") if headers is not None else ""
    if not location:
        return ""
    safe, redacted = scrub_response(location, secret)
    if safe != location or redacted:
        return ""
    return urlparse(location).hostname or ""


def _perform_request(url: str, method: str, body: str, header_name: str, header_value: str, secret: str) -> dict:
    """Send one credential-bearing request; never follow redirects."""
    try:
        data = body.encode("utf-8") if body else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header(header_name, header_value)
        req.add_header("User-Agent", "agent-keychain-mcp/0.1")
        if data:
            req.add_header("Content-Type", "application/json")

        with _opener().open(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace")

            # Outbound DLP: scrub the injected credential (echo-back) AND
            # redact any other secrets the response itself carries.
            safe_body, redacted = scrub_response(resp_body, secret)

            return {
                "success": True,
                "status": resp.status,
                "body": safe_body,
                "redacted": redacted,
            }

    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            target = _redirect_target_host(exc.headers, secret)
            return {
                "success": False,
                "status": exc.code,
                "redirect_blocked": True,
                "redirect_host": target,
                "error": (
                    f"Redirect blocked: {exc.code} to "
                    f"{target or 'an unparseable location'}. Redirects are never followed "
                    f"with a credential attached; request the final URL explicitly so it "
                    f"passes domain and scope policy."
                ),
            }
        return {"success": False, "error": f"HTTP Error: {exc.code}", "status": exc.code}
    except urllib.error.URLError as exc:
        return {"success": False, "error": f"Could not connect to {url} — {exc.reason}"}
    except TimeoutError:
        return {"success": False, "error": f"Request to {url} timed out after 15 seconds."}
    except Exception as exc:
        return {"success": False, "error": f"Request failed — {type(exc).__name__}"}


def _resolve_auth_type(vault: KeychainVault, credential_name: str, requested_auth_type: str | None) -> str:
    """
    Determine the auth type to use. If the caller specified one, use it;
    otherwise look up the credential's stored auth_type metadata.
    """
    if requested_auth_type:
        return requested_auth_type

    for entry in vault.list_credentials():
        if entry.name == credential_name:
            return entry.auth_type
    return "bearer"


def main() -> None:
    """Entry point -- read stdin, make request, write stdout, exit."""
    result: dict

    try:
        raw_input = sys.stdin.read()
        params = json.loads(raw_input)
    except (json.JSONDecodeError, ValueError) as exc:
        result = {"success": False, "error": f"Invalid JSON input: {exc}"}
        sys.stdout.write(json.dumps(result))
        sys.exit(1)

    credential_name: str = params.get("credential_name", "")
    url: str = params.get("url", "")
    method: str = params.get("method", "GET").upper()
    body: str = params.get("body", "")
    auth_type: str | None = params.get("auth_type")  # None means "use stored default"

    # --- Validate inputs ---
    if not credential_name:
        result = {"success": False, "error": "Missing 'credential_name'"}
        sys.stdout.write(json.dumps(result))
        sys.exit(1)

    if not url:
        result = {"success": False, "error": "Missing 'url'"}
        sys.stdout.write(json.dumps(result))
        sys.exit(1)

    if not url.startswith("https://"):
        result = {"success": False, "error": "Only HTTPS URLs are allowed for security."}
        sys.stdout.write(json.dumps(result))
        sys.exit(1)

    allowed_methods = {"GET", "POST", "PUT", "DELETE", "PATCH"}
    if method not in allowed_methods:
        result = {"success": False, "error": f"Method must be one of {', '.join(sorted(allowed_methods))}"}
        sys.stdout.write(json.dumps(result))
        sys.exit(1)

    # --- Enforce domain binding + request scope before touching the secret ---
    vault = KeychainVault()
    entry = vault.get(credential_name)
    if entry is not None:
        if getattr(entry, "disabled", False):
            sys.stdout.write(json.dumps({"success": False,
                                         "error": f"Credential '{credential_name}' is disabled."}))
            sys.exit(1)
        host = extract_host(url)
        if not host_allowed(host, entry.allowed_domains):
            result = {
                "success": False,
                "error": f"Credential '{credential_name}' is not allowed to call '{host}' "
                         "(domain binding). Use 'agent-keychain allow-domain' to permit it.",
            }
            sys.stdout.write(json.dumps(result))
            sys.exit(1)
        if not method_allowed(method, entry.allowed_methods):
            result = {
                "success": False,
                "error": f"Credential '{credential_name}' is not allowed to use method '{method}' (request scope).",
            }
            sys.stdout.write(json.dumps(result))
            sys.exit(1)
        if not path_allowed(extract_path(url), entry.allowed_paths):
            result = {
                "success": False,
                "error": f"Credential '{credential_name}' is not allowed to access that path (request scope).",
            }
            sys.stdout.write(json.dumps(result))
            sys.exit(1)

    # --- Retrieve credential ---
    # An approval was given for a specific credential version: refuse to use a
    # secret that was rotated or re-policed after the human saw the request.
    expected_version = params.get("expected_version")
    approved_entry = None
    if expected_version is not None:
        approved_entry = vault.get(credential_name)
        if approved_entry is None or int(getattr(approved_entry, "version", 1) or 1) != int(expected_version):
            sys.stdout.write(json.dumps({"success": False,
                                         "error": "credential changed after approval; not sent (ask again)"}))
            sys.exit(1)

    secure_secret = vault.retrieve(credential_name)

    # --- Split custody: the stored value is k1; k2 comes from the custodian
    # for this one attempt, after its own policy and approval checks. ---
    entry_for_split = vault.get(credential_name)
    if entry_for_split is not None and entry_for_split.split_custodian:
        from agent_keychain.custody.combine import combine_for_request
        try:
            with secure_secret as ss:      # the share is scrubbed when this block exits
                secure_secret = combine_for_request(entry_for_split, ss.value, method, url, {},
                                                    (body or "").encode("utf-8"), params.get("approval"))
        except Exception as exc:
            sys.stdout.write(json.dumps({"success": False, "error": f"custodian did not release the share: {exc}"}))
            sys.exit(1)

    if approved_entry is not None and secure_secret is not None:
        # The secret must belong to the approved metadata version: re-read the
        # metadata and compare the value's fingerprint (the whole value — for a
        # split credential, the reassembled one) with the metadata of the
        # approved version. The value checked here is the value sent below.
        from agent_keychain.vault.keychain_vault import fingerprint as _fp
        from agent_keychain.vault.secure_string import SecureString
        vault.reload()
        after = vault.get(credential_name)
        with secure_secret as ss:
            value = ss.value
            sha, length = _fp(value)
            ok = (after is not None and int(after.version) == int(expected_version)
                  and approved_entry.secret_sha256 in (None, sha) and (sha, length) == (after.secret_sha256, after.secret_len))
            secure_secret = SecureString(value) if ok else None
        if not ok:
            sys.stdout.write(json.dumps({"success": False,
                                         "error": "credential changed after approval; not sent (ask again)"}))
            sys.exit(1)

    if secure_secret is None:
        result = {
            "success": False,
            "error": f"Credential '{credential_name}' not found. "
                     "Use list_available_credentials to see available options.",
        }
        sys.stdout.write(json.dumps(result))
        sys.exit(1)

    resolved_auth_type = _resolve_auth_type(vault, credential_name, auth_type)

    # --- Make the HTTP request (credential scrubbed on context exit) ---
    with secure_secret as ss:
        secret = ss.value
        header_name, header_value = _build_auth_header(resolved_auth_type, secret)
        result = _perform_request(url, method, body, header_name, header_value, secret)

    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
