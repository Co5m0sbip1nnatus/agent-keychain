"""
Isolated gateway worker: the only process that touches the real key.

Spawned by the gateway daemon for exactly one upstream request. Reads a JSON
job from stdin, retrieves the credential from the vault, performs the HTTPS
request with the key injected, and streams the raw response back to the
daemon as length-prefixed JSON frames on stdout, then exits -- so the key
never enters the long-lived daemon and lives in this process only for the
duration of one call (minutes, for a long stream; not the ~95 ms of the
non-streaming proxy).

Frames (4-byte big-endian length + UTF-8 JSON):
  {"t":"headers","status":200,"headers":[[name,value],...]}
  {"t":"body","b64":"..."}            (repeated)
  {"t":"end"}
  {"t":"error","stage":"connect|upstream|redirect|vault","message":"..."}

Safety properties:
  * redirects are never followed (the key must not leave the bound origin);
  * the proxy environment is ignored (no HTTPS_PROXY detour);
  * TLS certificate verification is always on; AGENT_KEYCHAIN_CA_BUNDLE may
    *add* a trust root (tests, corporate CAs) but can never disable checking;
  * upstream compression is requested off so the daemon can inspect the body;
  * nothing here logs or prints; the only output channel is the frame stream.
"""

import asyncio
import base64
import json
import os
import ssl
import struct
import sys

import aiohttp

# Allow imports from the project root regardless of cwd
_project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, _project_root)

from agent_keychain.vault.keychain_vault import KeychainVault  # noqa: E402

CHUNK = 64 * 1024


def _frame(obj: dict) -> bytes:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(data)) + data


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    extra = os.environ.get("AGENT_KEYCHAIN_CA_BUNDLE")
    if extra:
        ctx.load_verify_locations(cafile=extra)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _auth_value(scheme, secret: str) -> str:
    return f"{scheme} {secret}" if scheme else secret


async def _run(job: dict, out) -> None:
    vault = KeychainVault()
    current = vault.get(job["credential"])
    if current is not None and getattr(current, "disabled", False):
        # Switched off after the gateway's own check: the send point decides.
        out.write(_frame({"t": "error", "stage": "vault", "message": "credential is disabled"}))
        return
    secure = vault.retrieve(job["credential"])
    if secure is None:
        out.write(_frame({"t": "error", "stage": "vault", "message": "credential not found or expired"}))
        return

    url = job["origin"].rstrip("/") + job["path"]
    headers = {k: v for k, v in job.get("headers", [])}
    body = base64.b64decode(job["body_b64"]) if job.get("body_b64") else None

    entry = vault.get(job["credential"])
    if entry is not None and entry.split_custodian:
        from agent_keychain.custody.combine import combine_for_request
        try:
            with secure as ss:             # the share is scrubbed when this block exits
                secure = combine_for_request(entry, ss.value, job["method"], job.get("policy_url") or url, headers,
                                             body or b"", job.get("approval"))
        except Exception as exc:
            out.write(_frame({"t": "error", "stage": "custody", "message": f"custodian did not release the share: {type(exc).__name__}"}))
            return
    timeout = aiohttp.ClientTimeout(total=job.get("timeout_total", 600), sock_connect=20, sock_read=120)

    with secure as ss:
        headers[job["auth_header"]] = _auth_value(job.get("auth_scheme"), ss.value)
        headers["accept-encoding"] = "identity"
        connector = aiohttp.TCPConnector(ssl=_ssl_context())
        try:
            async with aiohttp.ClientSession(connector=connector, trust_env=False, auto_decompress=False,
                                             timeout=timeout) as session:
                async with session.request(job["method"], url, headers=headers, data=body,
                                           allow_redirects=False) as resp:
                    if 300 <= resp.status < 400:
                        out.write(_frame({"t": "error", "stage": "redirect",
                                          "message": f"upstream answered {resp.status} redirect; not followed"}))
                        return
                    out.write(_frame({"t": "headers", "status": resp.status,
                                      "headers": [[k, v] for k, v in resp.headers.items()]}))
                    out.flush()
                    async for chunk in resp.content.iter_chunked(CHUNK):
                        out.write(_frame({"t": "body", "b64": base64.b64encode(chunk).decode("ascii")}))
                        out.flush()
                    out.write(_frame({"t": "end"}))
        except aiohttp.ClientConnectorError as exc:
            out.write(_frame({"t": "error", "stage": "connect", "message": f"could not connect: {type(exc).__name__}"}))
        except asyncio.TimeoutError:
            out.write(_frame({"t": "error", "stage": "upstream", "message": "upstream timed out"}))
        except aiohttp.ClientError as exc:
            out.write(_frame({"t": "error", "stage": "upstream", "message": f"upstream error: {type(exc).__name__}"}))
        finally:
            headers.pop(job["auth_header"], None)


def main() -> None:
    out = sys.stdout.buffer
    try:
        job = json.loads(sys.stdin.read())
    except ValueError:
        out.write(_frame({"t": "error", "stage": "job", "message": "invalid job"}))
        out.flush()
        sys.exit(1)
    try:
        asyncio.run(_run(job, out))
    except Exception as exc:  # never let a traceback (which could quote headers) escape
        out.write(_frame({"t": "error", "stage": "worker", "message": f"worker failed: {type(exc).__name__}"}))
    out.flush()


if __name__ == "__main__":
    main()
