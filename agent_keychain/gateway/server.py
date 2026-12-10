"""
Gateway daemon: loopback HTTP listener that stands between third-party tools
and LLM providers.

Per request:
  1. authenticate the surrogate (Authorization: Bearer / x-api-key) -> binding
  2. policy: loopback Host, supported path, body size, outbound secret guard
  3. reserve a conservative token/spend maximum (atomic, daily caps, rate)
  4. spawn an isolated worker that injects the real key and calls the origin
  5. relay the response, redacting registered secrets and key shapes
     (SSE event by event for streams), then settle usage and audit

The daemon never holds a real credential. It knows secrets only by
fingerprint (sha256 + length) so it can recognise one in a response.
"""

import asyncio
import base64
import json
import math
import os
import secrets as _secrets
import struct
import sys
import time
from typing import Optional
from urllib.parse import urlsplit

from aiohttp import web

from agent_keychain.audit import audit_log
from agent_keychain.gateway.dlp_stream import SecretMatcher, SSERedactor, redact_json_values
from agent_keychain.gateway.profiles import limits_for
from agent_keychain.gateway.registry import Registry, Binding, BudgetExceeded
from agent_keychain.logging.logger import get_logger
from agent_keychain.vault.approval import is_blocked_pending_approval
from agent_keychain.vault.domain_policy import host_allowed
from agent_keychain.vault.request_scope import method_allowed, path_allowed
from agent_keychain.vault.keychain_vault import KeychainVault

log = get_logger("gateway")

DEFAULT_PORT = 7421
MAX_BUFFERED_RESPONSE = 32 * 1024 * 1024
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}

# Headers a tool may send that are forwarded to the provider. Everything else
# (and in particular any credential header) is dropped and rebuilt.
FORWARD_REQUEST_HEADERS = {
    "content-type", "accept", "user-agent", "anthropic-version", "anthropic-beta",
    "openai-organization", "openai-project", "openai-beta", "http-referer", "x-title",
    "x-stainless-lang", "x-stainless-package-version", "x-stainless-os", "x-stainless-arch",
    "x-stainless-runtime", "x-stainless-runtime-version", "x-stainless-retry-count",
}
# Provider response headers passed back to the tool.
FORWARD_RESPONSE_PREFIXES = ("x-request-id", "request-id", "openai-", "anthropic-", "x-ratelimit-",
                             "content-type", "cache-control", "retry-after", "x-should-retry")

ERR_HEADER = "X-Agent-Keychain-Error"
REQ_HEADER = "X-Agent-Keychain-Request-Id"


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str, audit_reason: Optional[str] = None):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.audit_reason = audit_reason or code


def provider_error_body(service_type: str, code: str, message: str) -> dict:
    """Error JSON in the shape the tool's SDK expects, so it shows the reason
    instead of treating it as a provider outage."""
    text = f"Agent Keychain: {message}"
    if service_type == "anthropic":
        return {"type": "error", "error": {"type": "permission_error", "message": text}}
    return {"error": {"message": text, "type": "permission_error", "param": None, "code": code}}


_OUTPUT_KEYS = ("max_tokens", "max_completion_tokens", "max_output_tokens")

# Endpoints that never generate tokens: reserve a token, settle to zero.
_NON_GENERATION = ("/models", "/key", "/auth/key", "/count_tokens")


def _is_generation(method: str, path: str) -> bool:
    if method != "POST":
        return False
    return not any(seg in path for seg in _NON_GENERATION)


def _clamp_output(max_output_tokens: int, body: bytes, parsed) -> tuple[bytes, Optional[dict], Optional[int]]:
    """Cap the requested output so the provider cannot generate (and bill) past
    what was reserved. Returns (body, parsed, original_request) when clamped."""
    if not isinstance(parsed, dict):
        return body, parsed, None
    for key in _OUTPUT_KEYS:
        v = parsed.get(key)
        if isinstance(v, int) and v > max_output_tokens:
            parsed[key] = max_output_tokens
            return json.dumps(parsed, ensure_ascii=False).encode("utf-8"), parsed, v
    return body, parsed, None


def _estimate(profile, body: bytes, parsed: Optional[dict], generation: bool = True,
              max_output_tokens: Optional[int] = None) -> tuple[int, int, Optional[str], float, bool]:
    """Conservative pre-dispatch estimate: (input_tokens, output_tokens, model, usd, price_known).
    The body has already been clamped, so the requested output is the real ceiling."""
    cap = max_output_tokens or profile.max_output_tokens
    model = parsed.get("model") if isinstance(parsed, dict) and isinstance(parsed.get("model"), str) else None
    if not generation:
        return 1, 0, model, 0.0, True
    input_tokens = math.ceil(len(body) / 3) if body else 1
    requested = None
    if isinstance(parsed, dict):
        for key in _OUTPUT_KEYS:
            v = parsed.get(key)
            if isinstance(v, int) and v > 0:
                requested = v
                break
    output_tokens = min(requested or cap, cap)
    price, known = profile.price_for(model)
    return input_tokens, output_tokens, model, price.cost(input_tokens, output_tokens), known


def _usage_tokens(service_type: str, usage: dict, price, fallback: tuple[int, int]) -> tuple[int, float, bool]:
    """(tokens, usd, found) from a provider usage object."""
    if not usage:
        return fallback[0] + fallback[1], price.cost(*fallback), False
    if service_type == "anthropic":
        inp = int(usage.get("input_tokens") or 0) + int(usage.get("cache_creation_input_tokens") or 0) \
            + int(usage.get("cache_read_input_tokens") or 0)
        out = int(usage.get("output_tokens") or 0)
    else:
        inp = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        out = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
    if inp == 0 and out == 0 and "total_tokens" not in usage:
        return fallback[0] + fallback[1], price.cost(*fallback), False
    usd = usage.get("cost")  # OpenRouter reports actual cost
    if isinstance(usd, (int, float)):
        return inp + out, float(usd), True
    return inp + out, price.cost(inp, out), True


class Gateway:
    def __init__(self, registry: Registry, vault: KeychainVault, worker_cmd: Optional[list[str]] = None,
                 upstream_override: Optional[dict[str, str]] = None):
        self.registry = registry
        self.vault = vault
        self.worker_cmd = worker_cmd or [sys.executable, "-m", "agent_keychain.gateway.worker"]
        # test-only: map service_type -> origin (a fake local HTTPS upstream)
        self.upstream_override = upstream_override or {}
        self.active = 0
        self.last_activity = time.time()

    # --- app ---------------------------------------------------------------

    def app(self, max_body: int = 4 * 1024 * 1024) -> web.Application:
        application = web.Application(client_max_size=max_body)
        application.router.add_route("*", "/{tail:.*}", self.handle)
        return application

    def _matcher(self) -> SecretMatcher:
        self.vault.reload()
        return SecretMatcher(self.vault.secret_fingerprints(), is_surrogate=self.registry.is_registered_surrogate)

    # --- request -----------------------------------------------------------

    async def handle(self, request: web.Request) -> web.StreamResponse:
        request_id = _secrets.token_hex(8)
        self.active += 1
        self.last_activity = time.time()
        binding: Optional[Binding] = None
        try:
            binding = self._authenticate(request)
            return await self._proxy(request, binding, request_id)
        except GatewayError as exc:
            # no binding yet (bad surrogate): shape the error after the header style the tool used
            service = binding.service_type if binding else ("anthropic" if request.headers.get("x-api-key") else "openai")
            if binding:
                audit_log.record(binding.credential, urlsplit(binding.origin).hostname or "", request.method,
                                 audit_log.BLOCKED, f"gateway {exc.audit_reason} ({binding.handle})", status=exc.status)
            log.warning("gateway blocked %s %s: %s", request.method, request.path, exc.code)
            return web.json_response(provider_error_body(service, exc.code, exc.message), status=exc.status,
                                     headers={ERR_HEADER: exc.code, REQ_HEADER: request_id})
        finally:
            self.active -= 1
            self.last_activity = time.time()

    def _authenticate(self, request: web.Request) -> Binding:
        host = (request.headers.get("Host") or "").rsplit(":", 1)[0]
        if host not in LOOPBACK_HOSTS:
            raise GatewayError(403, "akc_bad_host", "gateway only serves loopback clients")
        presented = None
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            presented = auth[7:].strip()
        elif request.headers.get("x-api-key"):
            presented = request.headers["x-api-key"].strip()
        if not presented:
            raise GatewayError(401, "akc_no_surrogate", "no surrogate key presented")
        binding = self.registry.lookup(presented)
        if binding is None:
            raise GatewayError(401, "akc_unknown_surrogate",
                               "unknown or revoked surrogate key; run `agent-keychain keys`")
        return binding

    async def _proxy(self, request: web.Request, binding: Binding, request_id: str) -> web.StreamResponse:
        profile = binding.profile
        path = request.path
        if not profile.path_allowed(path):
            raise GatewayError(403, "akc_unsupported_endpoint",
                               f"endpoint {path} is not supported through the gateway for {profile.service_type}")
        try:
            body = await request.read()
        except web.HTTPRequestEntityTooLarge:
            raise GatewayError(413, "akc_body_too_large", f"request body exceeds {profile.max_body_bytes} bytes")
        if len(body) > profile.max_body_bytes:
            raise GatewayError(413, "akc_body_too_large", f"request body exceeds {profile.max_body_bytes} bytes")

        parsed = None
        if body and "json" in (request.headers.get("Content-Type") or "").lower():
            try:
                parsed = json.loads(body.decode("utf-8"))
            except ValueError:
                raise GatewayError(400, "akc_bad_json", "request body is not valid JSON")

        # The surrogate selects a credential; every policy that credential
        # carries in the vault applies exactly as it does on the MCP path. A
        # surrogate must never widen what the credential may do. Reload first:
        # the CLI may have narrowed the entry while the daemon was running.
        self.vault.reload()
        entry = self.vault.get(binding.credential)
        bound_host = urlsplit(binding.origin).hostname or ""
        if entry is None or not host_allowed(bound_host, entry.allowed_domains):
            raise GatewayError(403, "akc_origin_not_allowed",
                               f"credential '{binding.credential}' is not allowed to be used against {bound_host}",
                               "origin not in allowed domains")
        if getattr(entry, "disabled", False):
            raise GatewayError(403, "akc_credential_disabled",
                               f"credential '{binding.credential}' is disabled; a human must switch it back on "
                               f"in the Agent Keychain app", "credential disabled")
        from agent_keychain.helper.approval import approval_mode_for
        if approval_mode_for(entry) == "per-request":
            raise GatewayError(403, "akc_per_request_approval",
                               f"credential '{binding.credential}' requires approval of each request, which "
                               f"surrogate-key traffic cannot provide; use window mode for this credential or call "
                               f"through the MCP tool", "per-request approval not available via gateway")
        if is_blocked_pending_approval(entry, time.time()):
            raise GatewayError(403, "akc_awaiting_approval",
                               f"credential '{binding.credential}' requires human approval; "
                               f"a human must run: agent-keychain grant {binding.credential} --for 5m",
                               "awaiting approval")
        if entry.require_approval and not audit_log.is_writable():
            raise GatewayError(403, "akc_unauditable",
                               "the audit log is not writable and this credential requires an audit trail",
                               "audit log not writable")
        if not method_allowed(request.method, entry.allowed_methods):
            raise GatewayError(403, "akc_method_not_in_scope",
                               f"credential '{binding.credential}' may not use {request.method}", "method not in scope")
        if not path_allowed(path, entry.allowed_paths):
            raise GatewayError(403, "akc_path_not_in_scope",
                               f"credential '{binding.credential}' may not access {path}", "path not in scope")
        if entry.rate_limit_per_min:
            # gateway requests are already represented by registry rows; count
            # only the MCP/exec sends from the audit log on top of them
            recent = (audit_log.count_sent(binding.credential, 60, exclude_reason_prefix="gateway")
                      + self.registry.recent_requests_credential(binding.credential, 60))
            if recent >= entry.rate_limit_per_min:
                raise GatewayError(403, "akc_rate_limited",
                                   f"credential '{binding.credential}' exceeded its configured "
                                   f"{entry.rate_limit_per_min} requests/min", "rate limit exceeded")

        matcher = self._matcher()
        self._outbound_guard(matcher, request, body, binding)

        limits = limits_for(profile, entry)   # profile defaults, overridden by `agent-keychain budget`
        generation = _is_generation(request.method, path)
        body, parsed = self._inject_usage_options(profile.service_type, body, parsed)
        body, parsed, over = _clamp_output(limits.max_output_tokens, body, parsed)
        if over is not None:
            self._alert(binding, "output-clamped", f"clamp:{binding.credential}",
                        f"{binding.credential}: a request asked for {over:,} output tokens; clamped to "
                        f"{limits.max_output_tokens:,} (raise with: agent-keychain budget {binding.credential} --max-output N).")

        in_tok, out_tok, model, usd, price_known = _estimate(profile, body, parsed, generation, limits.max_output_tokens)
        try:
            reservation = self.registry.reserve(binding, in_tok + out_tok, usd, model, request_id, limits=limits)
        except BudgetExceeded as exc:
            self._alert(binding, "budget100", f"budget100:{binding.credential}:{exc.dimension}:{_day()}",
                        f"{binding.credential}: {exc.dimension} limit reached ({exc.used:g}/{exc.limit:g}). "
                        f"Requests through surrogate {binding.handle} are refused until the window resets.")
            raise GatewayError(403, "akc_budget_exceeded",
                               f"{exc.dimension} limit reached for this credential; see `agent-keychain alerts` "
                               f"(raise it with: agent-keychain budget {binding.credential} --daily-usd N)")
        job = {
            "credential": binding.credential,
            "origin": self.upstream_override.get(binding.service_type, binding.origin),
            "method": request.method,
            "path": request.path_qs,
            "headers": [[k.lower(), v] for k, v in request.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS],
            "body_b64": base64.b64encode(body).decode("ascii") if body else "",
            "auth_header": profile.auth_header,
            "auth_scheme": profile.auth_scheme,
        }
        if body:
            job["headers"] = [[k, v] for k, v in job["headers"] if k != "content-length"]
        # The custodian checks policy against what is ACTUALLY sent (the job
        # origin), never a different URL; in window mode it needs the proof.
        job["policy_url"] = job["origin"].rstrip("/") + request.path_qs
        if entry.split_custodian:
            from agent_keychain.helper.approval import ApprovalStore
            job["approval"] = ApprovalStore(self.registry._conn).latest_window_approval(binding.credential)

        origin_host = urlsplit(job["origin"]).hostname or ""

        response: Optional[web.StreamResponse] = None
        sse: Optional[SSERedactor] = None
        buffered = bytearray()
        kinds: list[str] = []
        usage: dict = {}
        status = None
        dispatched = False   # the provider may have processed (and billed) the request
        ended = False        # worker sent its explicit end frame
        settled = False      # reservation closed and audited
        tail = b""
        proc = None
        try:
            self.registry.mark_used(binding.id)
            if model and not price_known:
                self._alert(binding, "unknown-model", f"model:{binding.credential}:{model}",
                            f"{binding.credential}: model '{model}' has no price entry; charged at the conservative rate.")
            proc = await asyncio.create_subprocess_exec(
                *self.worker_cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, env=_worker_env())
            proc.stdin.write(json.dumps(job).encode("utf-8"))
            await proc.stdin.drain()
            proc.stdin.close()
            async for frame in _frames(proc.stdout):
                t = frame.get("t")
                if t == "headers":
                    dispatched = True
                    status = frame["status"]
                    headers = {k: v for k, v in frame["headers"]}
                    ctype = next((v for k, v in frame["headers"] if k.lower() == "content-type"), "").lower()
                    if "text/event-stream" in ctype:
                        sse = SSERedactor(matcher)
                        response = web.StreamResponse(status=status, headers=_response_headers(headers, request_id, matcher))
                        await response.prepare(request)
                    else:
                        response_headers = _response_headers(headers, request_id, matcher)
                elif t == "body":
                    data = base64.b64decode(frame["b64"])
                    if sse is not None:
                        await response.write(sse.feed(data))
                    else:
                        buffered.extend(data)
                        if len(buffered) > MAX_BUFFERED_RESPONSE:
                            raise GatewayError(502, "akc_response_too_large", "upstream response too large")
                elif t == "end":
                    ended = True
                    break
                elif t == "error":
                    stage = frame.get("stage")
                    if stage == "redirect":
                        dispatched = True
                        raise GatewayError(502, "akc_upstream_redirect",
                                           "upstream tried to redirect; the gateway never follows redirects", "redirect blocked")
                    if stage == "vault":
                        raise GatewayError(502, "akc_credential_unavailable", "credential unavailable in the vault")
                    if stage == "upstream":
                        # connected and sent; a timeout/reset before headers may
                        # still have been processed and billed -> keep the reservation
                        dispatched = True
                    raise GatewayError(502, "akc_upstream_error", frame.get("message", "upstream error"))
            if not ended:
                # EOF without an end/error frame: the worker died mid-exchange.
                # The request may have reached the provider, so keep the
                # reservation and never pass a truncated body off as complete.
                dispatched = True
                raise GatewayError(502, "akc_upstream_error", "worker exchange aborted")

            if status is None:
                raise GatewayError(502, "akc_upstream_error", "no response from upstream")

            # The exchange is complete: account for it NOW, before any further
            # await on the client. A client that disconnects after the last
            # byte (and aiohttp cancelling the handler for it) must not leave
            # the reservation open or the audit event unwritten.
            if sse is not None:
                tail = sse.flush()
                kinds = sse.kinds
                usage = sse.usage
            else:
                text = bytes(buffered).decode("utf-8", errors="replace")
                text, kinds = matcher.redact(text)
                try:
                    obj = json.loads(text)
                    obj, more = redact_json_values(obj, matcher)   # escapes can hide a secret
                    if more:
                        kinds = kinds + more
                        text = json.dumps(obj, ensure_ascii=False)
                    if isinstance(obj, dict) and isinstance(obj.get("usage"), dict):
                        usage = obj["usage"]
                except ValueError:
                    pass
                payload = text.encode("utf-8")
                response_headers.pop("Content-Length", None)
                response = web.Response(status=status, body=payload, headers=response_headers)
            self._finalize(binding, profile, reservation, model, usage, (in_tok, out_tok), generation,
                           kinds, origin_host, request.method, status)
            settled = True
        except BaseException as exc:
            if settled:
                raise
            # Every exit after reserve() must close the reservation: retained if
            # the request may have reached the provider, released if it cannot
            # have. This covers worker spawn failures, broken pipes, bad frames
            # and client cancellation, not only our own GatewayErrors.
            if dispatched:
                self.registry.retain(reservation)
            else:
                self.registry.release(reservation)
            if response is not None:  # headers already sent: end the stream with a provider-compatible error
                try:
                    await response.write(_sse_error(binding.service_type, "stream aborted by Agent Keychain"))
                    await response.write_eof()
                except Exception:
                    pass
                audit_log.record(binding.credential, origin_host, request.method, audit_log.ALLOWED,
                                 f"gateway stream aborted ({binding.handle})", status=status, success=False)
                if isinstance(exc, (GatewayError, asyncio.CancelledError)):
                    return response
            if isinstance(exc, (GatewayError, asyncio.CancelledError)):
                raise
            log.warning("gateway worker relay failed: %s", type(exc).__name__)
            raise GatewayError(502, "akc_upstream_error", "gateway could not complete the upstream request")
        finally:
            if proc is not None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5)
                except asyncio.TimeoutError:
                    proc.kill()
                transport = getattr(proc, "_transport", None)
                if transport is not None:
                    transport.close()   # release the pipes now, not at loop teardown

        # Deliver. Accounting is done; a client that has gone away only loses
        # bytes it will never read.
        if sse is not None:
            try:
                await response.write(tail)
                await response.write_eof()
            except (ConnectionError, asyncio.CancelledError, RuntimeError):
                pass
        return response

    def _finalize(self, binding: Binding, profile, reservation: int, model, usage: dict,
                  estimate: tuple[int, int], generation: bool, kinds: list[str],
                  origin_host: str, method: str, status: Optional[int]) -> None:
        """Settle the reservation from provider usage and write the audit event."""
        price, _ = profile.price_for(model)
        tokens, spent, found = _usage_tokens(profile.service_type, usage, price, estimate)
        if found:
            self.registry.settle(reservation, tokens, spent)
        elif not generation:
            self.registry.settle(reservation, 0, 0.0)   # model listing etc.: nothing was generated
        else:
            self.registry.retain(reservation)
        self._budget_alerts(binding)
        reason = f"gateway ok ({binding.handle})" + (f"; redacted {', '.join(sorted(set(kinds)))}" if kinds else "")
        audit_log.record(binding.credential, origin_host, method, audit_log.ALLOWED, reason,
                         status=status, success=200 <= (status or 0) < 400)

    # --- guards and helpers --------------------------------------------------

    def _outbound_guard(self, matcher: SecretMatcher, request: web.Request, body: bytes, binding: Binding) -> None:
        """Never let a registered secret (any of them) or key-shaped material in
        URL/headers leave through the gateway; key shapes inside a prompt body
        are legitimate often enough that they only warn."""
        strict = request.path_qs + "\n" + "\n".join(
            f"{k}: {v}" for k, v in request.headers.items()
            if k.lower() not in ("authorization", "x-api-key"))
        _, kinds = matcher.redact(strict)
        if kinds:
            raise GatewayError(403, "akc_secret_in_request",
                               "credential material in the URL or headers; refusing to forward",
                               f"secret in request ({', '.join(sorted(set(kinds)))})")
        if body:
            text = body.decode("utf-8", errors="replace")
            _, kinds = matcher.redact(text)
            try:  # JSON escapes can hide a secret from the raw scan
                _, decoded_kinds = redact_json_values(json.loads(text), matcher)
                kinds = kinds + decoded_kinds
            except ValueError:
                pass
            exact = [k for k in kinds if k == "registered secret"]
            if exact:
                raise GatewayError(403, "akc_secret_in_request",
                                   "a registered secret appears in the request body; refusing to forward",
                                   "secret in request (registered secret)")
            if kinds:
                audit_log.record(binding.credential, urlsplit(binding.origin).hostname or "", request.method,
                                 audit_log.ALLOWED, f"gateway warning: key-shaped text in body ({', '.join(sorted(set(kinds)))})")

    @staticmethod
    def _inject_usage_options(service_type: str, body: bytes, parsed):
        """Ask the provider to report usage on streams so accounting can settle."""
        if not isinstance(parsed, dict) or not parsed.get("stream"):
            return body, parsed
        changed = False
        if service_type == "openai":
            opts = parsed.get("stream_options")
            if not isinstance(opts, dict):
                opts = {}
            if not opts.get("include_usage"):
                opts["include_usage"] = True
                parsed["stream_options"] = opts
                changed = True
        elif service_type == "openrouter":
            usage = parsed.get("usage")
            if not (isinstance(usage, dict) and usage.get("include")):
                parsed["usage"] = {"include": True}
                changed = True
        if changed:
            body = json.dumps(parsed, ensure_ascii=False).encode("utf-8")
        return body, parsed

    def _budget_alerts(self, binding: Binding) -> None:
        lim = limits_for(binding.profile, self.vault.get(binding.credential))
        tokens, usd = self.registry.daily_totals(binding.credential)
        day = _day()
        if tokens >= 0.8 * lim.daily_tokens:
            self._alert(binding, "budget80", f"budget80:{binding.credential}:tokens:{day}",
                        f"{binding.credential}: {tokens:,} of {lim.daily_tokens:,} daily tokens used (80%+).")
        if usd >= 0.8 * lim.daily_usd:
            self._alert(binding, "budget80", f"budget80:{binding.credential}:usd:{day}",
                        f"{binding.credential}: estimated ${usd:.2f} of ${lim.daily_usd:.2f} daily spend (80%+).")

    def _alert(self, binding: Binding, kind: str, key: str, message: str) -> None:
        if self.registry.alert_once(kind, key, message):
            log.warning("ALERT %s: %s", kind, message)
            try:
                from agent_keychain.gateway.notify import notify
                notify("Agent Keychain", message)
            except Exception:
                pass


def _day() -> str:
    from agent_keychain.gateway.registry import utc_day
    return utc_day()


def _worker_env() -> dict:
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "PYTHONPATH")
    env = {k: v for k, v in os.environ.items() if k in keep or k.startswith("AGENT_KEYCHAIN_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _response_headers(upstream: dict, request_id: str, matcher: Optional[SecretMatcher] = None) -> dict:
    """Forward an allowlist of provider headers; a header whose value carries a
    registered secret or key shape is dropped entirely (body DLP never sees
    headers, so they get the same check here)."""
    out = {}
    for k, v in upstream.items():
        lk = k.lower()
        if not lk.startswith(FORWARD_RESPONSE_PREFIXES):
            continue
        if matcher is not None:
            red, kinds = matcher.redact(v)
            if kinds or red != v:
                continue
        out[k] = v
    out[REQ_HEADER] = request_id
    return out


def _sse_error(service_type: str, message: str) -> bytes:
    if service_type == "anthropic":
        payload = {"type": "error", "error": {"type": "api_error", "message": f"Agent Keychain: {message}"}}
        return b"event: error\ndata: " + json.dumps(payload).encode() + b"\n\n"
    payload = {"error": {"message": f"Agent Keychain: {message}", "type": "server_error", "code": "akc_stream_aborted"}}
    return b"data: " + json.dumps(payload).encode() + b"\n\ndata: [DONE]\n\n"


async def _frames(stream: asyncio.StreamReader):
    while True:
        head = await stream.readexactly(4) if not stream.at_eof() else b""
        if len(head) < 4:
            return
        (n,) = struct.unpack(">I", head)
        if n > 16 * 1024 * 1024:
            raise GatewayError(502, "akc_upstream_error", "oversized worker frame")
        data = await stream.readexactly(n)
        yield json.loads(data.decode("utf-8"))


# --- serving -------------------------------------------------------------------

async def serve(gateway: Gateway, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
                sock=None, idle_exit: Optional[float] = None) -> None:
    """Run the listener. With ``sock`` (socket activation) the inherited socket
    is used; with ``idle_exit`` the daemon exits after that many idle seconds
    once no request is active (launchd/systemd restart it on the next connect)."""
    runner = web.AppRunner(gateway.app())
    await runner.setup()
    if sock is not None:
        site = web.SockSite(runner, sock)
    else:
        site = web.TCPSite(runner, host, port, reuse_address=True)
    await site.start()
    try:
        while True:
            await asyncio.sleep(1)
            if idle_exit is not None and gateway.active == 0 and time.time() - gateway.last_activity > idle_exit:
                break
    finally:
        await runner.cleanup()
