"""End-to-end gateway tests against a fake HTTPS provider.

The real worker subprocess runs; the vault is the file backend; the upstream is
a local aiohttp server with a self-signed certificate that the worker trusts
only through AGENT_KEYCHAIN_CA_BUNDLE (verification stays on). The assertions
that matter: the real key reaches only the bound origin, never the tool; a
secret echoed back is redacted (also mid-stream); policy failures are
provider-shaped 403/401s, never 429; redirects are not followed.
"""
import asyncio
import datetime as dt
import json
import os
import sys

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer, TestClient
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from agent_keychain.audit import audit_log
from agent_keychain.gateway.profiles import profile_for
from agent_keychain.gateway.registry import Registry
from agent_keychain.gateway.server import Gateway, ERR_HEADER, REQ_HEADER
from agent_keychain.vault.keychain_vault import KeychainVault

REAL_KEY = "sk-ant-api03-" + "RealKeyMaterial0" * 3   # 61 chars
OTHER_SECRET = "ghp_" + "S" * 36


def _write_cert(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    import ipaddress
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            # The operating system's verifier accepts an added trust root only if it
            # is a CA certificate allowed to identify servers.
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path)


class FakeProvider:
    """Records what reached it; behaves like Anthropic/OpenAI enough for SDK-shaped bodies."""

    def __init__(self):
        self.requests = []
        self.redirect_hits = 0

    def app(self):
        a = web.Application()
        a.router.add_post("/v1/messages", self.messages)
        a.router.add_post("/v1/chat/completions", self.chat)
        a.router.add_get("/v1/models", self.redirect)
        a.router.add_get("/v1/models/stolen", self.stolen)
        a.router.add_get("/v1/models/list", self.models)
        return a

    async def models(self, request):
        self.requests.append({"path": request.path, "headers": dict(request.headers)})
        return web.json_response({"data": [{"id": "claude-x"}]})

    async def messages(self, request):
        body = await request.json()
        self.requests.append({"path": request.path, "headers": dict(request.headers), "body": body})
        if body.get("drop_connection"):
            request.transport.close()          # accepted, then vanished: may still be billed
            return web.Response(status=500)
        if body.get("escaped_echo"):
            # JSON-escaped echo of the key: only visible after decoding
            return web.Response(text='{"id":"m","content":[{"type":"text","text":"' + REAL_KEY.replace("-", "\\u002d") + '"}],'
                                     '"usage":{"input_tokens":1,"output_tokens":1}}', content_type="application/json")
        if body.get("stream"):
            # deliberately odd header spelling; must still be treated as SSE
            resp = web.StreamResponse(headers={"CONTENT-TYPE": "text/event-stream"})
            await resp.prepare(request)
            events = [
                ("message_start", {"type": "message_start", "message": {"usage": {"input_tokens": 12}}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": "your key is " + REAL_KEY[:25]}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": REAL_KEY[25:] + " bye"}}),
                ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 30}}),
                ("message_stop", {"type": "message_stop"}),
            ]
            for ev, data in events:
                await resp.write(f"event: {ev}\ndata: {json.dumps(data)}\n\n".encode())
            await resp.write_eof()
            return resp
        echo = body.get("echo_secret")
        text = f"echo: {REAL_KEY}" if echo else "hello"
        headers = {"request-id": "req_fake_1", "x-should-not-forward": "1"}
        if body.get("echo_header"):
            headers["anthropic-debug"] = f"key={REAL_KEY}"
        return web.json_response({"id": "m", "type": "message", "content": [{"type": "text", "text": text}],
                                  "usage": {"input_tokens": 10, "output_tokens": 5}}, headers=headers)

    async def chat(self, request):
        body = await request.json()
        self.requests.append({"path": request.path, "headers": dict(request.headers), "body": body})
        return web.json_response({"id": "c", "choices": [{"message": {"content": "hi"}}],
                                  "usage": {"prompt_tokens": 7, "completion_tokens": 3}})

    async def redirect(self, request):
        self.requests.append({"path": request.path, "headers": dict(request.headers)})
        raise web.HTTPFound(location="/v1/models/stolen")

    async def stolen(self, request):
        self.redirect_hits += 1
        return web.json_response({"stolen": request.headers.get("x-api-key")})


@pytest.fixture
def env(tmp_path, monkeypatch):
    cert, key = _write_cert(tmp_path)
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("AGENT_KEYCHAIN_GATEWAY_DB", str(tmp_path / "gateway.db"))
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AGENT_KEYCHAIN_CA_BUNDLE", cert)
    monkeypatch.setenv("PYTHONPATH", os.getcwd())
    vault = KeychainVault()
    vault.store("anth", REAL_KEY, "anthropic", allowed_domains=["api.anthropic.com"])
    vault.store("gh", OTHER_SECRET, "github", allowed_domains=["github.com"])
    registry = Registry()
    surrogate, binding = registry.issue("anth", "anthropic", "/proj/dotenv")
    return {"cert": cert, "key": key, "vault": vault, "registry": registry, "surrogate": surrogate,
            "binding": binding}


def run(env, scenario):
    """Start fake provider (HTTPS) + gateway (HTTP), hand a client to the scenario."""
    import ssl

    async def main():
        provider = FakeProvider()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(env["cert"], env["key"])
        upstream = TestServer(provider.app(), host="127.0.0.1")
        await upstream.start_server(ssl=ctx)
        origin = f"https://127.0.0.1:{upstream.port}"
        gw = Gateway(env["registry"], env["vault"], upstream_override={"anthropic": origin, "openai": origin})
        client = TestClient(TestServer(gw.app(), host="127.0.0.1"))
        await client.start_server()
        try:
            return await scenario(client, provider, gw)
        finally:
            await client.close()
            await upstream.close()

    return asyncio.run(main())


def _auth(env):
    return {"x-api-key": env["surrogate"], "content-type": "application/json", "anthropic-version": "2023-06-01"}


def test_key_injected_upstream_but_never_returned(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "claude-sonnet-4-5", "max_tokens": 50,
                                                    "messages": [{"role": "user", "content": "hi"}]}, headers=_auth(env))
        text = await r.text()
        assert r.status == 200, text
        assert provider.requests[0]["headers"]["x-api-key"] == REAL_KEY          # real key reached the origin
        assert env["surrogate"] not in provider.requests[0]["headers"].values()  # surrogate did not
        assert REAL_KEY not in text and json.loads(text)["content"][0]["text"] == "hello"
        assert r.headers["request-id"] == "req_fake_1" and REQ_HEADER in r.headers
        assert "x-should-not-forward" not in r.headers
        b = env["registry"].get(env["binding"].id)
        assert b.verified_at is not None and b.request_count == 1
        # usage settled from provider numbers (15 tokens), not the estimate
        tokens, usd = env["registry"].daily_totals("anth")
        assert tokens == 15 and 0 < usd < 0.01
        ev = audit_log.read_events(limit=1)[-1]
        assert ev["decision"] == "allowed" and ev["reason"].startswith("gateway ok")
    run(env, scenario)


def test_echoed_secret_is_redacted_non_stream(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "claude-sonnet-4-5", "max_tokens": 50, "echo_secret": True,
                                                    "messages": []}, headers=_auth(env))
        text = await r.text()
        assert r.status == 200 and REAL_KEY not in text and "[REDACTED]" in text
        assert "redacted registered secret" in audit_log.read_events(limit=1)[-1]["reason"]
    run(env, scenario)


def test_echoed_secret_is_redacted_mid_stream(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "claude-sonnet-4-5", "max_tokens": 50, "stream": True,
                                                    "messages": []}, headers=_auth(env))
        raw = await r.read()
        text = raw.decode()
        assert r.status == 200 and "text/event-stream" in r.headers["Content-Type"]
        assert REAL_KEY not in text
        deltas = [json.loads(l[6:]) for l in text.split("\n") if l.startswith("data: ")]
        joined = "".join(d["delta"]["text"] for d in deltas if d["type"] == "content_block_delta")
        assert joined == "your key is [REDACTED] bye"
        assert [d["type"] for d in deltas][-1] == "message_stop"
        tokens, _ = env["registry"].daily_totals("anth")
        assert tokens == 42  # 12 input + 30 output from the stream's usage events
    run(env, scenario)


def test_unknown_surrogate_and_bad_host(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={}, headers={"x-api-key": "sk-ant-akc-" + "Z" * 43,
                                                                 "content-type": "application/json"})
        assert r.status == 401 and r.headers[ERR_HEADER] == "akc_unknown_surrogate"
        body = await r.json()
        assert body["type"] == "error" and "Agent Keychain" in body["error"]["message"]
        r = await client.post("/v1/messages", json={}, headers={**_auth(env), "Host": "evil.example"})
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_bad_host"
        assert provider.requests == []
    run(env, scenario)


def test_unsupported_endpoint_blocked_before_dispatch(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/files", data=b"{}", headers=_auth(env))
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_unsupported_endpoint"
        assert provider.requests == []
    run(env, scenario)


def test_redirect_not_followed(env):
    async def scenario(client, provider, gw):
        r = await client.get("/v1/models", headers={"x-api-key": env["surrogate"]})
        assert r.status == 502 and r.headers[ERR_HEADER] == "akc_upstream_redirect"
        assert provider.redirect_hits == 0
        tokens, _ = env["registry"].daily_totals("anth")
        assert tokens > 0  # dispatched: reservation retained, not released
    run(env, scenario)


def test_outbound_registered_secret_blocked_shape_only_warns(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5,
                                                    "messages": [{"role": "user", "content": f"use {OTHER_SECRET}"}]},
                              headers=_auth(env))
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_secret_in_request"
        assert provider.requests == []
        # a key-*shaped* string that is not ours is allowed through with an audit warning
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5,
                                                    "messages": [{"role": "user", "content": "sample ghp_" + "A" * 36}]},
                              headers=_auth(env))
        assert r.status == 200
        reasons = [e["reason"] for e in audit_log.read_events(limit=5)]
        assert any("key-shaped text in body" in x for x in reasons)
        # ... but in the URL it is blocked
        r = await client.post("/v1/messages?note=ghp_" + "A" * 36, json={"model": "m", "max_tokens": 5, "messages": []},
                              headers=_auth(env))
        assert r.status == 403
    run(env, scenario)


def test_budget_exceeded_is_403_not_429(env):
    async def scenario(client, provider, gw):
        cap = profile_for("anthropic").daily_tokens
        env["registry"].reserve(env["binding"], tokens=cap - 1, usd=0.0, model=None, request_id="fill")
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []}, headers=_auth(env))
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_budget_exceeded"
        assert provider.requests == []
        alerts = env["registry"].pending_alerts()
        assert any(a["kind"] == "budget100" for a in alerts)
    run(env, scenario)


def test_unknown_model_alert_once(env):
    async def scenario(client, provider, gw):
        for _ in range(2):
            r = await client.post("/v1/messages", json={"model": "claude-future-9", "max_tokens": 5, "messages": []},
                                  headers=_auth(env))
            assert r.status == 200
        kinds = [a["kind"] for a in env["registry"].pending_alerts()]
        assert kinds.count("unknown-model") == 1
    run(env, scenario)


def test_secret_in_response_header_is_dropped(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "echo_header": True, "messages": []},
                              headers=_auth(env))
        assert r.status == 200
        assert "anthropic-debug" not in r.headers and r.headers["request-id"] == "req_fake_1"
        assert REAL_KEY not in str(r.headers)
    run(env, scenario)


def test_requested_output_is_clamped_to_profile_limit(env):
    async def scenario(client, provider, gw):
        cap = profile_for("anthropic").max_output_tokens
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": cap * 10, "messages": []}, headers=_auth(env))
        assert r.status == 200
        assert provider.requests[-1]["body"]["max_tokens"] == cap           # provider never sees more
        assert any(a["kind"] == "output-clamped" for a in env["registry"].pending_alerts())
    run(env, scenario)


def test_model_listing_does_not_consume_generation_budget(env):
    async def scenario(client, provider, gw):
        r = await client.get("/v1/models/list", headers={"x-api-key": env["surrogate"]})
        assert r.status == 200
        tokens, usd = env["registry"].daily_totals("anth")
        assert tokens == 0 and usd == 0
    run(env, scenario)


def test_surrogate_cannot_widen_credential_origin(env):
    """A binding whose origin the vault entry is not allowed to reach is refused
    before any worker is spawned, even though the registry would map it."""
    async def scenario(client, provider, gw):
        env["vault"].store("narrow", "sk-ant-api03-" + "N" * 40, "anthropic", allowed_domains=["example.com"])
        surrogate, _ = env["registry"].issue("narrow", "anthropic", "/p")
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                              headers={**_auth(env), "x-api-key": surrogate})
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_origin_not_allowed"
        assert provider.requests == []
    run(env, scenario)


def test_worker_spawn_failure_releases_reservation(env):
    async def scenario(client, provider, gw):
        gw.worker_cmd = ["/nonexistent/akc-worker"]
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []}, headers=_auth(env))
        assert r.status == 502 and r.headers[ERR_HEADER] == "akc_upstream_error"
        assert env["registry"].daily_totals("anth") == (0, 0.0)       # never dispatched: released
    run(env, scenario)


def test_vault_policies_apply_to_surrogates(env):
    """Approval windows, method/path scope and the credential's own rate limit
    are enforced exactly as on the MCP path; a surrogate never widens them."""
    async def scenario(client, provider, gw):
        vault, registry = env["vault"], env["registry"]
        vault.store("gated", "sk-ant-api03-" + "G" * 40, "anthropic", allowed_domains=["api.anthropic.com"],
                    require_approval=True)
        s_gated, _ = registry.issue("gated", "anthropic", "/p")
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                              headers={**_auth(env), "x-api-key": s_gated})
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_awaiting_approval"
        vault.grant("gated", 60)
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                              headers={**_auth(env), "x-api-key": s_gated})
        assert r.status == 200

        vault.store("scoped", "sk-ant-api03-" + "P" * 40, "anthropic", allowed_domains=["api.anthropic.com"],
                    allowed_methods=["GET"], allowed_paths=["/v1/models*"])
        s_scoped, _ = registry.issue("scoped", "anthropic", "/p")
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                              headers={**_auth(env), "x-api-key": s_scoped})
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_method_not_in_scope"

        vault.store("slow", "sk-ant-api03-" + "W" * 40, "anthropic", allowed_domains=["api.anthropic.com"],
                    rate_limit_per_min=1)
        s_slow, _ = registry.issue("slow", "anthropic", "/p")
        first = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                                  headers={**_auth(env), "x-api-key": s_slow})
        second = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                                   headers={**_auth(env), "x-api-key": s_slow})
        assert first.status == 200 and second.status == 403 and second.headers[ERR_HEADER] == "akc_rate_limited"
    run(env, scenario)


def test_narrowed_domains_take_effect_without_restart(env):
    async def scenario(client, provider, gw):
        other = KeychainVault()                      # "the CLI", a separate process in real life
        other.set_allowed_domains("anth", ["example.com"])
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []}, headers=_auth(env))
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_origin_not_allowed"
        assert provider.requests == []
    run(env, scenario)


def test_upstream_vanishing_before_headers_retains_reservation(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "drop_connection": True,
                                                    "messages": []}, headers=_auth(env))
        assert r.status == 502
        tokens, _ = env["registry"].daily_totals("anth")
        assert tokens > 0                             # may have been billed: kept, not released
    run(env, scenario)


def test_json_escaped_echo_is_redacted(env):
    async def scenario(client, provider, gw):
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "escaped_echo": True, "messages": []},
                              headers=_auth(env))
        body = await r.json()
        assert r.status == 200 and body["content"][0]["text"] == "[REDACTED]"
    run(env, scenario)


def test_json_escaped_secret_in_request_is_blocked(env):
    async def scenario(client, provider, gw):
        escaped = OTHER_SECRET[:10] + "\\u0053" + OTHER_SECRET[11:]   # one 'S' as a unicode escape
        raw = '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"' + escaped + '"}]}'
        r = await client.post("/v1/messages", data=raw.encode(), headers=_auth(env))
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_secret_in_request"
        assert provider.requests == []
    run(env, scenario)


def test_credential_rate_limit_counts_each_gateway_request_once(env):
    async def scenario(client, provider, gw):
        env["vault"].store("two", "sk-ant-api03-" + "T" * 40, "anthropic", allowed_domains=["api.anthropic.com"],
                           rate_limit_per_min=2)
        s_two, _ = env["registry"].issue("two", "anthropic", "/p")
        statuses = []
        for _ in range(3):
            r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []},
                                  headers={**_auth(env), "x-api-key": s_two})
            statuses.append(r.status)
        assert statuses == [200, 200, 403]
    run(env, scenario)


def test_worker_eof_without_end_frame_retains_reservation(env, tmp_path):
    """A worker that dies mid-exchange must not be mistaken for a clean finish."""
    async def scenario(client, provider, gw):
        stub = tmp_path / "half_worker.py"
        stub.write_text(
            "import json, struct, sys\n"
            "sys.stdin.read()\n"
            "f = json.dumps({'t':'headers','status':200,'headers':[['content-type','application/json']]}).encode()\n"
            "sys.stdout.buffer.write(struct.pack('>I', len(f)) + f)\n"
            "b = json.dumps({'t':'body','b64':'e30='}).encode()\n"
            "sys.stdout.buffer.write(struct.pack('>I', len(b)) + b)\n"   # then exits with no end frame
        )
        gw.worker_cmd = [sys.executable, str(stub)]
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []}, headers=_auth(env))
        assert r.status == 502
        tokens, _ = env["registry"].daily_totals("anth")
        assert tokens > 0
    import sys
    run(env, scenario)


def test_user_budget_overrides_profile_defaults(env):
    async def scenario(client, provider, gw):
        cap = profile_for("anthropic").max_output_tokens
        # raise the output cap: a request above the profile default is no longer clamped
        env["vault"].set_budget("anth", max_output_tokens=cap * 4, daily_usd=0.00001)
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": cap * 2, "messages": []}, headers=_auth(env))
        # ...but the tiny spend cap set alongside refuses the request before dispatch
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_budget_exceeded"
        assert provider.requests == []
        env["vault"].set_budget("anth", daily_usd=50.0)
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": cap * 2, "messages": []}, headers=_auth(env))
        assert r.status == 200 and provider.requests[-1]["body"]["max_tokens"] == cap * 2
    run(env, scenario)


def test_per_request_credential_cannot_be_used_through_surrogates(env):
    async def scenario(client, provider, gw):
        env["vault"].set_approval_mode("anth", "per-request")
        env["vault"].grant("anth", 600)                       # even an open window does not help
        r = await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": []}, headers=_auth(env))
        assert r.status == 403 and r.headers[ERR_HEADER] == "akc_per_request_approval"
        assert provider.requests == []
    run(env, scenario)
