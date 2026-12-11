"""Official SDK smoke tests through the gateway (skipped when the SDKs are not
installed). The SDK is configured exactly as a rewritten dotenv would configure
a tool: surrogate key + loopback base URL. The provider is the same fake HTTPS
upstream as in test_gateway_server; the real key must reach it and the SDK must
get well-formed, redacted responses, streaming included."""
import asyncio
import json
import os

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

openai = pytest.importorskip("openai")
anthropic = pytest.importorskip("anthropic")

from agent_keychain.gateway.registry import Registry
from agent_keychain.gateway.server import Gateway
from agent_keychain.vault.keychain_vault import KeychainVault
from tests.test_gateway_server import _write_cert, REAL_KEY

OPENAI_REAL = "sk-" + "Z9y8" * 12


class SdkProvider:
    def __init__(self):
        self.seen = []

    def app(self):
        a = web.Application()
        a.router.add_post("/v1/messages", self.messages)
        a.router.add_post("/v1/chat/completions", self.chat)
        return a

    async def messages(self, request):
        body = await request.json()
        self.seen.append(("anthropic", request.headers.get("x-api-key")))
        if body.get("stream"):
            resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
            await resp.prepare(request)
            msg = {"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"], "content": [],
                   "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 9, "output_tokens": 1}}
            events = [
                ("message_start", {"type": "message_start", "message": msg}),
                ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "The key is " + REAL_KEY[:30]}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": REAL_KEY[30:] + "."}}),
                ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 20}}),
                ("message_stop", {"type": "message_stop"}),
            ]
            for ev, data in events:
                await resp.write(f"event: {ev}\ndata: {json.dumps(data)}\n\n".encode())
            await resp.write_eof()
            return resp
        return web.json_response({"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                                  "content": [{"type": "text", "text": "echo " + REAL_KEY}],
                                  "stop_reason": "end_turn", "stop_sequence": None,
                                  "usage": {"input_tokens": 9, "output_tokens": 4}})

    async def chat(self, request):
        body = await request.json()
        self.seen.append(("openai", request.headers.get("Authorization")))
        if body.get("stream"):
            assert body.get("stream_options", {}).get("include_usage") is True  # injected by the gateway
            resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
            await resp.prepare(request)
            def chunk(delta, finish=None):
                return {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": body["model"],
                        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            for c in (chunk({"role": "assistant", "content": ""}), chunk({"content": "token " + OPENAI_REAL[:20]}),
                      chunk({"content": OPENAI_REAL[20:] + " end"}), chunk({}, "stop")):
                await resp.write(b"data: " + json.dumps(c).encode() + b"\n\n")
            await resp.write(b"data: " + json.dumps({"id": "c1", "object": "chat.completion.chunk", "created": 1,
                                                      "model": body["model"], "choices": [],
                                                      "usage": {"prompt_tokens": 3, "completion_tokens": 8, "total_tokens": 11}}).encode() + b"\n\n")
            await resp.write(b"data: [DONE]\n\n")
            await resp.write_eof()
            return resp
        return web.json_response({"id": "c1", "object": "chat.completion", "created": 1, "model": body["model"],
                                  "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                                  "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}})


@pytest.fixture
def stack(tmp_path, monkeypatch):
    cert, key = _write_cert(tmp_path)
    monkeypatch.setenv("AGENT_KEYCHAIN_BACKEND", "file")
    monkeypatch.setenv("AGENT_KEYCHAIN_STORE", str(tmp_path / "store.json"))
    monkeypatch.setenv("AGENT_KEYCHAIN_GATEWAY_DB", str(tmp_path / "gateway.db"))
    monkeypatch.setenv("AGENT_KEYCHAIN_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AGENT_KEYCHAIN_CA_BUNDLE", cert)
    monkeypatch.setenv("PYTHONPATH", os.getcwd())
    vault = KeychainVault()
    vault.store("anth", REAL_KEY, "anthropic", allowed_domains=["api.anthropic.com"])
    vault.store("oai", OPENAI_REAL, "openai", allowed_domains=["api.openai.com"])
    registry = Registry()
    s_anth, _ = registry.issue("anth", "anthropic", "/proj")
    s_oai, _ = registry.issue("oai", "openai", "/proj")
    return {"cert": cert, "key": key, "vault": vault, "registry": registry, "s_anth": s_anth, "s_oai": s_oai}


def run(stack, scenario):
    """Both servers live in one event loop; the SDK calls run in a worker thread."""
    import ssl

    async def main():
        provider = SdkProvider()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(stack["cert"], stack["key"])
        upstream = TestServer(provider.app(), host="127.0.0.1")
        await upstream.start_server(ssl=ctx)
        origin = f"https://127.0.0.1:{upstream.port}"
        gw = Gateway(stack["registry"], stack["vault"], upstream_override={"anthropic": origin, "openai": origin})
        gateway = TestServer(gw.app(), host="127.0.0.1")
        await gateway.start_server()
        try:
            return await asyncio.to_thread(scenario, f"http://127.0.0.1:{gateway.port}", provider)
        finally:
            await gateway.close()
            await upstream.close()

    return asyncio.run(main())


def test_anthropic_sdk_non_stream_and_stream(stack):
    def scenario(base, provider):
        client = anthropic.Anthropic(api_key=stack["s_anth"], base_url=base, max_retries=0)
        msg = client.messages.create(model="claude-test-1", max_tokens=50,
                                     messages=[{"role": "user", "content": "hi"}])
        assert msg.content[0].text == "echo [REDACTED]"
        assert provider.seen[-1] == ("anthropic", REAL_KEY)

        text = ""
        with client.messages.stream(model="claude-test-1", max_tokens=50,
                                    messages=[{"role": "user", "content": "hi"}]) as stream:
            for t in stream.text_stream:
                text += t
            final = stream.get_final_message()
        assert text == "The key is [REDACTED]."
        assert REAL_KEY not in text and final.usage.output_tokens == 20
        client.close()
        return True

    assert run(stack, scenario)


def test_openai_sdk_non_stream_and_stream(stack):
    def scenario(base, provider):
        client = openai.OpenAI(api_key=stack["s_oai"], base_url=base + "/v1", max_retries=0)
        r = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "hi"}])
        assert r.choices[0].message.content == "hi"
        assert provider.seen[-1] == ("openai", "Bearer " + OPENAI_REAL)

        text = ""
        usage = None
        for chunk in client.chat.completions.create(model="gpt-4o-mini", stream=True,
                                                    messages=[{"role": "user", "content": "hi"}]):
            if chunk.choices and chunk.choices[0].delta.content:
                text += chunk.choices[0].delta.content
            if chunk.usage:
                usage = chunk.usage
        assert text == "token [REDACTED] end"
        assert usage and usage.total_tokens == 11
        client.close()
        return True

    assert run(stack, scenario)


def test_sdk_sees_provider_shaped_policy_error(stack):
    def scenario(base, provider):
        client = anthropic.Anthropic(api_key="sk-ant-akc-" + "N" * 43, base_url=base, max_retries=0)
        with pytest.raises(anthropic.AuthenticationError) as exc:
            client.messages.create(model="m", max_tokens=5, messages=[{"role": "user", "content": "hi"}])
        assert "Agent Keychain" in str(exc.value)
        oai = openai.OpenAI(api_key=stack["s_oai"], base_url=base + "/v1", max_retries=0)
        with pytest.raises(openai.PermissionDeniedError) as exc:
            oai.files.list()   # unsupported endpoint -> 403, not retried
        assert "Agent Keychain" in str(exc.value)
        client.close()
        oai.close()
        return True

    assert run(stack, scenario)
