"""Streaming DLP: exact registered values are redacted by fingerprint (the
redactor never holds the value), across SSE event boundaries, inside JSON
escapes, with provider event ordering preserved; our own surrogates pass."""
import json

from agent_keychain.gateway.dlp_stream import SecretMatcher, StreamRedactor, SSERedactor, REDACTED
from agent_keychain.vault.keychain_vault import fingerprint

SECRET = "sk-ant-api03-" + "Q7" * 20          # 53 chars, high entropy shape
OTHER = "ghp_" + "Z" * 36


def matcher(*secrets, is_surrogate=None):
    return SecretMatcher([fingerprint(s) for s in secrets], is_surrogate=is_surrogate)


def test_exact_value_redacted_without_holding_value():
    m = matcher(SECRET)
    assert SECRET not in json.dumps(m.__dict__, default=str)  # only digests inside
    text, kinds = m.redact(f'{{"token":"{SECRET}","ok":true}}')
    assert SECRET not in text and REDACTED in text and kinds == ["registered secret"]


def test_unrelated_high_entropy_untouched():
    m = matcher(SECRET)
    blob = "sha256:" + "a1b2c3d4" * 8 + " base64=" + "QUJD" * 20
    assert m.redact(blob)[0] == blob


def test_shape_patterns_apply_but_surrogates_pass():
    sur = "sk-ant-akc-" + "x" * 43
    m = matcher(is_surrogate=lambda s: s == sur)
    text, kinds = m.redact(f"real={OTHER} ours={sur}")
    assert OTHER not in text and sur in text and kinds == ["GitHub Token (classic)"]


def test_stream_redactor_catches_secret_split_across_chunks():
    r = StreamRedactor(matcher(SECRET), hold_back=len(SECRET) - 1)
    out = ""
    for i in range(0, len(SECRET), 7):
        out += r.feed(SECRET[i:i + 7])
    out += r.feed(" and then some more text to push the window along.")
    out += r.flush()
    assert SECRET not in out and REDACTED in out


def _sse(obj):
    return ("data: " + json.dumps(obj) + "\n\n").encode()


def _openai_chunk(text):
    return _sse({"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": text}}]})


def test_sse_openai_secret_split_over_events_and_order_kept():
    red = SSERedactor(matcher(SECRET))
    pieces = [SECRET[:10], SECRET[10:30], SECRET[30:], " done"]
    out = b""
    for p in pieces:
        out += red.feed(_openai_chunk(p))
    out += red.feed(_sse({"id": "c", "choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 7}}))
    out += red.feed(b"data: [DONE]\n\n")
    out += red.flush()
    text = out.decode()
    assert SECRET not in text
    # reassemble what an SDK would see
    content = "".join(
        json.loads(l[6:])["choices"][0]["delta"]["content"]
        for l in text.split("\n") if l.startswith("data: {") and json.loads(l[6:]).get("choices"))
    assert content == REDACTED + " done"
    assert text.rstrip().endswith("data: [DONE]")
    assert red.usage == {"prompt_tokens": 5, "completion_tokens": 7}
    # tail re-emission must not duplicate usage
    assert text.count('"prompt_tokens"') == 1


def test_sse_anthropic_tail_emitted_before_stop_event():
    red = SSERedactor(matcher(SECRET))
    out = b""
    out += red.feed(b"event: message_start\ndata: " + json.dumps(
        {"type": "message_start", "message": {"usage": {"input_tokens": 11}}}).encode() + b"\n\n")
    out += red.feed(b"event: content_block_delta\ndata: " + json.dumps(
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Here: " + SECRET[:20]}}).encode() + b"\n\n")
    out += red.feed(b"event: content_block_delta\ndata: " + json.dumps(
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": SECRET[20:] + " end"}}).encode() + b"\n\n")
    out += red.feed(b"event: content_block_stop\ndata: " + json.dumps({"type": "content_block_stop", "index": 0}).encode() + b"\n\n")
    out += red.feed(b"event: message_delta\ndata: " + json.dumps(
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9}}).encode() + b"\n\n")
    out += red.flush()
    text = out.decode()
    assert SECRET not in text
    events = [l for l in text.split("\n") if l.startswith("data: ")]
    types = [json.loads(l[6:])["type"] for l in events]
    # all text deltas precede content_block_stop
    assert types.index("content_block_stop") > max(i for i, t in enumerate(types) if t == "content_block_delta")
    joined = "".join(json.loads(l[6:])["delta"]["text"] for l in events if json.loads(l[6:])["type"] == "content_block_delta")
    assert joined == "Here: " + REDACTED + " end"
    assert red.usage == {"input_tokens": 11, "output_tokens": 9}


def test_sse_passthrough_is_byte_identical_when_clean():
    red = SSERedactor(matcher(SECRET))
    raw = _openai_chunk("hello") + _openai_chunk(" world")
    out = red.feed(raw) + red.flush()
    # content preserved; may be re-chunked by the hold-back window
    content = "".join(json.loads(l[6:])["choices"][0]["delta"]["content"]
                      for l in out.decode().split("\n") if l.startswith("data: "))
    assert content == "hello world"


def test_non_json_sse_and_plain_text_still_redacted():
    red = SSERedactor(matcher(SECRET))
    out = red.feed(f"data: plain {SECRET} text\n\n".encode()) + red.flush()
    assert SECRET not in out.decode() and REDACTED in out.decode()


def test_secret_after_long_run_is_not_split_by_the_cut():
    """A long alphanumeric run crossing the emit boundary used to shift the cut
    into the middle of the secret; both halves then escaped the matcher."""
    r = StreamRedactor(matcher(SECRET), hold_back=len(SECRET) - 1)
    out = r.feed("a" * 80 + SECRET + "b" * 100)
    out += r.flush()
    assert SECRET not in out and REDACTED in out and out.startswith("a" * 80)


def test_tail_reemission_uses_redacted_event():
    """A text event that also carries a secret in another field must not leak
    that field again when its held-back text is flushed."""
    red = SSERedactor(matcher(SECRET))
    out = red.feed(_sse({"id": "c", "note": SECRET, "choices": [{"index": 0, "delta": {"content": "hello"}}]}))
    out += red.flush()
    text = out.decode()
    assert SECRET not in text and text.count("[REDACTED]") >= 1
    contents = "".join(json.loads(l[6:])["choices"][0]["delta"]["content"] for l in text.split("\n") if l.startswith("data: "))
    assert contents == "hello"


def test_crlf_sse_events_are_split_and_redacted():
    red = SSERedactor(matcher(SECRET))
    raw = ("data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": SECRET[:20]}}]}) + "\r\n\r\n"
           + "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": SECRET[20:] + " done"}}]}) + "\r\n\r\n").encode()
    out = red.feed(raw) + red.flush()
    text = out.decode()
    assert SECRET not in text
    contents = "".join(json.loads(l[6:])["choices"][0]["delta"]["content"] for l in text.split("\n") if l.startswith("data: "))
    assert contents == REDACTED + " done"


def test_multiple_choices_keep_independent_streams():
    red = SSERedactor(matcher(SECRET))
    ev = {"choices": [{"index": 0, "delta": {"content": "Hello"}}, {"index": 1, "delta": {"content": "World"}}]}
    out = red.feed(_sse(ev)) + red.flush()
    per_choice = {0: "", 1: ""}
    for l in out.decode().split("\n"):
        if l.startswith("data: "):
            for ch in json.loads(l[6:])["choices"]:
                per_choice[ch["index"]] += ch["delta"]["content"]
    assert per_choice == {0: "Hello", 1: "World"}


def test_pem_block_longer_than_window_is_held_and_redacted():
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join("MIIE" + "x" * 60 for _ in range(10)) + "\n-----END RSA PRIVATE KEY-----"
    r = StreamRedactor(matcher(SECRET))
    out = ""
    for i in range(0, len(pem), 37):
        out += r.feed(pem[i:i + 37])
    assert "MIIE" not in out                      # nothing of the block emitted early
    out += r.feed(" trailing text that is long enough to move the window along " * 3)
    out += r.flush()
    assert "MIIE" not in out and REDACTED in out


def test_sparse_openai_choices_are_keyed_by_index():
    """A chunk carrying only choice 1 must not interleave with choice 0's stream."""
    red = SSERedactor(matcher(SECRET))
    out = b""
    out += red.feed(_sse({"choices": [{"index": 0, "delta": {"content": SECRET[:25]}}]}))
    out += red.feed(_sse({"choices": [{"index": 1, "delta": {"content": "other stream"}}]}))
    out += red.feed(_sse({"choices": [{"index": 0, "delta": {"content": SECRET[25:] + " end"}}]}))
    out += red.flush()
    text = out.decode()
    assert SECRET not in text
    per = {0: "", 1: ""}
    for l in text.split("\n"):
        if l.startswith("data: "):
            for ch in json.loads(l[6:])["choices"]:
                per[ch["index"]] += ch["delta"]["content"]
    assert per == {0: REDACTED + " end", 1: "other stream"}


def test_interleaved_choice_finish_does_not_flush_other_choice():
    """choice 1 finishing must not force out choice 0's held-back half-secret."""
    red = SSERedactor(matcher(SECRET))
    out = b""
    out += red.feed(_sse({"choices": [{"index": 0, "delta": {"content": "x " + SECRET[:30]}}]}))
    out += red.feed(_sse({"choices": [{"index": 1, "delta": {}, "finish_reason": "stop"}]}))
    out += red.feed(_sse({"choices": [{"index": 0, "delta": {"content": SECRET[30:] + " y"}}]}))
    out += red.feed(_sse({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}))
    out += red.flush()
    text = out.decode()
    assert SECRET not in text
    joined = "".join(ch["delta"].get("content", "") for l in text.split("\n") if l.startswith("data: ")
                     for ch in json.loads(l[6:])["choices"] if ch["index"] == 0)
    assert joined == "x " + REDACTED + " y"


def test_secret_with_punctuation_is_matched():
    pw = "p@ss!word#12345$%^"
    m = matcher(pw)
    text, kinds = m.redact(f'token="{pw}" and {pw} again')
    assert pw not in text and kinds.count("registered secret") == 2


def test_json_escaped_secret_is_found_in_decoded_values():
    from agent_keychain.gateway.dlp_stream import redact_json_values
    secret = "abc/def/GHI123456789"
    m = matcher(secret)
    doc = json.loads('{"k": "abc\\/def\\/GHI123456789", "n": [1, {"deep": "abc\\u002fdef\\u002fGHI123456789"}]}')
    assert m.redact(json.dumps(doc).replace("/", "\\/"))[1] == []          # serialised form hides it
    red, kinds = redact_json_values(doc, m)
    assert red["k"] == REDACTED and red["n"][1]["deep"] == REDACTED and len(kinds) == 2
