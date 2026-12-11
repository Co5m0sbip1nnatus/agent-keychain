"""
Streaming response DLP for the gateway.

Two layers, applied to the text the provider streams back:

1. **Exact registered values, without holding them.** The vault keeps a
   SHA-256 and byte length per secret. The daemon slides a window of each
   registered length over candidate runs (secrets never contain whitespace or
   quotes) and compares SHA-256 of the window. A match is redacted. The daemon
   never learns a secret it did not already know.
2. **Known key shapes** (provider prefixes) from the credential guard, minus
   strings the registry confirms are our own surrogates.

Streaming makes the hard part the boundaries: a key may be split across SSE
events, and inside JSON it is escaped. ``StreamRedactor`` therefore works on
a *logical text stream* (the concatenation of one field's deltas) and holds
back the last ``hold`` characters -- at least the longest secret minus one --
so output flows a few tokens behind rather than waiting for the whole stream.

Why holding back ``max_len - 1`` characters is enough: a secret that
straddles the emit boundary starts before it and is at most ``max_len`` long,
so it ends inside the held-back tail -- i.e. it is *complete* in the buffer
and the matcher sees it whole before anything is emitted. A secret that is
still incomplete must therefore start inside the tail and stays unemitted.
The one exception is a multi-line PEM block, which can exceed the window;
those are held from ``-----BEGIN`` until ``-----END`` (bounded).
"""

import copy
import hashlib
import json
import re
from typing import Callable, Iterable, Optional

from agent_keychain.guard.credential_guard import CREDENTIAL_PATTERNS

REDACTED = "[REDACTED]"

# A candidate run is any stretch of printable, non-whitespace text that is not
# a quote or backtick: secrets (API keys, but also passwords with punctuation)
# contain anything except whitespace and the delimiters that would end them in
# a config file, so those are the only safe boundaries.
_RUN_RE = re.compile(r"[^\s\"'`]+")

# Anything surrogate-shaped, including one with characters glued on; each
# candidate is confirmed by the registry and anything unconfirmed is redacted.
_SURROGATE_LOOSE_RE = re.compile(r"sk-(?:ant-)?akc-[A-Za-z0-9_-]{43,}")
_PEM_BEGIN = "-----BEGIN"
# The closing line must be complete ("-----END ... KEY-----"), otherwise the
# block pattern cannot match yet and emitting would split it.
_PEM_END_RE = re.compile(r"-----END[^\n]*?-----")
PEM_HOLD_CAP = 16 * 1024

# Shapes that are safe to redact in LLM output with high confidence. The
# generic "Bearer ..." and JWT patterns are left out here: a model explaining
# OAuth would trip them constantly and the exact-value layer already covers
# anything that is actually ours.
_LOW_FP_PATTERN_NAMES = {
    "AWS Access Key", "GitHub Token (classic)", "GitHub Token (fine-grained)", "GitLab Token",
    "NPM Token", "OpenAI API Key", "Anthropic API Key", "Stripe Secret Key",
    "Slack Bot Token", "Slack User Token", "SendGrid API Key", "Private Key Block",
}
# Longest single-line shape above (SendGrid ~70, fine-grained PAT 93) -> the
# hold-back must be at least this so a shape straddling the cut is complete.
MIN_HOLD = 120


# Work bound for exact matching: windows hashed per redact() call. A single
# unbroken multi-megabyte blob times out the hook before it can answer, so
# past the budget the remaining oversized runs are redacted wholesale (fail
# closed) instead of being passed through unscanned.
MAX_WINDOWS = 1_500_000
OVERSIZED = "[REDACTED: unscannable blob]"


class SecretMatcher:
    """Fingerprints are (sha256, length) or (sha256, length, mode); mode "run"
    (default) matches inside whitespace/quote-free runs, mode "any" matches
    windows anywhere on a line (values with spaces or quotes), mode
    "multiline" matches windows over the whole text (values containing
    newlines)."""

    def __init__(self, fingerprints: Iterable[tuple],
                 is_surrogate: Optional[Callable[[str], bool]] = None,
                 shape_patterns: bool = True):
        self._by_len: dict[int, set[str]] = {}
        self._any_by_len: dict[int, set[str]] = {}
        self._multi_by_len: dict[int, set[str]] = {}
        for fp in fingerprints:
            sha, length = fp[0], fp[1]
            mode = fp[2] if len(fp) > 2 and fp[2] else "run"
            if sha and length and length >= 8:
                target = {"any": self._any_by_len, "multiline": self._multi_by_len}.get(mode, self._by_len)
                target.setdefault(int(length), set()).add(sha.lower())
        self._lengths = sorted(self._by_len)
        self._any_lengths = sorted(self._any_by_len)
        self._multi_lengths = sorted(self._multi_by_len)
        all_lengths = self._lengths + self._any_lengths + self._multi_lengths
        self.max_len = max(all_lengths) if all_lengths else 0
        self._is_surrogate = is_surrogate or (lambda s: False)
        self._patterns = [(n, p) for n, p in CREDENTIAL_PATTERNS if n in _LOW_FP_PATTERN_NAMES] if shape_patterns else []

    def redact(self, text: str) -> tuple[str, list[str]]:
        """Redact exact registered values and known shapes. Returns (text, kinds)."""
        kinds: list[str] = []
        budget = [MAX_WINDOWS]
        # Confirmed surrogates are masked first: a provider-shape regex would
        # otherwise match a *prefix* of one (e.g. up to its first '_') and the
        # per-match surrogate check could not recognise the fragment.
        masked: dict[str, str] = {}
        verdicts: dict[str, bool] = {}

        def _mask(m):
            cand = m.group(0)
            if cand not in verdicts:
                verdicts[cand] = self._is_surrogate(cand)
            if verdicts[cand]:
                token = f"\x00AKC{len(masked)}\x00"
                masked[token] = cand
                return token
            # surrogate-shaped but not ours (spoofed or extended): a secret
            kinds.append("unconfirmed surrogate")
            return REDACTED

        # One left-to-right pass by match position: an extended candidate is
        # judged whole, never partially masked through its issued prefix.
        text = _SURROGATE_LOOSE_RE.sub(_mask, text)
        if self._lengths:
            text = self._redact_exact(text, kinds, budget)
        if self._any_lengths:
            text = self._redact_any(text, kinds, budget)
        if self._multi_lengths and text:
            text = self._redact_window(text, self._multi_lengths, self._multi_by_len, kinds, budget)
        for name, pattern in self._patterns:
            def _sub(m, _name=name):
                kinds.append(_name)
                return REDACTED
            text = pattern.sub(_sub, text)
        for token, cand in masked.items():
            text = text.replace(token, cand)
        return text, kinds

    def _redact_exact(self, text: str, kinds: list[str], budget: list[int]) -> str:
        out = []
        last = 0
        for run in _RUN_RE.finditer(text):
            s, e = run.span()
            segment = text[s:e]
            replaced = self._redact_window(segment, self._lengths, self._by_len, kinds, budget)
            if replaced is not segment:
                out.append(text[last:s]); out.append(replaced); last = e
        if not out:
            return text
        out.append(text[last:])
        return "".join(out)

    def _redact_any(self, text: str, kinds: list[str], budget: list[int]) -> str:
        """Whole-text windows (secrets with spaces/quotes), line by line so a
        value never spans a newline the vault would not have stored."""
        if not text:
            return text
        lines = text.split("\n")
        changed = False
        for i, line in enumerate(lines):
            if len(line) < min(self._any_lengths):
                continue
            replaced = self._redact_window(line, self._any_lengths, self._any_by_len, kinds, budget)
            if replaced is not line:
                lines[i] = replaced
                changed = True
        return "\n".join(lines) if changed else text

    @staticmethod
    def _redact_window(segment: str, lengths: list[int], table: dict[int, set[str]],
                       kinds: list[str], budget: list[int]) -> str:
        data = segment.encode("utf-8")
        n = len(data)
        work = sum(max(0, n - length + 1) for length in lengths if length <= n)
        if work == 0:
            return segment
        if work > budget[0]:
            kinds.append("unscannable blob")
            return OVERSIZED
        budget[0] -= work
        hits: list[tuple[int, int]] = []
        for length in lengths:
            if length > n:
                break
            shas = table[length]
            for i in range(0, n - length + 1):
                if hashlib.sha256(data[i:i + length]).hexdigest() in shas:
                    hits.append((i, i + length))
        if not hits:
            return segment
        hits.sort()
        pieces = []
        pos = 0
        for s, e in hits:
            if s < pos:
                continue
            pieces.append(data[pos:s].decode("utf-8", errors="replace"))
            pieces.append(REDACTED)
            kinds.append("registered secret")
            pos = e
        pieces.append(data[pos:].decode("utf-8", errors="replace"))
        return "".join(pieces)


def redact_json_values(obj, matcher: "SecretMatcher") -> tuple[object, list[str]]:
    """Redact string values anywhere inside a decoded JSON document.

    Scanning the *serialised* form is not enough: JSON may escape bytes of a
    secret (``\\/``, ``\\uXXXX``), so the fingerprint only matches the decoded
    value. Returns (new_obj, kinds).
    """
    kinds: list[str] = []

    def walk(node):
        if isinstance(node, str):
            red, k = matcher.redact(node)
            kinds.extend(k)
            return red
        if isinstance(node, list):
            return [walk(x) for x in node]
        if isinstance(node, dict):
            return {key: walk(value) for key, value in node.items()}
        return node

    return walk(obj), kinds


class StreamRedactor:
    """Redact one logical text stream across chunk boundaries."""

    def __init__(self, matcher: SecretMatcher, hold_back: Optional[int] = None):
        self.matcher = matcher
        self.hold = hold_back if hold_back is not None else max(matcher.max_len, MIN_HOLD) - 1
        self._pending = ""
        self.kinds: list[str] = []

    def feed(self, text: str) -> str:
        self._pending += text
        # An open PEM block may be far longer than the window: hold it whole
        # (bounded) so the multi-line shape can be matched once it closes.
        begin = self._pending.rfind(_PEM_BEGIN)
        if begin >= 0 and not _PEM_END_RE.search(self._pending, begin) and len(self._pending) - begin < PEM_HOLD_CAP:
            return ""
        if len(self._pending) <= self.hold:
            return ""
        redacted, kinds = self.matcher.redact(self._pending)
        self.kinds.extend(kinds)
        cut = len(redacted) - self.hold
        head, self._pending = redacted[:cut], redacted[cut:]
        return head

    def flush(self) -> str:
        text, self._pending = self._pending, ""
        text, kinds = self.matcher.redact(text)
        self.kinds.extend(kinds)
        return text


# --- SSE ---------------------------------------------------------------------

def split_sse_events(buf: bytes) -> tuple[list[bytes], bytes]:
    """Split a buffer (CRLF already normalised to LF) into complete SSE events
    and the incomplete remainder."""
    events = []
    while True:
        idx = buf.find(b"\n\n")
        if idx < 0:
            break
        events.append(buf[:idx + 2])
        buf = buf[idx + 2:]
    return events, buf


def _text_fields(obj: dict) -> list[tuple[tuple, tuple]]:
    """(write_path, stream_key) for each text-bearing field in a provider event.

    The write path addresses the field inside *this* event; the stream key
    identifies the logical stream across events using the provider's own
    indexes (OpenAI ``choices[].index`` / ``tool_calls[].index``, Anthropic
    content-block ``index``, Responses ``output_index``/``content_index``),
    because array position in a sparse chunk is not the stream identity.
    """
    fields: list[tuple[tuple, tuple]] = []
    # OpenAI chat completions chunks (possibly several choices / tool calls)
    for ci, choice in enumerate(obj.get("choices") or []):
        if not isinstance(choice, dict):
            continue
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            continue
        cidx = choice.get("index", ci)
        if isinstance(delta.get("content"), str):
            fields.append((("choices", ci, "delta", "content"), ("choice", cidx, "content")))
        for ti, call in enumerate(delta.get("tool_calls") or []):
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                tidx = call.get("index", ti)
                fields.append((("choices", ci, "delta", "tool_calls", ti, "function", "arguments"),
                               ("choice", cidx, "tool", tidx)))
    # OpenAI Responses API
    if isinstance(obj.get("delta"), str) and str(obj.get("type", "")).startswith("response."):
        fields.append((("delta",), ("response", obj.get("type"), obj.get("output_index"), obj.get("content_index"))))
    # Anthropic messages
    delta = obj.get("delta")
    if isinstance(delta, dict):
        for key in ("text", "partial_json"):
            if isinstance(delta.get(key), str):
                fields.append((("delta", key), ("block", obj.get("index"), key)))
                break
    return fields


def _streams_ended_by(obj: dict) -> Optional[list]:
    """Which logical streams a non-text event terminates: a list of stream-key
    prefixes, ``["*"]`` for all, or None when the event ends nothing (e.g. a
    ping, a content_block_start for another block) and held text must stay
    held so interleaved streams are not flushed early."""
    t = str(obj.get("type", ""))
    # Anthropic
    if t == "content_block_stop":
        return [("block", obj.get("index"))]
    if t in ("message_delta", "message_stop", "error"):
        return ["*"]
    # OpenAI chat: choices with finish_reason end those choices; a usage-only
    # chunk (no choices) ends everything
    if "choices" in obj:
        choices = obj.get("choices") or []
        if not choices:
            return ["*"]
        ended = [("choice", c.get("index", i)) for i, c in enumerate(choices)
                 if isinstance(c, dict) and c.get("finish_reason")]
        return ended or None
    # OpenAI Responses API
    if t.startswith("response.") and (t.endswith(".done") or t in ("response.completed", "response.failed",
                                                                  "response.incomplete")):
        return ["*"]
    return None


def _get(obj, path):
    for step in path:
        obj = obj[step]
    return obj


def _set(obj, path, value) -> None:
    for step in path[:-1]:
        obj = obj[step]
    obj[path[-1]] = value


def _clear_usage(obj: dict) -> None:
    """A re-emitted tail event must not double-count usage."""
    if "usage" in obj:
        obj["usage"] = None
    msg = obj.get("message")
    if isinstance(msg, dict) and "usage" in msg:
        msg["usage"] = None


class SSERedactor:
    """Redact provider SSE streams event by event, spanning text deltas.

    Each text-bearing field (per choice / tool call / content block) gets its
    own StreamRedactor so a secret split over several deltas is caught and
    independent streams never bleed into each other. Text that is still held
    back when a non-text event arrives (content_block_stop, a usage-only
    chunk, [DONE]) or at end of stream is emitted first, as one more delta
    shaped like the last event for that field -- built from the *redacted*
    event, with usage cleared -- so provider event ordering stays valid and
    nothing is double-counted. Also records provider usage for accounting.
    """

    def __init__(self, matcher: SecretMatcher):
        self.matcher = matcher
        self._buf = b""
        self._streams: dict[tuple, StreamRedactor] = {}
        self._templates: dict[tuple, tuple[list[str], list[int], dict, tuple]] = {}
        self.usage: dict = {}
        self.kinds: list[str] = []

    # -- public --

    def feed(self, chunk: bytes) -> bytes:
        data = chunk
        if self._buf.endswith(b"\r") and data.startswith(b"\n"):
            self._buf = self._buf[:-1] + b"\n"
            data = data[1:]
        data = data.replace(b"\r\n", b"\n")
        self._buf += data
        events, self._buf = split_sse_events(self._buf)
        return b"".join(self._process(ev) for ev in events)

    def flush(self) -> bytes:
        out = b""
        if self._buf.strip():
            out += self._process(self._buf + b"\n\n")
        self._buf = b""
        out += self._flush_text()
        return out

    # -- internals --

    def _process(self, raw: bytes) -> bytes:
        lines = raw.decode("utf-8", errors="replace").split("\n")
        data_idx = [i for i, l in enumerate(lines) if l.startswith("data:")]
        if not data_idx:
            return raw
        payload = "\n".join(lines[i][5:].lstrip() for i in data_idx)
        if payload.strip() in ("", "[DONE]"):
            return self._flush_text() + raw
        try:
            obj = json.loads(payload)
        except ValueError:
            red, kinds = self.matcher.redact(payload)
            self.kinds.extend(kinds)
            return self._flush_text() + (raw if red == payload else self._rebuild(lines, data_idx, red))
        if not isinstance(obj, dict):
            return self._flush_text() + raw

        self._collect_usage(obj)
        fields = _text_fields(obj)
        paths = [wp for wp, _ in fields]
        if not fields:
            # A non-text event: the streams it terminates must flush their
            # held-back text first so the provider's ordering stays valid.
            # Streams it does not end stay held (interleaved choices/blocks).
            prefix = self._flush_text(_streams_ended_by(obj))
            red_obj, kinds = redact_json_values(obj, self.matcher)
            if kinds:
                self.kinds.extend(kinds)
                return prefix + self._rebuild(lines, data_idx, json.dumps(red_obj, ensure_ascii=False, separators=(",", ":")))
            return prefix + raw

        # 1. stream each text field through the redactor of its logical stream
        for path, key in fields:
            stream = self._streams.get(key)
            if stream is None:
                stream = self._streams[key] = StreamRedactor(self.matcher)
            _set(obj, path, stream.feed(_get(obj, path)))
        # 2. redact everything else in the event in place (no spanning), on the
        #    decoded values, with the text fields blanked so they are not
        #    scanned twice
        probe = copy.deepcopy(obj)
        for path in paths:
            _set(probe, path, "")
        red_obj, kinds = redact_json_values(probe, self.matcher)
        if kinds:
            self.kinds.extend(kinds)
            for path in paths:
                _set(red_obj, path, _get(obj, path))
            obj = red_obj
        # 3. remember a *redacted* template per stream for tail re-emission
        template = copy.deepcopy(obj)
        for path in paths:
            _set(template, path, "")
        _clear_usage(template)
        for path, key in fields:
            self._templates[key] = (lines, data_idx, template, path)
        return self._rebuild(lines, data_idx, json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    def _flush_text(self, which: Optional[list] = ["*"]) -> bytes:
        """Emit text still held in the selected streams (all by default), each
        as a delta shaped like the last event that carried that field."""
        if which is None:
            return b""
        out = b""
        for key, stream in list(self._streams.items()):
            if "*" not in which and not any(key[:len(prefix)] == tuple(prefix) for prefix in which):
                continue
            tail = stream.flush()
            self.kinds.extend(stream.kinds)
            stream.kinds = []
            if not tail:
                continue
            template = self._templates.get(key)
            if template is None:
                continue
            lines, data_idx, tobj, path = template
            event = copy.deepcopy(tobj)
            _set(event, path, tail)
            out += self._rebuild(lines, data_idx, json.dumps(event, ensure_ascii=False, separators=(",", ":")))
        return out

    @staticmethod
    def _rebuild(lines: list[str], data_idx: list[int], payload: str) -> bytes:
        first = data_idx[0]
        kept = [l for i, l in enumerate(lines) if i not in data_idx]
        kept.insert(first, "data: " + payload)
        return "\n".join(kept).encode("utf-8")

    def _collect_usage(self, obj: dict) -> None:
        usage = obj.get("usage")
        if isinstance(usage, dict):
            self.usage.update(usage)
        # Anthropic: message_start carries input usage, message_delta cumulative output
        msg = obj.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
            self.usage.update(msg["usage"])
