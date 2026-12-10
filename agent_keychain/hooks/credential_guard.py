#!/usr/bin/env python3
"""
Credential Guard hook for Claude Code (PreToolUse + PostToolUse).

Two jobs, one process:

**Before a tool runs** (PreToolUse) — refuse what would put a secret in front
of the agent, before it happens:
  1. path blocklist: any command that references a known credential path
     (cloud CLI credential files, SSH private keys, npm/docker/kube configs,
     dotenv files, our own file-backend vault) is blocked whatever the verb;
  2. vault read-outs, credential-emitting commands (`gh auth token`, …) and
     environment-variable hunting are blocked — their output IS a secret;
  3. content scan: files a reading verb names (or the Read tool opens) are
     scanned for credential shapes; gateway surrogates are confirmed against
     the registry (the marker alone is spoofable) and masked before scanning;
  4. self-protection: edits to this guard, its registration or `uninstall`
     are a human decision.

**After a tool runs** (PostToolUse) — whatever a tool returned is scanned
*before the model sees it*, and anything secret is replaced in place via
``hookSpecificOutput.updatedToolOutput``. This closes the gap the pre-check
cannot: `grep`, `python -c`, `ps`, `docker inspect`, log tails — any path by
which a secret can reach the output. Three layers, in order of confidence:
  * registered secrets, by fingerprint (sha256 + length, never the value);
  * known key shapes (provider prefixes, private-key blocks);
  * a conservative heuristic for unknown keys: a ``NAME=value`` assignment
    whose NAME looks secret and whose value is long and high-entropy.
  A redaction of an unregistered secret also raises a local alert naming the
  location (never the value) so the user can register it.

Exit codes: 0 allow / pass, 2 block (PreToolUse only). Output on stdout is
the hook JSON; messages to the model go on stderr.

Everything here is best-effort friction against *accidental* exposure, not a
boundary against malicious code running as the same user — see SECURITY.md.
"""

import json
import math
import os
import re
import sys

# --- fast path: minimal imports; heavier modules are imported lazily --------

BLOCK = 2
REDACTED = "[REDACTED]"
SURROGATE_RE = re.compile(r"(?<![A-Za-z0-9_-])sk-(?:ant-)?akc-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")
# Anything surrogate-shaped, including a surrogate with characters glued on:
# every such candidate must be confirmed by the registry, so a spoofed or
# extended token is treated as a secret.
SURROGATE_LOOSE_RE = re.compile(r"sk-(?:ant-)?akc-[A-Za-z0-9_-]{43,}")
# Installed copies of this package: editing them disables the guard as surely
# as editing the launcher.
PACKAGE_PATH = re.compile(r"(site|dist)-packages/agent_keychain(/|$)")

PROTECTED_PATHS = re.compile(r"credential[-_]guard(\.sh|\.py)?|\.claude/settings(\.local)?\.json")
# The launcher execs the installed package; removing or swapping it disables
# the guard as surely as deleting the launcher.
PACKAGE_REMOVAL = re.compile(
    r"(pip[0-9.]*|pipx|uv(\s+(pip|tool))?|poetry|pdm|conda)\s+(uninstall|remove)\b[^|;&]*agent[-_]keychain"
    r"|(pip[0-9.]*|uv\s+pip)\s+install\b[^|;&]*(--force-reinstall|--target|-t\s)[^|;&]*agent[-_]keychain"
    r"|site-packages/agent_keychain")
WRITEISH = re.compile(r"(^|[;&|\s])(rm|mv|cp|chmod|chattr|truncate|tee|sed|perl|ruby|python[0-9.]*)(\s|$)|>>?")

# Credential patterns used for content scanning (file contents).
CONTENT_PATTERNS = [re.compile(p) for p in (
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{36}",
    r"github_pat_[A-Za-z0-9_]{82}",
    r"sk-[A-Za-z0-9]{48}",
    r"sk-ant-[A-Za-z0-9\-]{36,}",
    r"sk_(test|live)_[A-Za-z0-9]{24,}",
    r"xoxb-[A-Za-z0-9\-]+",
    r"xoxp-[A-Za-z0-9\-]+",
    r"-----BEGIN (RSA |OPENSSH )?PRIVATE KEY-----",
    r"(postgres|mysql|mongodb)(ql)?://[^:]+:[^@]+@",
    r"glpat-[A-Za-z0-9\-]{20}",
    r"SG\.[A-Za-z0-9\-_.]{22}\.",
    # Name-hint: an exported variable with a secret-ish NAME marks the file as
    # credential-bearing even when the value has no recognizable format.
    r"export\s+[A-Za-z_]*(TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY|CREDENTIAL)[A-Za-z_]*=",
)]

# Known sensitive credential paths (substrings of the command).
SENSITIVE_PATH_PATTERNS = [re.compile(p) for p in (
    r"\.aws/credentials",
    r"\.aws/config",
    r"\.ssh/id_[a-z0-9]+",
    r"\.ssh/identity",
    r"\.npmrc",
    r"\.git-credentials",
    r"\.docker/config\.json",
    r"\.kube/config",
    r"\.config/gh/hosts\.yml",
    r"(^|[^A-Za-z0-9._])\.env([^A-Za-z0-9]|$)",
    r"\.agent-keychain/store\.json",
)]
ENV_EXEMPT = re.compile(r"\.env\.(example|sample|template|dist)[A-Za-z0-9._-]*")

VAULT_ACCESS_PATTERNS = [re.compile(p) for p in (
    r"security\s+(find-generic-password|find-internet-password|dump-keychain)",
    r"get_password\s*\(",
    r"\.retrieve\s*\(",
)]
EMITTER_PATTERNS = [re.compile(p) for p in (
    r"gh\s+auth\s+token",
    r"aws\s+configure\s+export-credentials",
    r"gcloud\s+auth\s+(application-default\s+)?print-(access|identity)-token",
    r"kubectl\s+config\s+view\s.*--raw",
)]
ENV_HUNT_PATTERNS = [re.compile(p) for p in (
    r"(env|printenv|set)\s*\|[^|]*(-i\s)?[^|]*([Tt][Oo][Kk][Ee][Nn]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Aa][Pp][Ii]_?[Kk][Ee][Yy])",
    r"printenv\s+[A-Za-z_]*(TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY|CREDENTIAL)",
    r"(echo|printf)\s[^|;&]*\$\{?[A-Za-z_]*(TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY|CREDENTIAL)",
)]
READ_VERBS = re.compile(r"^(cat|head|tail|less|more|bat|grep|egrep|fgrep|rg|ag|awk|sed|nl|tac|od|xxd|hexdump|strings|cut|sort|uniq|tr|rev|base64|dd|vi|vim|view|nano|emacs|jq|yq)$")
READ_VERB_ANYWHERE = re.compile(r"(^|[\s|;&(])(cat|head|tail|less|more|bat|grep|egrep|fgrep|rg|ag|awk|sed|nl|tac|od|xxd|hexdump|strings|cut|sort|uniq|tr|rev|base64|dd|vi|vim|view|nano|emacs|jq|yq)(\s|$)")

SECRET_NAME_HINT = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)", re.I)
# NAME=value lines; the value may contain '#', a trailing comment needs a space before it.
ASSIGNMENT = re.compile(r"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*([\"']?)([^\s\"']{16,})\2(?:\s+#.*)?\s*$")

HELP_READ = ("Use the MCP tool 'safe_read_file' instead to read files safely with automatic redaction.")
HELP_VAULT = ("Secrets are never handed out — use the MCP tool 'secure_http_request' to make an authenticated "
              "call, or 'agent-keychain exec' for a non-HTTP tool. Neither returns the secret itself.")
HELP_EMIT = ("Its output would put a secret into the agent context. If the authenticated action itself is needed, "
             "run it via 'agent-keychain exec' (output is DLP-scrubbed), or ask the human to run it.")
HELP_SELF = ("The guard and its registration are protected; changing or removing them is a decision for the "
             "human operator.")


_current_tool = ""     # set by pre_tool_use, for the audit record of a block


def _report_block(message: str) -> None:
    """Leave a trace of this block in the audit log, best effort.

    In helper mode it is sent to the helper (whose log the agent cannot edit)
    as a hook-reported observation; in user mode it is appended to the local
    log. Either way it is marked as reported by the hook: the hook runs in the
    agent's account, so its reports can be suppressed or invented, and a
    command that never reached the hook leaves nothing. Failing to record must
    never turn a block into an allow, so every error is swallowed."""
    try:
        host = f"hook:{_current_tool or 'tool'}"[:120]
        from agent_keychain.helper import client as helper_client
        if helper_client.helper_mode():
            client = helper_client.HelperClient.from_config()
            client.timeout = 2
            client.call("observe", observer="hook", host=host, method="HOOK", decision="blocked", reason=message)
        else:
            from agent_keychain.audit import audit_log
            audit_log.record("-", host, "HOOK", audit_log.BLOCKED, message[:300],
                             extra={"observer": "hook", "reported": True})
    except Exception:
        pass


def block(message: str, help_text: str) -> None:
    _report_block(message)
    sys.stderr.write(f"Credential Guard: {message} {help_text}\n")
    sys.exit(BLOCK)


# --- registry / fingerprints (lazy, cheap) ------------------------------------

def _helper():
    """HelperClient in helper mode, None in user mode. Raises if helper mode is
    configured but the daemon is unreachable (callers decide how to fail)."""
    from agent_keychain.helper import client as helper_client
    if not helper_client.helper_mode():
        return None
    return helper_client.HelperClient.from_config()


def _registered_surrogates(candidates: list[str]) -> bool:
    """True only if every candidate is a surrogate the local gateway issued."""
    if not candidates:
        return True
    try:
        h = _helper()
        if h is not None:
            return h.is_surrogate(list(candidates))
        from agent_keychain.gateway.registry import Registry
        registry = Registry()
        try:
            return all(registry.is_registered_surrogate(c) for c in candidates)
        finally:
            registry.close()
    except Exception:
        return False   # fail closed: unverifiable surrogates count as secrets


def _fingerprints() -> list[tuple]:
    """Registered secrets' fingerprints from the vault's cache — never values.
    User mode only; in helper mode exact matching happens inside the daemon."""
    try:
        from agent_keychain.vault.keychain_vault import load_fingerprint_cache
        return load_fingerprint_cache()
    except Exception:
        return []


def _expand_home(token: str) -> str:
    if token == "~":
        return os.path.expanduser("~")
    if token.startswith("~/"):
        return os.path.join(os.path.expanduser("~"), token[2:])
    return token


# --- PreToolUse ------------------------------------------------------------------

CHUNK = 4 * 1024 * 1024
OVERLAP = 4096   # longer than any single-line credential shape


def scan_file_contents(path: str) -> None:
    """Block if the existing file contains any credential pattern (surrogates
    confirmed by the registry are masked out first). The whole file is
    scanned in overlapping chunks, so a secret past the first few MiB is
    still found (Read with an offset, `tail`). Fails closed on errors."""
    if not os.path.isfile(path):
        return
    try:
        with open(path, "rb") as f:
            carry = b""
            while True:
                data = f.read(CHUNK)
                if not data:
                    break
                buf = carry + data
                text = buf.decode("utf-8", errors="replace")
                candidates = SURROGATE_LOOSE_RE.findall(text)
                if candidates and not _registered_surrogates(candidates):
                    block(f"credentials detected in '{path}'.", HELP_READ)
                stripped = SURROGATE_RE.sub("<akc-surrogate>", text)
                for pattern in CONTENT_PATTERNS:
                    if pattern.search(stripped):
                        block(f"credentials detected in '{path}'.", HELP_READ)
                carry = buf[-OVERLAP:]
    except OSError:
        return  # unreadable to us means unreadable to the agent's read as well


def pre_tool_use(payload: dict) -> None:
    global _current_tool
    tool = payload.get("tool_name", "")
    _current_tool = tool if isinstance(tool, str) else ""
    tool_input = payload.get("tool_input") or {}
    self_protect = not os.environ.get("AGENT_KEYCHAIN_UNGUARD")
    project = os.environ.get("CLAUDE_PROJECT_DIR", "")
    if project and os.path.isfile(os.path.join(project, "agent_keychain", "hooks", "credential_guard.py")):
        self_protect = False  # a session developing agent-keychain itself

    if tool == "Read":
        path = tool_input.get("file_path") or ""
        if path:
            scan_file_contents(path)
        return
    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        target = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if self_protect and (PROTECTED_PATHS.search(target) or PACKAGE_PATH.search(target)):
            block("this edit would modify the credential guard or its registration.", HELP_SELF)
        return
    if tool != "Bash":
        return

    command = tool_input.get("command") or ""
    if not command:
        return

    if self_protect:
        if re.search(r"agent-keychain\s+uninstall", command):
            block("uninstalling the credential guard from a command is not allowed.", HELP_SELF)
        if PACKAGE_REMOVAL.search(command):
            block("removing or replacing the agent-keychain package would disable the guard.", HELP_SELF)
        if (PROTECTED_PATHS.search(command) or PACKAGE_PATH.search(command)) and WRITEISH.search(command):
            block("command could modify the credential guard or its registration.", HELP_SELF)

    # Layer 1: path blocklist (known-clean dotenv variants exempted first)
    check_cmd = ENV_EXEMPT.sub("", command)
    sensitive = list(SENSITIVE_PATH_PATTERNS)
    store = os.environ.get("AGENT_KEYCHAIN_STORE")
    if store:
        sensitive.append(re.compile(re.escape(store)))
    for pattern in sensitive:
        if pattern.search(check_cmd):
            block("command references a known credential path.", HELP_READ)

    # Layer 2: vault read-outs, emitters, env hunting
    for pattern in VAULT_ACCESS_PATTERNS:
        if pattern.search(command):
            block("command reads a secret directly from the vault, bypassing the proxy.", HELP_VAULT)
    for pattern in EMITTER_PATTERNS:
        if pattern.search(command):
            block("this command prints a credential to stdout.", HELP_EMIT)
    for pattern in ENV_HUNT_PATTERNS:
        if pattern.search(command):
            block("command extracts secrets from environment variables.", HELP_EMIT)

    # Layer 3: content scan of files named by reading verbs
    segsrc = re.sub(r"'[^']*'", "", command)
    segsrc = re.sub(r'"[^"]*"', "", segsrc)
    segments = re.split(r"\|\||&&|[|;]", segsrc)
    for segment in segments:
        segment = segment.strip()
        if not segment:
            continue
        verb = segment.split()[0]
        if not READ_VERBS.match(verb) and "<" not in segment:
            continue
        for token in segment.split():
            if token.startswith("-") or token in ("<", ">", ">>"):
                continue
            clean = re.sub(r"^[<>]+", "", token).replace('"', "").replace("'", "")
            if clean:
                scan_file_contents(_expand_home(clean))
    if READ_VERB_ANYWHERE.search(segsrc) or "<" in segsrc:
        for quoted in re.findall(r"'[^']*'|\"[^\"]*\"", command):
            scan_file_contents(_expand_home(quoted[1:-1]))


# --- PostToolUse -----------------------------------------------------------------

class OutputRedactor:
    """Redacts secrets in tool output: registered fingerprints, key shapes,
    and a conservative unknown-key heuristic. Surrogates pass."""

    def __init__(self):
        from agent_keychain.gateway.dlp_stream import SecretMatcher
        self._surrogate_cache: dict[str, bool] = {}
        self.kinds: list[str] = []
        self.unknown_locations: list[str] = []
        self.helper_down = False
        self.helper = None
        self.withhold_all = False
        try:
            self.helper = _helper()
        except Exception:
            # helper mode is configured but the client cannot be built (mode
            # file unreadable/untrusted): exact matching is impossible and no
            # local cache exists in helper mode -> nothing may pass through
            self.helper_down = True
            self.withhold_all = True
        if self.helper is not None:
            # registered-secret matching happens in the daemon (it holds the
            # fingerprints; publishing them would allow offline guessing)
            self.matcher = SecretMatcher([], is_surrogate=self._is_surrogate)
        else:
            self.matcher = SecretMatcher(_fingerprints(), is_surrogate=self._is_surrogate)

    def _helper_redact(self, text: str) -> tuple[str, list[str]]:
        """Redact via the helper, splitting very large outputs at line
        boundaries so each request fits the protocol's frame limit."""
        limit = 4 * 1024 * 1024
        if len(text.encode("utf-8")) <= limit:
            res = self.helper.redact(text)
            return res["text"], list(res.get("kinds") or [])
        pieces, kinds, buf, size = [], [], [], 0
        for line in text.split("\n"):
            n = len(line.encode("utf-8")) + 1
            if buf and size + n > limit:
                res = self.helper.redact("\n".join(buf))
                pieces.append(res["text"]); kinds.extend(res.get("kinds") or [])
                buf, size = [], 0
            buf.append(line); size += n
        res = self.helper.redact("\n".join(buf))
        pieces.append(res["text"]); kinds.extend(res.get("kinds") or [])
        return "\n".join(pieces), kinds

    def _is_surrogate(self, value: str) -> bool:
        if value not in self._surrogate_cache:
            self._surrogate_cache[value] = _registered_surrogates([value])
        return self._surrogate_cache[value]

    def redact_text(self, text: str, location: str) -> str:
        if not text or len(text) < 8:
            return text
        if self.withhold_all:
            self.kinds.append("output withheld (helper unreachable)")
            return "[REDACTED: agent-keychain helper unreachable; tool output withheld]"
        if self.helper is not None:
            try:
                text, kinds = self._helper_redact(text)
            except Exception:
                # Exact matching lives in the helper; without it this output
                # cannot be cleared, so it is withheld rather than passed on.
                self.helper_down = True
                self.kinds.append("output withheld (helper unreachable)")
                return "[REDACTED: agent-keychain helper unreachable; tool output withheld]"
            red, more = self.matcher.redact(text)      # local shape layer still applies
            kinds = kinds + more
        else:
            red, kinds = self.matcher.redact(text)
        self.kinds.extend(kinds)
        red, heuristic = self._redact_assignments(red)
        if heuristic or any(k != "registered secret" for k in kinds):
            self.unknown_locations.append(location)
        return red

    def _redact_assignments(self, text: str) -> tuple[str, int]:
        """NAME=value where NAME looks secret and the value is long and
        high-entropy. Deliberately narrow: output full of hashes and base64
        must not be shredded, so no bare high-entropy strings are touched."""
        count = 0

        def _sub(m):
            nonlocal count
            name, quote, value = m.group(1), m.group(2), m.group(3)
            if not looks_like_secret_assignment(name, value):
                return m.group(0)
            count += 1
            return m.group(0).replace(value, REDACTED, 1)

        return ASSIGNMENT.sub(_sub, text), count

    def walk(self, node, location: str, key: str = ""):
        if isinstance(node, str):
            # Structured output (MCP results, JSON): the field name is the
            # context a NAME=value line would have given us.
            if key and looks_like_secret_assignment(key, node):
                self.unknown_locations.append(location)
                return REDACTED
            return self.redact_text(node, location)
        if isinstance(node, list):
            return [self.walk(x, location, key) for x in node]
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                # a key can itself be a credential ({"ghp_…": "active"})
                new_key = self.redact_text(k, location) if isinstance(k, str) and len(k) >= 16 else k
                out[new_key] = self.walk(v, location, str(k))
            return out
        return node


# Names that carry a digest or identifier, not a secret, even though they
# contain a secret-ish word (API_KEY_SHA256, TOKEN_ID, PASSWORD_HASH, ...).
NON_SECRET_NAME = re.compile(r"(SHA\d*|HASH|DIGEST|FINGERPRINT|CHECKSUM|MD5|_ID|_IDS|_NAME|_PATH|_FILE|_URL|_LEN|_LENGTH|_COUNT|_PREFIX|_HINT)(_|$)", re.I)
HEX_DIGEST = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{128}$", re.I)


def looks_like_secret_assignment(name: str, value: str) -> bool:
    """Conservative unknown-key heuristic shared by text lines and JSON fields."""
    if not SECRET_NAME_HINT.search(name) or NON_SECRET_NAME.search(name):
        return False
    if len(value) < 16 or SURROGATE_RE.fullmatch(value) or value == REDACTED or HEX_DIGEST.match(value):
        return False
    if value.startswith(("http://", "https://", "/", "./", "$", "<", "[")) or any(ch.isspace() for ch in value):
        return False
    return _entropy(value) >= 3.2


def _entropy(value: str) -> float:
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _location(payload: dict) -> str:
    """Where a secret surfaced, for the alert: tool + file path, or for Bash
    just the working directory. No part of a command is ever copied: its
    arguments can be the secret (`echo '<key>'`) or an unrelated one."""
    tool = payload.get("tool_name", "")
    ti = payload.get("tool_input") or {}
    if tool == "Bash":
        cwd = payload.get("cwd") or os.getcwd()
        return f"Bash command run in {cwd}"
    path = ti.get("file_path") or ti.get("path") or ""
    return f"{tool}: {path}" if path else tool


def post_tool_use(payload: dict) -> None:
    response = payload.get("tool_response")
    if response is None:
        return
    redactor = OutputRedactor()
    location = _location(payload)
    updated = redactor.walk(response, location)
    if not redactor.kinds and not redactor.unknown_locations:
        return
    kinds = sorted(set(redactor.kinds)) or ["secret-shaped value"]
    note = (f"Credential Guard redacted {', '.join(kinds)} from this tool's output before you saw it. "
            f"Do not try to recover the value; use agent-keychain's MCP tools for authenticated calls.")
    if redactor.helper_down:
        note += (" WARNING: the agent-keychain helper is unreachable, so this output could not be checked for "
                 "registered secrets and was withheld; tell the user to run `agent-keychain helper status`.")
    if redactor.unknown_locations:
        _alert_unregistered(location, kinds, redactor.helper)
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": note,
                                  "updatedToolOutput": updated}}
    sys.stdout.write(json.dumps(out))


def _alert_unregistered(location: str, kinds: list[str], helper=None) -> None:
    """Record (location only) that an unregistered secret surfaced, so the user
    can move it into the vault. Deduped per location."""
    try:
        import hashlib
        key = "unregistered:" + hashlib.sha256(location.encode()).hexdigest()[:16]
        message = (f"A secret ({', '.join(kinds)}) surfaced in tool output at {location}. "
                   f"It was redacted; register it with `agent-keychain import` or `store` so it "
                   f"is protected everywhere.")
        if helper is not None:
            created = helper.alert("unregistered-secret", key, message)
        else:
            from agent_keychain.gateway.registry import Registry
            registry = Registry()
            try:
                created = registry.alert_once("unregistered-secret", key, message)
            finally:
                registry.close()
        if created:
            from agent_keychain.gateway.notify import notify
            notify("Agent Keychain", f"Unregistered secret redacted at {location[:60]} — see agent-keychain alerts")
    except Exception:
        pass


# --- entry -----------------------------------------------------------------------

def main() -> None:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return
    event = payload.get("hook_event_name") or "PreToolUse"
    if event == "PostToolUse":
        post_tool_use(payload)
    elif event == "PreToolUse":
        pre_tool_use(payload)


if __name__ == "__main__":
    main()
