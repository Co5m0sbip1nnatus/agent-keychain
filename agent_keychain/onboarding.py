"""
Onboarding helpers: move secrets that live in files into the vault.

`scan` only *reports* secrets sitting in dotfiles; this module actually imports
them and (optionally) rewrites the original, so the proxy's protections become
real instead of advisory. It handles `KEY=value` / `KEY: value` style files
(dotenv, cloud CLI credential files, npm config, …) — the common case —
parsing only the lines whose value looks like a secret or whose key is named
like one.

Rewrites are atomic (temp file + fsync + rename, original permissions kept)
and leave **no plaintext backup**: a `.bak` next to the file would hold the very
secret the rewrite was meant to remove.
"""

import os
import re
import tempfile

from agent_keychain.guard.credential_guard import scan
from agent_keychain.guard.env_scanner import _name_looks_secret

_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.+?)\s*$")
# Plain letters and dashes: a shell reading an unquoted "<...>" would take it
# for a redirection. The app writes the same marker (ui/copies.py).
_SCRUB_MARKER = "moved-to-agent-keychain"

# Map a key name to a likely service type, for domain inference at import time.
_SERVICE_HINTS = {
    "github": "github", "gh": "github", "gitlab": "gitlab",
    "aws": "aws", "stripe": "stripe", "openrouter": "openrouter", "openai": "openai",
    "anthropic": "anthropic", "slack": "slack", "npm": "npm", "sendgrid": "sendgrid",
}


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return value[1:-1]
    return value


def _guess_service(key: str) -> str:
    lower = key.lower()
    for hint, service in _SERVICE_HINTS.items():
        if hint in lower:
            return service
    return ""


def parse_secret_lines(content: str) -> list[dict]:
    """Return [{key, value, service}] for KEY=value lines that hold a secret."""
    found = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "[")):
            continue
        m = _LINE_RE.match(line)
        if not m:
            continue
        key, raw_value = m.group(1), _strip_quotes(m.group(2))
        if not raw_value:
            continue
        is_secret = bool(scan(raw_value)) or _name_looks_secret(key)
        if is_secret:
            found.append({"key": key, "value": raw_value, "service": _guess_service(key)})
    return found


def assigned_keys(content: str) -> set[str]:
    """Names assigned anywhere in a KEY=value file (to avoid duplicate additions)."""
    keys = set()
    for line in content.splitlines():
        m = _LINE_RE.match(line)
        if m and not line.strip().startswith(("#", ";")):
            keys.add(m.group(1))
    return keys


def _atomic_write(path: str, content: str) -> None:
    """Replace the file's contents in place, keeping its mode, with no backup."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    owner = None
    try:
        st = os.stat(path)
        mode = st.st_mode & 0o777
        owner = (st.st_uid, st.st_gid)
    except OSError:
        mode = 0o600
    fd, tmp = tempfile.mkstemp(prefix=".akc-", dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if owner is not None and os.geteuid() == 0:
            os.chown(tmp, *owner)       # `sudo agent-keychain import` must not leave a root-owned dotenv
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def rewrite_file(path: str, replacements: dict[str, str], additions: dict[str, str] | None = None,
                 per_assignment: dict[str, str] | None = None) -> list[str]:
    """Replace exact secret values and add missing ``KEY=value`` lines.

    ``replacements`` maps a secret value to what should stand in its place
    (a surrogate key, or the scrub marker). Only exact occurrences change, so
    quoting, comments and unrelated content are untouched. ``additions`` are
    appended right after the line that referenced the related secret when
    possible (or at the end); a key the file already assigns has its value
    replaced instead. Returns the keys that were added or replaced.
    """
    # Operate on the real file: replacing a symlink would leave the secret in
    # its target and break the link.
    path = os.path.realpath(path)
    with open(path, "r", errors="replace") as f:
        content = f.read()
    present = assigned_keys(content)
    if per_assignment:
        # The same secret bytes may be assigned to two keys that need two
        # different surrogates: rewrite those lines by key first.
        new_lines = []
        for line in content.split("\n"):
            m = _LINE_RE.match(line)
            if m and m.group(1) in per_assignment and not line.strip().startswith(("#", ";")):
                raw = m.group(2)
                quote = raw[0] if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0] else ""
                line = line[: m.start(2)] + quote + per_assignment[m.group(1)] + quote + line[m.end(2):]
            new_lines.append(line)
        content = "\n".join(new_lines)
    for value, stand_in in replacements.items():
        if value:
            content = content.replace(value, stand_in)
    added = []
    if additions:
        lines = content.split("\n")
        trailing_newline = content.endswith("\n")
        if trailing_newline:
            lines = lines[:-1]
        for key, value in additions.items():
            line = f"{key}={value}"
            if key in present:
                # The tool must reach the gateway, so an existing assignment
                # (an old proxy, the provider itself) is replaced, not kept.
                for i, existing in enumerate(lines):
                    m = _LINE_RE.match(existing)
                    if m and m.group(1) == key and not existing.strip().startswith(("#", ";")):
                        prefix = existing[: m.start(2)]
                        lines[i] = prefix + value
                added.append(key)
                continue
            anchor = _anchor_index(lines, key)
            if anchor is None:
                lines.append(line)
            else:
                lines.insert(anchor + 1, line)
            present.add(key)
            added.append(key)
        content = "\n".join(lines) + "\n"
    _atomic_write(path, content)
    return added


def _anchor_index(lines: list[str], key: str) -> int | None:
    """Line index of the assignment sharing this key's prefix (OPENAI_BASE_URL -> OPENAI_API_KEY)."""
    prefix = key.split("_")[0]
    for i, line in enumerate(lines):
        m = _LINE_RE.match(line)
        if m and m.group(1).split("_")[0] == prefix:
            return i
    return None


def scrub_file(path: str, values: list[str]) -> None:
    """Replace each secret value in the file with a marker (no backup)."""
    rewrite_file(path, {v: _SCRUB_MARKER for v in values if v})
