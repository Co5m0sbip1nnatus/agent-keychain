"""
Surrogate keys.

A surrogate stands in for a real credential inside one tool or project. It is
only meaningful to the local gateway: off this machine it unlocks nothing, and
the gateway stores only its SHA-256, so the registry cannot leak a usable key.

Format: ``<profile prefix><43 chars of base64url>`` from 32 random bytes, e.g.
``sk-akc-…`` or ``sk-ant-akc-…``. The provider-style prefix lets surrogates
pass the client-side ``startswith("sk-")`` checks some tools perform; the
``akc`` segment lets the credential guard recognise a *candidate* surrogate,
which it must then confirm against the registry -- the marker alone is
spoofable (a real key with ``akc`` spliced in), membership is not.
"""

import hashlib
import re
import secrets

from agent_keychain.gateway.profiles import ServiceProfile

TOKEN_BYTES = 32
TOKEN_CHARS = 43  # base64url length of 32 bytes without padding

# Whole tokens only: a surrogate with characters glued on was never issued.
_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_-])sk-(?:ant-)?akc-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")


def generate(profile: ServiceProfile) -> str:
    return profile.surrogate_prefix + secrets.token_urlsafe(TOKEN_BYTES)


def digest(surrogate: str) -> str:
    return hashlib.sha256(surrogate.encode("utf-8")).hexdigest()


def display_prefix(surrogate: str) -> str:
    """Short, non-secret handle for listings: prefix plus the first 6 chars."""
    m = _CANDIDATE_RE.fullmatch(surrogate)
    if not m:
        return surrogate[:12]
    head = surrogate[: surrogate.index("akc-") + 4]
    return head + surrogate[len(head): len(head) + 6]


def looks_like_surrogate(value: str) -> bool:
    return bool(_CANDIDATE_RE.fullmatch(value or ""))


def find_candidates(text: str) -> list[str]:
    """All surrogate-shaped strings in text (to be confirmed against the registry)."""
    return _CANDIDATE_RE.findall(text or "")
