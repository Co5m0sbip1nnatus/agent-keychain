"""
Per-service-type gateway profiles.

A profile pins everything the gateway needs to proxy one provider safely with
no user configuration: the exact upstream origin, how the provider expects the
key, which environment variables the official SDKs honour, the API paths the
gateway supports in Stage 1, and the default policy limits.

Limits are deliberately conservative starting values, not billing guarantees.
Prices are *estimates* used for the estimated-spend budget; an unknown model is
charged at the provider's conservative (highest known) price and raises a
one-time alert. The table is versioned so a stale copy is visible.
"""

from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Optional

PRICE_TABLE_VERSION = "2026-10-24"

MiB = 1024 * 1024


@dataclass(frozen=True)
class Price:
    """USD per million tokens (input, output)."""
    input_per_mtok: float
    output_per_mtok: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_per_mtok + output_tokens * self.output_per_mtok) / 1_000_000


@dataclass(frozen=True)
class ServiceProfile:
    service_type: str
    origin: str                       # exact upstream origin, e.g. https://api.openai.com
    auth_header: str                  # header carrying the key (lower-case)
    auth_scheme: Optional[str]        # "Bearer" or None
    surrogate_prefix: str             # must pass the tools' client-side prefix checks
    key_env_vars: tuple[str, ...]     # env var names official SDKs / tools read the key from
    base_url_env: Optional[str]       # env var the official SDK honours for the base URL
    base_url_path: str                # path the base URL must end with for that SDK
    allowed_paths: tuple[str, ...]    # Stage 1 supported API paths (globs)
    prices: dict[str, Price] = field(default_factory=dict)
    conservative_price: Price = Price(15.0, 75.0)
    max_body_bytes: int = 4 * MiB
    max_output_tokens: int = 32768      # requests asking for more are clamped to this
    rpm_per_surrogate: int = 20
    rpm_per_credential: int = 60
    daily_tokens: int = 250_000
    daily_usd: float = 5.0            # *estimated* spend limit

    def path_allowed(self, path: str) -> bool:
        return any(fnmatch(path, pat) for pat in self.allowed_paths)

    def price_for(self, model: Optional[str]) -> tuple[Price, bool]:
        """Return (price, known). Unknown models get the conservative price."""
        if model and model in self.prices:
            return self.prices[model], True
        return self.conservative_price, False

    def base_url(self, port: int) -> str:
        return f"http://127.0.0.1:{port}{self.base_url_path}"


_OPENAI_PRICES = {
    "gpt-4o": Price(2.50, 10.00),
    "gpt-4o-mini": Price(0.15, 0.60),
    "gpt-4.1": Price(2.00, 8.00),
    "gpt-4.1-mini": Price(0.40, 1.60),
    "gpt-4.1-nano": Price(0.10, 0.40),
    "o3": Price(2.00, 8.00),
    "o4-mini": Price(1.10, 4.40),
    "gpt-5": Price(1.25, 10.00),
    "gpt-5-mini": Price(0.25, 2.00),
}

_ANTHROPIC_PRICES = {
    "claude-haiku-4-5": Price(1.00, 5.00),
    "claude-sonnet-4-5": Price(3.00, 15.00),
    "claude-opus-4-1": Price(15.00, 75.00),
}

PROFILES: dict[str, ServiceProfile] = {
    "openai": ServiceProfile(
        service_type="openai",
        origin="https://api.openai.com",
        auth_header="authorization",
        auth_scheme="Bearer",
        surrogate_prefix="sk-akc-",
        key_env_vars=("OPENAI_API_KEY",),
        base_url_env="OPENAI_BASE_URL",
        base_url_path="/v1",
        allowed_paths=("/v1/chat/completions", "/v1/responses", "/v1/models", "/v1/models/*",
                       "/v1/embeddings"),
        prices=_OPENAI_PRICES,
        conservative_price=Price(15.00, 60.00),
    ),
    "anthropic": ServiceProfile(
        service_type="anthropic",
        origin="https://api.anthropic.com",
        auth_header="x-api-key",
        auth_scheme=None,
        surrogate_prefix="sk-ant-akc-",
        key_env_vars=("ANTHROPIC_API_KEY",),
        base_url_env="ANTHROPIC_BASE_URL",
        base_url_path="",
        allowed_paths=("/v1/messages", "/v1/messages/count_tokens", "/v1/models", "/v1/models/*"),
        prices=_ANTHROPIC_PRICES,
        conservative_price=Price(15.00, 75.00),
    ),
    "openrouter": ServiceProfile(
        service_type="openrouter",
        origin="https://openrouter.ai",
        auth_header="authorization",
        auth_scheme="Bearer",
        surrogate_prefix="sk-akc-",
        key_env_vars=("OPENROUTER_API_KEY",),
        # OpenRouter is normally used through the OpenAI SDK with base_url set
        # in code; no official env var selects it. The tool must read one.
        base_url_env=None,
        base_url_path="/api/v1",
        allowed_paths=("/api/v1/chat/completions", "/api/v1/completions", "/api/v1/models",
                       "/api/v1/models/*", "/api/v1/key", "/api/v1/auth/key"),
        prices={},
        conservative_price=Price(15.00, 75.00),
    ),
}


@dataclass(frozen=True)
class Limits:
    """Effective gateway limits for one credential: the service profile's
    defaults, overridden by whatever the user set with `agent-keychain budget`."""
    daily_tokens: int
    daily_usd: float
    rpm_per_surrogate: int
    rpm_per_credential: int
    max_output_tokens: int


def limits_for(profile: ServiceProfile, entry=None) -> Limits:
    """Only None means "use the default": an explicit 0 is a real limit (a way
    to stop gateway use of a credential without revoking anything)."""
    def pick(attr, default):
        value = getattr(entry, attr, None) if entry is not None else None
        return default if value is None else value
    return Limits(
        daily_tokens=pick("gateway_daily_tokens", profile.daily_tokens),
        daily_usd=pick("gateway_daily_usd", profile.daily_usd),
        rpm_per_surrogate=pick("gateway_rpm", profile.rpm_per_surrogate),
        rpm_per_credential=pick("gateway_rpm_credential", profile.rpm_per_credential),
        max_output_tokens=pick("gateway_max_output_tokens", profile.max_output_tokens),
    )


def profile_for(service_type: str) -> Optional[ServiceProfile]:
    return PROFILES.get((service_type or "").lower())


def gateway_supported(service_type: str) -> bool:
    return profile_for(service_type) is not None


def profile_for_env_var(name: str) -> Optional[ServiceProfile]:
    """Map an environment-variable name (e.g. OPENAI_API_KEY) to its profile."""
    upper = (name or "").upper()
    for profile in PROFILES.values():
        if upper in profile.key_env_vars:
            return profile
    return None
