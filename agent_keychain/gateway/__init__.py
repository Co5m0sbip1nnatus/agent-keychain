"""
Local gateway: lets third-party tools use LLM API credentials without ever
receiving the real key.

A tool is handed a *surrogate* key (worthless off this machine) and a base URL
pointing at a loopback listener. The gateway authenticates the surrogate,
enforces per-service policy (rate, body size, token and estimated-spend
budgets), has an isolated worker inject the real key and call the provider,
redacts the streamed response, and accounts usage.

Modules:
  profiles   -- per-service-type defaults (origin, auth header, limits, prices)
  surrogate  -- surrogate key format, generation, detection
  registry   -- SQLite registry: bindings, usage reservations, alerts
"""
