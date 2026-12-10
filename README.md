# Agent Keychain

[![Tests](https://github.com/Co5m0sbip1nnatus/agent-keychain/actions/workflows/test.yml/badge.svg)](https://github.com/Co5m0sbip1nnatus/agent-keychain/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A credential isolation framework for AI coding agents.

Like Apple Keychain protects your passwords from apps, Agent Keychain protects your credentials from AI coding agents (Claude Code, Cursor, etc.).

## The Problem

AI coding agents run with your user privileges. They can read `~/.aws/credentials`, `~/.ssh/id_rsa`, environment variables, and `.env` files. Every secret they access is sent to the LLM provider's API as part of the context window.

## Architecture

```
Agent                    Agent Keychain                  External API
  │                           │                               │
  ├── "Call GitHub API" ────► │                               │
  │                           ├── Inject credential ────────► │
  │                           │◄── Response ──────────────────┤
  │◄── Scrubbed response ─────┤                               │
  │                           │                               │
  (never sees the token)      (secret stays here)
```

## Components

- **Vault** (`agent_keychain/vault/`) — credential store behind a pluggable backend: the OS keychain by default, or a file backend for headless/CI (`backends.py`). CI runs the suite on macOS (real keychain) and Linux (file backend). Windows is untested end to end: the `keyring` library should reach Credential Manager and the hook is pure Python (no bash/jq), but the gateway service and file permissions have not been validated there. Includes `SecureString` for automatic memory scrubbing after use, and **domain binding** (`domain_policy.py`) so each credential can only be used against its allowed domains.
- **MCP Server** (`agent_keychain/mcp_server/`) — Exposes credential-proxied tools to AI agents via the [Model Context Protocol](https://modelcontextprotocol.io/). Agents can make authenticated API calls without ever seeing raw secrets.
- **Credential Guard** (`agent_keychain/guard/`) — Scans file contents and automatically redacts detected credentials (API keys, tokens, private keys, database URLs) before they reach the AI agent's context window.
- **Process Isolation** (`agent_keychain/proxy/`) — Credential-bearing HTTP requests run in short-lived subprocesses that exit after completion, ensuring credentials never reside in the long-lived MCP server process memory.

## Quick Start

### 1. Install

From source:

```bash
git clone https://github.com/Co5m0sbip1nnatus/agent-keychain.git
cd agent-keychain
pip install -e .
```

(A PyPI release is planned but not yet published.)

### 2. Enable credential guard (Claude Code)

```bash
agent-keychain install
```

This registers the credential guard in Claude Code for two moments. **Before a tool runs** it blocks reads of credential files and commands whose output is a secret, directing the agent to `safe_read_file` / `secure_http_request` instead. **After a tool runs** it scans the tool's output — `grep`, `python -c`, `ps`, log tails, MCP results, anything — and replaces registered secrets (recognised by fingerprint, never by value), known key shapes and high-entropy secret-named assignments with `[REDACTED]` *before the model sees them*. An unregistered secret that surfaces this way raises a local alert naming the location so you can move it into the vault. To remove:

```bash
agent-keychain uninstall
```

### 3. Store a credential

```bash
agent-keychain store github-personal --type github --description "Personal access token"
```

The secret is prompted interactively and stored in your OS keychain, never written to a file.

**Domain binding (deny-by-default).** Every credential is bound to the domains it is allowed to be used against. A credential can only ever be sent to those hosts — so a prompt-injected agent cannot exfiltrate a token by pointing a request at an attacker-controlled URL. For known service types (`github`, `aws`, `stripe`, `openai`, `anthropic`, …) the domain is inferred automatically, so the common case needs no extra flags. For an unknown type you'll be asked once for the allowed domain(s).

Options:

```bash
--auth-type bearer|basic|api-key   # Authentication method (default: bearer)
--ttl 3600                         # Auto-expire after N seconds
--allowed-domain api.github.com    # Bind to a domain (repeatable; suffix match covers subdomains)
--allow-any                        # Store unrestricted — sendable to any host (use with care)
--rotate-after 90                  # Rotation policy in days; flagged overdue once exceeded
--allowed-method GET               # Restrict to HTTP method(s) (repeatable; default: any)
--allowed-path /repos/*            # Restrict to URL path glob(s) (repeatable; default: any)
--rate-limit 60                    # Max requests per minute for this credential (default: unlimited)
--allowed-command aws              # Permit a command for `exec` (repeatable; default: none)
```

**Least-privilege request scope.** Domain binding limits *where* a credential goes; scoping limits *what* it can do there. Restrict a credential to specific HTTP methods and URL paths so a tricked agent can't do more than intended — e.g. a read-only GitHub token:

```bash
agent-keychain store gh-readonly --type github --allowed-method GET --allowed-path '/repos/*'
agent-keychain scope my-token --allowed-method GET   # tighten an existing credential
```

Requests are also scanned before they leave: if the URL or body contains what looks like *another* credential, the proxy blocks the request so a secret can't be smuggled out through an otherwise-allowed host.

Other credential commands:

```bash
agent-keychain list                                    # List credentials, bound domains, and rotation status
agent-keychain rotate my-token                         # Replace a credential's secret (keeps its metadata)
agent-keychain scope my-token --allowed-method GET     # Restrict an existing credential's methods/paths
agent-keychain grant my-token --for 5m                 # Open a human-approved window for a gated credential
agent-keychain revoke my-token                         # Close the approval window now
agent-keychain allow-domain my-token --allowed-domain api.example.com  # Add a domain to an existing credential
agent-keychain migrate                                 # Backfill domains for credentials that have none
agent-keychain doctor                                  # Verify every protection layer is wired up
agent-keychain audit                                   # Show recent credential-usage events
agent-keychain scan                                    # Find secrets living outside the vault
agent-keychain allow-command aws-prod --command aws    # Permit a command for exec
agent-keychain delete my-token                         # Delete a credential
```

**Beyond HTTP: the `exec` wrapper.** Most real workflows authenticate with non-HTTP tools — `git`, `aws`, `gcloud`, `psql`, `docker`. `agent-keychain exec` injects a stored secret into a subprocess's environment (or a `{secret}` argument placeholder) so those tools authenticate without the secret ever entering the agent's context. The command's output is run through response DLP before it's shown.

```bash
agent-keychain store aws-prod --type aws --allow-any --allowed-command aws
agent-keychain exec --credential aws-prod --env AWS_SECRET_ACCESS_KEY -- aws s3 ls
```

A credential can only be injected into commands on its allowlist (empty by default — deny-by-default), so a credential can't be used with `exec` until you permit a specific binary. **Honest limitation:** the agent still chooses the command, so an allowlisted binary could in principle be coerced into leaking. The allowlist bounds *which* tools a credential can touch; it is not a full sandbox (see SECURITY.md).

On macOS, add `--sandbox` to run the command under `sandbox-exec` with reads of known credential files (`~/.aws/credentials`, `~/.ssh`, `~/.npmrc`, `.env`, …) denied — so even a coerced command can't pull *other* secrets off disk:

```bash
agent-keychain exec --credential aws-prod --env AWS_SECRET_ACCESS_KEY --sandbox -- aws s3 ls
```

`--sandbox` is best-effort (macOS only, denies a fixed path list, no network restriction) and **fails closed** — if the sandbox isn't available it refuses to run rather than running unprotected. For hard isolation, run the agent in a container/VM.

**Onboarding scan + import.** Agent Keychain only protects what's in its vault — but most leaks start with secrets already sitting in environment variables and dotfiles. `agent-keychain scan` checks your environment and common credential files and reports what it finds — only the location and credential type, never the secret value. Then `agent-keychain import --scrub` moves them in and rewrites the file **in place**: LLM API keys are replaced by a *surrogate* that only the local gateway accepts (see below), everything else by a scrub marker. No plaintext backup is kept — a `.bak` would hold the very secret the rewrite removed. Other copies of the same values under your home directory are then found: dotenv-style files get their own surrogate, shell histories and logs are reported for you to clean by hand.

```bash
agent-keychain scan                                    # what's exposed?
agent-keychain import --from-file app-config --scrub   # move secrets into the vault, rewrite the file
```

**Local gateway: third-party tools never get the real key.** Open-source tools that need an OpenAI, Anthropic or OpenRouter key normally receive it in full — if the tool (or one of its dependencies) is malicious, the key is gone. The gateway gives the tool a machine-local surrogate instead and points it at a loopback listener:

```
tool ──(surrogate, 127.0.0.1)──▶ agent-keychain gateway ──(real key)──▶ api.openai.com
```

`import --scrub` sets this up with no further configuration: the dotenv keeps its variable names, the value becomes a surrogate (`sk-akc-…`, `sk-ant-akc-…`), and a `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` line is added — the official SDKs honour both. The gateway is a socket-activated user service (launchd / `systemd --user`): nothing runs until a tool connects, and it exits when idle. Per request it authenticates the surrogate, enforces the service profile (supported endpoints, 4 MiB body cap, 20 req/min per surrogate, 250k tokens and an *estimated* $5 per day per credential), has an isolated worker inject the real key, and streams the response back while redacting any registered secret — SSE event by event, so a key split across chunks is still caught. A surrogate is worthless off this machine, revocable on its own (`agent-keychain revoke-key`) without rotating the real key, and attributed per file/project in the audit log. Unknown models are allowed (the token cap still applies) and raise a one-time alert; a model allowlist is opt-in. Every policy the credential carries in the vault — allowed domains, method/path scope, its own rate limit, `--require-approval` grant windows — applies to its surrogates exactly as it does to MCP requests: a surrogate can never widen what the credential may do.

```bash
agent-keychain gateway status            # service, listener, base URLs per provider
agent-keychain keys                      # surrogates issued, verified / unverified, today's usage
agent-keychain verify -- my-tool --flag  # run a tool and confirm it went through the gateway
agent-keychain revoke-key sk-akc-abc123  # cut one tool off; the real key stays valid
agent-keychain alerts                    # budget 80% / 100%, unknown models
agent-keychain budget openai-api-key --daily-usd 20 --daily-tokens 2000000   # your limits, not ours
```

The defaults (estimated $5/day, 250k tokens/day, 20 req/min, 32k output tokens per request) are starting points; `agent-keychain budget <name>` shows the effective limits for a credential and lets you set any of them, or `--reset` back to the service defaults.

Honest limits: a tool that hard-codes its endpoint or ignores the base URL variable cannot be protected this way (`verify` tells you); OpenRouter is usually reached through the OpenAI SDK with the base URL set *in code*, so the tool must expose that setting; Docker containers are not supported in this release (do not bind the listener to anything but loopback). The daily dollar figure is an estimate from a versioned price table, not a billing guarantee. Before the separate-account helper lands, the gateway runs as your user: it isolates the key from *tools and the agent's context*, not from malicious code already running as you.

**MCP registration.** `agent-keychain register-mcp` writes the project `.mcp.json` (or `.cursor/mcp.json` with `--cursor`) so the client picks up the server without hand-editing config.

**Audit actor.** Set `AGENT_KEYCHAIN_ACTOR` on the server/CLI process to label which agent or deployment a request came from; it's recorded with each audit event.

**Rotation.** Long-lived secrets are a liability — the longer a token stays valid, the longer a leaked copy is useful. Set a rotation policy with `--rotate-after <days>` when storing; `agent-keychain list` then shows each credential's age and flags any that are overdue (`ROTATION DUE ⚠`). When it's time, `agent-keychain rotate <name>` prompts for the new secret and swaps it in place, preserving the credential's domains, auth type, and other metadata.

**Audit log.** Every request made through `secure_http_request` is recorded to `~/.agent-keychain/audit.jsonl` (owner-only) — credential name, destination host, method, the allow/block decision, and response status. Secret values, full URLs, and request/response bodies are never written, so the log itself cannot leak a credential. Review it with:

```bash
agent-keychain audit                       # last 20 events
agent-keychain audit --blocked-only        # only denied requests (spot probing / misuse)
agent-keychain audit --credential my-token # filter by credential
agent-keychain audit --suspicious          # group repeated blocks — a probing/misuse signal
```

**Rate limiting.** Cap how often a credential can be used with `store --rate-limit <n>` (requests per minute). Once the limit is hit, further requests are blocked (and audited) until the window clears — bounding how fast a compromised agent can use a token.

**Human-in-the-loop approval.** Mark a sensitive credential `store --require-approval` and it's blocked by default — the agent cannot use it on its own. A human opens a short, explicit window with `agent-keychain grant <name> --for 5m`; outside that window every request (HTTP or `exec`) is denied and audited. `agent-keychain revoke <name>` closes it immediately. This is a time-boxed grant rather than a synchronous prompt, so it works even with a headless MCP server. Approval-gated credentials also **fail closed on auditability**: if the audit log cannot be written, their use (HTTP or `exec`) is refused — a sensitive credential must never be used unaccountably. Ordinary credentials keep best-effort auditing.

### Helper mode: the vault in its own OS account

Everything above runs as *you* — the same account the agent runs as, so an agent that gets as far as running arbitrary code can reach the vault. Helper mode removes that: a daemon under a dedicated unprivileged account (`_agentkeychain` on macOS, `agent-keychain` on Linux) owns the vault, the policy engine, the isolated worker, the gateway listener, the surrogate registry and the audit log. Your processes — the MCP server inside Claude Code, the CLI, the hook — talk to it over a Unix socket whose peer credentials the daemon checks on every connection; nothing in your account holds a key any more.

```bash
agent-keychain helper plan                                  # read what install will do
agent-keychain helper build-wheelhouse ./wheelhouse         # wheels of this exact version (no root)
sudo agent-keychain helper install --wheelhouse ./wheelhouse
sudo agent-keychain helper migrate                          # move user-mode credentials into the helper
agent-keychain helper status
```

One `sudo`, once. The installer creates the account and a client group containing only you, installs the package into a root-owned venv that neither you nor the helper can modify, writes `/etc/agent-keychain/helper.json` (which switches every client into helper mode) and registers a socket-activated, always-warm launchd daemon or systemd service. From then on **helper mode fails closed**: if the daemon is not answering, requests are refused — nothing falls back to a user-mode vault.

Until the human-approval channel of a later stage exists, changes that *widen* what a credential may do go through the administrator path and need `sudo`: `store`/`import`, `rotate`, `grant`, `allow-domain`, widening or clearing `scope`, raising a `budget`, `delete`, `alerts --ack`. Everything that looks or narrows works as you: `list`, `audit`, `alerts`, `keys`, `revoke`, `revoke-key`, tightening `scope`, lowering a `budget`, and every MCP request. The CLI prints the exact `sudo` command when it hits this. Credentials with an `exec` allowlist are not migrated — `exec` hands the full key to a process in your account, which is what the helper exists to prevent — and the helper refuses `exec`/`allow-command` outright.

Honest limits: the helper's vault is a plaintext, account-separated file (a daemon cannot use the macOS data-protection keychain, Apple TN3137); it protects against your account, not against root or a compromised helper. Root-peer `sudo` is a privilege gate, not proof of a human: a passwordless sudo rule the agent can reach removes it. The hook launcher and Claude Code's settings stay in your account and remain editable by code running as you. Windows is not yet supported in helper mode.

### Human approval without sudo (experimental)

With the helper installed, the `sudo` administrator path above is only the bootstrap. Enroll an **approver device** and every decision that needs a human — a per-request or window approval, or a change that widens a credential — is a signature by a key only a human can use:

```bash
agent-keychain approver setup                               # macOS: a P-256 key inside the Secure Enclave,
                                                            #   usable only with Touch ID / Face ID
sudo agent-keychain approver add --label this-mac --public-key ~/.agent-keychain/approver.pub.pem
agent-keychain approval-mode gh-token per-request           # quiet | window | per-request
agent-keychain pending                                      # what is waiting
agent-keychain approve                                      # Touch ID -> signs the helper's challenge
```

How it works: the helper issues a *challenge* — the exact bytes to sign, in a strict versioned text format that names the credential, its policy version, a digest of the effective request (or of the exact administrative change) and a human-readable summary derived from that digest's inputs, with a one-use nonce and an expiry. The approver signs those bytes; the helper verifies the signature against the enrolled key, consumes the challenge once, and only then dispatches the request or applies the change. An agent that runs as you can list pending challenges and cancel them, but cannot approve: it has no biometry. The request the agent made simply waits (up to 90 s) and succeeds when you approve, so no retry dance. `agent-keychain approve-broker` (a user-session loop) posts a desktop notification when something is pending; it never prompts by itself — you decide when to approve, so an agent cannot fatigue you into tapping.

Defaults follow the product principle: LLM calls stay quiet (budgets are the guard), write-capable or destructive credentials should be `window` or `per-request`. The `software` approver kind (Linux, or `--kind software`) runs the same protocol with an Ed25519 key in a file; it is **demo only** — anything running as you can sign with it — and the helper labels it as such. The phone app of a later stage is another approver of the same protocol with an independent screen.

### Split custody: the key is stored whole nowhere (experimental)

With the helper installed, a credential can be **split**: it is XOR-split with a fresh random pad, k1 stays in the helper's vault and k2 goes to a *custodian* — a second machine you own (a Raspberry Pi, a home server, an old laptop) running `agent-keychain custodian serve`. The two talk over TLS 1.3 with both certificates pinned; pairing is you comparing the two fingerprints on the two screens. For one upstream attempt the isolated worker asks the custodian for k2, combines it with k1 in memory, sends the request and exits. The custodian decides on its own: it keeps a mirror of the credential's policy (domains, methods, paths, approval mode, rate), verifies the human approval statement's signature against the approver keys enrolled on it, refuses anything its policy would not allow, logs every decision, and never sees the request's secret.

```bash
# on the second host
agent-keychain custodian init                      # identity; prints its fingerprint
agent-keychain custodian trust helper.crt          # trust the helper's certificate (compare fingerprints!)
agent-keychain custodian serve --listen 0.0.0.0:7443
# on your machine
agent-keychain custody init                        # helper identity; copy helper.crt to the custodian
agent-keychain custody pair --host pi.local --port 7443 --server-cert custodian.crt
agent-keychain split gh-token --custodian <id>
```

Read the label carefully: **split custody at rest; the full token is present during use.** It defeats a stolen disk image or exfiltrated helper state (k1 alone is random bytes), a stolen custodian (k2 alone likewise), and Mac root while the custodian refuses — and it moves policy enforcement to a device the Mac cannot rewrite. It does not defeat a compromised Mac that is granted even one release (it can keep the reassembled bearer token), nor a live memory read of the worker. Closing that is the MPC stage: the custodian's authorize/release protocol is its substrate, and the "combine then send" step is what MPC replaces with jointly producing the TLS record. Credentials with low entropy (passwords) should not be split — their fingerprint, kept for response redaction, would allow offline guessing from a stolen image. If a split credential was ever stored whole before, rotate it at the provider: splitting cannot un-expose the past.

### Headless / CI

The OS keychain isn't available on CI runners or in containers. Select the file
backend so the same policy engine (domain binding, scoping, DLP, audit,
approval) runs anywhere:

```bash
export AGENT_KEYCHAIN_BACKEND=file
export AGENT_KEYCHAIN_STORE=/run/secrets/agent-keychain.json   # 0600 JSON file
agent-keychain store ci-token --type github
```

The file backend stores secrets in an owner-only JSON file — less
protected than a keychain (plaintext on disk), so use it where the runner's
filesystem is already the trust boundary (ephemeral CI). Vault metadata lives
in a `.meta` sidecar next to it, so a metadata-only process (the gateway
daemon) never parses the secrets file; stores from earlier versions are
migrated by the first CLI access (`agent-keychain migrate` does it explicitly). For production secret
managers (HashiCorp Vault, AWS Secrets Manager, 1Password), implement the small
`get`/`set`/`delete` backend interface in `agent_keychain/vault/backends.py` and
select it the same way — those integrations are intentionally not bundled.

### 4. Use as MCP Server (with Claude Code)

Create a `.mcp.json` in the project root:

```json
{
  "mcpServers": {
    "agent-keychain": {
      "command": "./venv/bin/python",
      "args": ["-m", "agent_keychain.mcp_server.server"]
    }
  }
}
```

Then start Claude Code in this directory:

```bash
claude
```

Then use the exposed tools:
- `check_connection` — Verify the keychain is active
- `list_available_credentials` — See stored credential names (no secrets)
- `secure_http_request` — Make authenticated API calls through the proxy
- `safe_read_file` — Read files with automatic credential redaction
- `scan_file_for_secrets` — Check if a file contains credentials before reading

### 5. Run the PoC demos

Before/after comparison demos (run locally):

```bash
python poc/demo_credential_guard.py     # File read: exposed vs redacted
python poc/demo_memory_scrubbing.py     # Memory: lingering vs zeroed
python poc/demo_token_expiry.py         # Token: permanent vs auto-expired
python poc/demo_process_isolation.py    # Process: shared vs isolated
python poc/demo_end_to_end.py           # Full lifecycle: all protections together
python poc/benchmark_attacks.py         # Adversarial scorecard: naive proxy vs Agent Keychain
```

The end-to-end demo walks a single credential through discovery, storage with a
least-privilege policy, blocked misuse (exfil / out-of-scope / smuggling / rate
limit), a legitimate request passing every guard, the audit trail, and rotation
— all locally with fake secrets and no network calls.

The benchmark runs a battery of prompt-injection / exfiltration attacks
(exfil to an attacker host, domain lookalikes, method/path escalation, secret
smuggling in body and URL, HTTP downgrade, response-side token leak) and prints
a quantified before/after scorecard — a naive inject-and-forward proxy leaks
every one; Agent Keychain blocks them all. The same scenarios are asserted in
`tests/test_adversarial.py`.

**Live end-to-end test (opt-in).** Everything above runs offline. To verify
the zero-exposure property against the real GitHub API — a genuine network
round trip through the policy gauntlet, the isolated subprocess, and response
DLP — run:

```bash
AGENT_KEYCHAIN_E2E_GITHUB_TOKEN=$(gh auth token) pytest tests/test_live_github.py -v
```

`GET /user` is used as the probe because it rejects unauthenticated requests,
so a 200 proves the token really was injected — and the test then asserts the
token appears nowhere the agent can see: not in the tool's return value, not
in the credential listing, not in the audit log. The module is skipped when
the variable is unset, so CI never makes network calls.

Attack simulation demos (run in Docker):

```bash
# Build the simulated developer environment
docker build -t agent-keychain-poc .

# PoC #1: Credential scanner — shows how easily agents find secrets
docker run --rm agent-keychain-poc python3 poc/credential_scanner.py

# PoC #2: Live LLM exposure demo (requires API key, passed via env)
docker run --rm -e ANTHROPIC_API_KEY agent-keychain-poc \
    python3 poc/agent_credential_exposure.py
```

## Project Structure

```
agent-keychain/
├── agent_keychain/
│   ├── vault/                 # OS keychain-backed credential store
│   │   ├── keychain_vault.py  # Store/retrieve/rotate + metadata
│   │   ├── secure_string.py   # Memory scrubbing via ctypes
│   │   ├── domain_policy.py   # Per-credential allowed-domain matching
│   │   ├── request_scope.py   # HTTP method + path allowlists
│   │   ├── command_policy.py  # exec command allowlist matching
│   │   ├── approval.py        # Human-in-the-loop grant windows
│   │   ├── backends.py        # Pluggable storage (keychain / file / CI)
│   │   └── rotation.py        # Rotation age / overdue policy
│   ├── mcp_server/            # MCP server for AI agent integration
│   │   └── server.py          # Enforces domain/scope/smuggling/rate-limit
│   ├── guard/                 # Credential detection and redaction engine
│   │   ├── credential_guard.py
│   │   └── env_scanner.py     # Find secrets living outside the vault
│   ├── proxy/                 # Process-isolated credential handling
│   │   ├── isolated_request.py  # Short-lived subprocess for HTTP
│   │   └── process_pool.py      # Subprocess spawner
│   ├── helper/                # Helper mode: the vault in its own OS account
│   │   ├── daemon.py          # Socket-activated event loop: control socket + gateway
│   │   ├── service.py         # Operations on vault/registry/audit
│   │   ├── authz.py           # User peer vs root peer, by effective permission
│   │   ├── peer.py            # Kernel peer credentials (SO_PEERCRED / LOCAL_PEERCRED)
│   │   ├── protocol.py        # Length-prefixed JSON frames
│   │   ├── client.py / proxy.py  # Clients: MCP, CLI, hook; fail-closed mode detection
│   │   ├── install.py         # Account, dirs, root-owned venv, launchd/systemd units
│   │   ├── approval.py        # Challenges, statements, approver keys, verification
│   │   └── migrate.py         # Root coordinator + user exporter
│   ├── approvers/             # Device-side signers: Secure Enclave (Swift/CryptoKit), software (demo)
│   ├── custody/               # Split custody: certs/pinning, custodian daemon, release protocol, worker combine
│   ├── policy.py              # The request gauntlet shared by MCP and helper
│   ├── gateway/               # Local gateway: surrogate keys for third-party tools
│   │   ├── server.py          # Loopback listener: auth, policy, relay, accounting
│   │   ├── worker.py          # Isolated per-request worker that holds the real key
│   │   ├── dlp_stream.py      # Fingerprint-based streaming redaction (SSE-aware)
│   │   ├── registry.py        # SQLite: surrogate bindings, budget reservations, alerts
│   │   ├── profiles.py        # Per-provider defaults, endpoints, price estimates
│   │   ├── service.py         # launchd / systemd socket activation
│   │   └── sweep.py           # Find other copies of a registered value
│   ├── hooks/                 # Credential guard hook for Claude Code (PreToolUse + PostToolUse)
│   │   └── credential_guard.py
│   ├── audit/                 # Append-only audit log of credential usage
│   │   └── audit_log.py       # record / rate-limit counts / anomaly summary
│   ├── logging/               # Structured logging (secrets never logged)
│   │   └── logger.py
│   ├── exec_runner.py        # exec wrapper: inject secret into a subprocess
│   └── cli.py                # Unified CLI entry point
├── tests/                     # Unit and integration tests
├── poc/                       # Proof of Concept demos
│   ├── credential_scanner.py  # PoC #1: Credential exposure scanner
│   ├── agent_credential_exposure.py  # PoC #2: Live LLM exposure demo
│   ├── demo_credential_guard.py     # Before/after: file redaction
│   ├── demo_memory_scrubbing.py     # Before/after: memory zeroing
│   ├── demo_token_expiry.py         # Before/after: TTL auto-deletion
│   ├── demo_process_isolation.py    # Before/after: subprocess isolation
│   ├── demo_end_to_end.py           # Full lifecycle: all protections together
│   └── fake_credentials/            # Simulated developer credential files
├── .github/workflows/         # CI (test.yml) + manual PyPI release (release.yml)
├── pyproject.toml             # Package configuration
├── Dockerfile                 # Simulated developer environment for PoCs
└── requirements.txt
```

## Security Design

Agent Keychain implements defense-in-depth against credential exposure in AI agent environments:

| Layer | Defense | Threat Mitigated |
|-------|---------|-----------------|
| **Vault** | OS keychain encryption | Credentials stored in plaintext files |
| **Domain Binding** | Per-credential allowed-domain enforcement | Token exfiltration to attacker-controlled endpoints |
| **Request Scoping** | Per-credential HTTP method + path allowlist | Over-broad use of a credential (least privilege) |
| **Smuggling Guard** | Scan of outbound URL/body for credentials | Exfiltrating a second secret via an allowed host |
| **No-Redirect Proxy** | Credential-bearing requests never follow 3xx redirects | An allowed host bouncing the token to another host (urllib copies Authorization on redirect) |
| **Split Custody** | XOR shares across the helper and a user-owned custodian; per-attempt release after the custodian's own policy and approval checks | Stolen Mac image / helper state, stolen custodian, Mac root without the custodian's cooperation |
| **Signed Approval** | Helper-issued one-use challenges signed by a Secure Enclave key under biometry; approvals bind to the exact request/change digest | An agent approving its own requests, replaying or swapping an approval, or needing sudo for every widening change |
| **Helper Account** | Vault, policy, worker, gateway and audit run under a separate OS account; peer-UID-checked socket; widening changes need root | Arbitrary code in the agent's account reaching the vault |
| **Local Gateway** | Tools get a loopback-only surrogate; an isolated worker injects the real key | A third-party tool (or its dependency) exfiltrating the key it was given |
| **Spend Budget** | Per-credential daily token / estimated-USD caps, reserved before dispatch | A runaway or malicious tool burning the account |
| **Streaming DLP** | Fingerprint-based redaction across SSE events | A provider echoing a registered secret back into a tool |
| **Response DLP** | Redaction of secrets in API responses | Secrets (e.g. freshly issued tokens) leaking back to the agent |
| **Credential Guard** | Pattern-based redaction | Secrets leaking into LLM context window |
| **Hook Enforcement** | Path-blocklist + content scan on reads | Agent reading credential files directly |
| **Output Redaction** | PostToolUse hook rewrites tool output (fingerprints, shapes, entropy heuristic) | A secret reaching the context through any command's output |
| **Vault Access Guard** | Hook blocks keychain/vault read-out commands | Agent bypassing the proxy to read a secret from the vault |
| **Emitter Guard** | Hook blocks credential-printing commands (`gh auth token`, ...) and env-var hunting | A benign agent putting a secret into its own context while "checking the setup" |
| **Self-Protection** | Hook blocks edits to itself, its registration, and `agent-keychain uninstall` | A blocked agent "helpfully" disabling the guard to get unstuck |
| **Memory Scrubbing** | ctypes-based zeroing after use | Credentials lingering in process memory |
| **Process Isolation** | Short-lived subprocess for HTTP | Long-lived process accumulating secrets |
| **Token Expiry** | TTL-based auto-deletion | Stolen credentials remaining valid indefinitely |
| **Rotation Policy** | Age tracking + overdue flagging + in-place rotation | Long-lived secrets accumulating exposure |
| **Audit Log** | Append-only record of every credential use | Undetected misuse / exfiltration attempts |
| **Rate Limiting** | Per-credential requests-per-minute cap | Rapid bulk use by a compromised agent |
| **Command Allowlist** | `exec` deny-by-default command binding | A non-HTTP credential being injected into arbitrary commands |
| **Approval Grants** | Human-opened time-limited use windows | Autonomous use of a sensitive credential without sign-off |
| **OS Sandbox (exec)** | `sandbox-exec` denies credential-file reads (macOS) | An exec'd command pulling other secrets off disk |

### Performance

The per-request subprocess — the mechanism that keeps secrets out of the
long-lived server's memory — costs about **95 ms median** per brokered call
on an Apple-silicon Mac (fork + interpreter start + vault load + re-run
policy checks; measured with `python poc/measure_overhead.py`, no network).
The in-process policy gauntlet alone is ~1.5 ms. The isolation cost is paid
once per authenticated call, next to a network round trip of the same order
of magnitude — the right trade for a desktop workflow. At scale, pooled
pre-warmed workers would amortize it, at the price of having to prove
per-request memory hygiene instead of getting it from process exit.

### Threat Model & Limitations

Agent Keychain protects against credential exposure through the **LLM context window** and **process memory** of AI coding agents. It does **not** protect against:

- **Browser session token theft** — Session cookies for web-based AI apps (ChatGPT, Claude) are managed by the browser. Protecting these requires vendor-side changes such as storing tokens in a secure enclave. See [AIKatz — Attacking AI Desktop Apps for Fun & Profit (RSA Conference 2026)](https://www.lumia.security/blog/aikatz) for research on this attack vector.
- **Kernel-level attacks** — An attacker with root/kernel access can bypass all userspace protections.
- **Prompt injection via external content** — If an agent processes malicious input that instructs it to exfiltrate data through side channels.

## References

- [AIKatz — Attacking AI Desktop Apps for Fun & Profit](https://www.lumia.security/blog/aikatz) (RSA Conference 2026) — Research on extracting authentication tokens from AI desktop app process memory. Agent Keychain's memory scrubbing and process isolation features are designed to mitigate this class of attacks.
- [MITRE ATLAS — AML.CS0036](https://atlas.mitre.org/studies/AML.CS0036) — MITRE case study on AI application credential theft.
- [Model Context Protocol](https://modelcontextprotocol.io/) — The protocol used by Agent Keychain to expose secure tools to AI agents.

## License

MIT
