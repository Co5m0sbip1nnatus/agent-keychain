# Command line

On a Mac the app does everything most people need, and [the README](../README.md) covers it. This page is for what the app does not cover: Linux and headless machines, third-party tools that read a key from a file, running commands with a key, and split custody.

Every command is `agent-keychain <command>`; `agent-keychain <command> --help` lists its options.

## Two ways to run

| | Separate-account vault ("helper mode") | Same-account vault ("user mode") |
|---|---|---|
| Where keys live | A daemon under its own OS account (`_agentkeychain` on macOS, `agent-keychain` on Linux) | Your OS keychain, or a file you choose |
| Can code running as you read a key? | No | Yes. The guard makes it harder; it is not a boundary |
| How you get it | The macOS installer, or `helper install` below | `pip install`, nothing else |
| If the vault is not answering | Requests are refused. Nothing falls back to user mode | — |

The macOS installer sets up helper mode. Use user mode only where the machine itself is the boundary, such as a throwaway CI runner.

## Install from source

```bash
git clone https://github.com/Co5m0sbip1nnatus/agent-keychain.git
cd agent-keychain
pip install -e .
```

That gives you user mode. For helper mode on Linux, or on a Mac without the installer:

```bash
agent-keychain helper plan                                  # read what install will do
agent-keychain helper build-wheelhouse ./wheelhouse         # wheels of this exact version (no root)
sudo agent-keychain helper install --wheelhouse ./wheelhouse
sudo agent-keychain helper migrate                          # move user-mode keys into the helper
agent-keychain helper status
```

The installer creates the account and a client group containing only you, installs the package into a root-owned environment that neither you nor the helper can modify, writes `/etc/agent-keychain/helper.json` (which switches every client into helper mode) and registers a launchd daemon or systemd service.

## Keys

```bash
agent-keychain store github-personal --type github --description "Personal access token"
```

The secret is prompted for, never passed as an argument. For known service types (`github`, `aws`, `stripe`, `openai`, `anthropic`, …) the allowed domain is filled in; for others you are asked once.

```bash
--auth-type bearer|basic|api-key   # how the key is sent (default: bearer)
--ttl 3600                         # expire after N seconds
--allowed-domain api.github.com    # repeatable; a suffix covers subdomains
--allow-any                        # sendable to any host (use with care)
--rotate-after 90                  # flag as overdue after N days
--allowed-method GET               # repeatable; default: any
--allowed-path '/repos/*'          # repeatable; default: any
--rate-limit 60                    # requests per minute; default: unlimited
--require-approval                 # blocked until a human opens a window (agent-keychain grant)
```

```bash
agent-keychain list                                    # keys, domains, rotation status
agent-keychain rotate my-token                         # replace the secret, keep the rules
agent-keychain scope my-token --allowed-method GET     # restrict methods/paths
agent-keychain allow-domain my-token --allowed-domain api.example.com
agent-keychain delete my-token
agent-keychain grant my-token --for 5m                 # open a window for a --require-approval key
agent-keychain revoke my-token                         # close it now
agent-keychain audit                                   # recent requests
agent-keychain audit --blocked-only                    # only refused ones
agent-keychain audit --suspicious                      # repeated refusals, grouped
agent-keychain doctor                                  # check that every layer is wired up
```

In helper mode, anything that looks or narrows works as you. Anything that widens (adding or replacing a key, adding a domain, loosening a scope, raising a limit, deleting) needs a human: an approval signed on this machine if an approver is enrolled, otherwise `sudo`. The command prints what it needs.

## Agents

```bash
agent-keychain register-mcp            # write .mcp.json for Claude Code in this project
agent-keychain register-mcp --cursor   # write .cursor/mcp.json
agent-keychain install                 # Claude Code guard hook
agent-keychain uninstall
```

The tools an agent gets:

- `secure_http_request` — make a request with a stored key; the agent states a purpose and never sees the key
- `list_available_credentials` — names and rules, no secrets
- `safe_read_file` — read a file with keys redacted
- `scan_file_for_secrets` — check a file before reading it
- `check_connection`

The guard hook runs at two moments in Claude Code. Before a tool runs, it blocks reads of key files and commands whose output is a secret. After a tool runs, it replaces registered keys (recognised by fingerprint), known key shapes and high-entropy values under secret-looking names with `[REDACTED]` before the model sees them.

## Approval

```bash
agent-keychain touchid on|off                    # macOS: approve with Touch ID / Mac password
agent-keychain approval-mode gh-token per-request   # quiet | window | per-request
agent-keychain pending                           # what is waiting
agent-keychain approve                           # sign the helper's challenge
agent-keychain deny <id>
```

The helper issues a challenge: the exact bytes to sign, naming the key, its policy version, a digest of the request or change and a readable summary, with a one-use nonce and an expiry. The approver signs; the helper verifies against the enrolled key, consumes the challenge once, and only then acts. On macOS the signing key lives in the Secure Enclave and needs Touch ID or your password. An agent running as you can list and cancel pending challenges; it cannot sign one. A waiting request simply continues when you approve, for up to 90 seconds.

The `software` approver (`approver setup --kind software`, the only kind on Linux) runs the same protocol with a key in a file. Anything running as you can sign with it: it is for trying the protocol, not for protection.

## Finding and moving keys

```bash
agent-keychain scan                                    # what is exposed: place and type, never the value
agent-keychain import --from-file app-config --scrub   # move into the vault and rewrite the file
```

`--scrub` rewrites the file in place and keeps no backup: a backup would hold the secret the rewrite removed. LLM API keys are replaced by a stand-in key (below); everything else by a marker.

## Stand-in keys for third-party tools

A tool that needs an OpenAI, Anthropic or OpenRouter key normally receives it in full. The gateway gives the tool a stand-in that only works on this machine, and points it at a local listener:

```
tool ──(stand-in, 127.0.0.1)──▶ agent-keychain gateway ──(real key)──▶ api.openai.com
```

`import --scrub` sets this up: the file keeps its variable names, the value becomes a stand-in (`sk-akc-…`, `sk-ant-akc-…`), and an `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` line is added, which the official SDKs honour. Per request the gateway checks the stand-in, enforces the key's rules and the service limits, has an isolated worker add the real key, and streams the answer back with any registered secret redacted.

```bash
agent-keychain gateway status            # listener and base URLs
agent-keychain keys                      # stand-ins issued, today's usage
agent-keychain verify -- my-tool --flag  # run a tool and confirm it went through the gateway
agent-keychain revoke-key sk-akc-abc123  # cut one tool off; the real key stays valid
agent-keychain alerts                    # budget warnings, unknown models
agent-keychain budget openai-api-key --daily-usd 20 --daily-tokens 2000000
```

Defaults: an estimated $5 and 250k tokens per day per key, 20 requests per minute per stand-in, 32k output tokens per request. `budget <name>` shows and changes them; `--reset` restores the defaults.

Limits: a tool that hard-codes its endpoint or ignores the base-URL variable cannot be covered (`verify` tells you). The dollar figure is an estimate from a price table, not a billing guarantee. Do not bind the listener to anything but loopback.

## Running a command with a key (user mode only)

```bash
agent-keychain store aws-prod --type aws --allow-any --allowed-command aws
agent-keychain exec --credential aws-prod --env AWS_SECRET_ACCESS_KEY -- aws s3 ls
```

`exec` puts a stored secret into a subprocess's environment, or a `{secret}` placeholder in its arguments, and redacts the output. A key can only be used with commands on its allowlist, which is empty by default.

The agent still chooses the command, so an allowed binary could be talked into leaking the key. That is why helper mode refuses `exec` outright: it would hand the whole key to a process in your account. On macOS, `--sandbox` additionally denies the command reads of well-known key files, and refuses to run if the sandbox is unavailable.

## Headless and CI

Where no OS keychain exists, select the file backend:

```bash
export AGENT_KEYCHAIN_BACKEND=file
export AGENT_KEYCHAIN_STORE=/run/secrets/agent-keychain.json   # owner-only JSON file
agent-keychain store ci-token --type github
```

The file holds secrets in plain text, so use it where the runner's filesystem is already the boundary. For a secret manager (HashiCorp Vault, AWS Secrets Manager, 1Password), implement the small `get`/`set`/`delete` interface in `agent_keychain/vault/backends.py`; none is bundled.

## Split custody (experimental)

With the helper installed, a key can be split in two: one share stays in the helper's vault, the other goes to a custodian, a second machine you own running `agent-keychain custodian serve`. They talk over TLS 1.3 with both certificates pinned. For one request the worker asks the custodian for its share, combines the two in memory, sends the request and exits. The custodian keeps its own copy of the key's rules, checks the approval signature itself, and logs every decision.

```bash
# on the second machine
agent-keychain custodian init
agent-keychain custodian trust helper.crt          # compare fingerprints on both screens
agent-keychain custodian serve --listen 0.0.0.0:7443
# on your machine
agent-keychain custody init
agent-keychain custody pair --host pi.local --port 7443 --server-cert custodian.crt
agent-keychain split gh-token --custodian <id>
```

What this gives: a stolen disk image or helper state holds only random bytes, and so does a stolen custodian. What it does not: the whole key exists in the worker during a request, so a compromised machine that is granted one release can keep it. If a key was ever stored whole, rotate it at the service after splitting.

## Environment

| Variable | Meaning |
|---|---|
| `AGENT_KEYCHAIN_BACKEND`, `AGENT_KEYCHAIN_STORE` | File backend, above |
| `AGENT_KEYCHAIN_ACTOR` | A label recorded with each request in user mode. Self-reported |
| `AGENT_KEYCHAIN_CA_BUNDLE` | Extra root certificates to trust for outbound requests, in addition to the system's |
