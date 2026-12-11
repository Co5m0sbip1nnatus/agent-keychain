# Agent Keychain

[![Tests](https://github.com/Co5m0sbip1nnatus/agent-keychain/actions/workflows/test.yml/badge.svg)](https://github.com/Co5m0sbip1nnatus/agent-keychain/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Let your AI agent use your API keys without ever holding them.**

A Mac app that keeps your keys in a vault your coding agent can use but cannot open.

https://github.com/user-attachments/assets/028e1b96-364c-4d12-8c3f-c496d99ce628

## The problem

A coding agent works as you. It can read every key in your files and environment, and one poisoned web page is enough to make it send a key somewhere else. Asking it not to look does not work.

## How it works

![The agent asks the vault. The vault checks your rules, adds the key and sends the request. Anything else is refused.](docs/images/how-it-works.svg)

| | |
|---|---|
| **Out of reach** | Keys live under a separate macOS account. Nothing running as you can read them. |
| **Only where you said** | Each key is tied to the domains you allow. Anything else is refused. |
| **You approve** | Adding a key or loosening a rule takes Touch ID or your password. An agent can ask, not approve. |
| **Nothing unseen** | Every request is recorded: which key, which agent, where to, and why. |

## Install

```bash
curl -fsSL https://github.com/Co5m0sbip1nnatus/agent-keychain/releases/latest/download/install.sh | sh
```

macOS 12 or later. This is the only time you need Terminal: the app then sets up your agent (Claude Code, Codex or Cursor) and moves your keys in.

## See what your agent does

![The Monitoring tab: allowed and blocked requests over seven days](docs/images/monitoring.png)

<details>
<summary>More screens</summary>

**Keys**: where each key may go, and its rules

![The Keys tab, with one key's rules open](docs/images/keys.png)

**Status**: the vault, approval, and removal

![The Status tab](docs/images/status.png)

</details>

## Under the hood

| Decision | Why |
|---|---|
| A separate OS account, not the keychain | What your own tools can read from your keychain, an agent running as you can read too. Another account's files it cannot. |
| Less is instant, more is signed | Narrowing a rule never needs a prompt, so the safe move is always free. Widening needs a signature. |
| Approval signed in the Secure Enclave | The vault issues a one-use challenge naming the exact change. Signing takes Touch ID or your password, so an agent cannot approve itself. |
| One process per request | The key is read by a worker that sends one request and exits. No long-lived process holds it. |
| A checked installer | Everything installed as root is verified by SHA-256 first and ends up owned by root. |

543 tests, run on macOS and Linux. More in [How it works](docs/how-it-works.md).

## Limits

It does not stop misuse inside the rules you set, find every stray copy of a key, or protect against root. The full list is in [SECURITY.md](SECURITY.md).

## Documentation

[Using the app](docs/using-the-app.md) · [How it works](docs/how-it-works.md) · [Installation](docs/installation.md) · [Security](SECURITY.md) · [Command line](docs/command-line.md) · [Development](docs/development.md)

## License

[MIT](LICENSE)
