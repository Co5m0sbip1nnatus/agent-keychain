# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Agent Keychain, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email: jeehoohwang@gmail.com

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact

You will receive a response within 48 hours.

## Scope

The following are in scope:
- A stored key, or part of one, reaching the agent's account, its context or a log
- A request with a stored key leaving for a domain, method or path its rules do not allow
- A rule being loosened, or a key added, replaced or re-enabled, without a human's approval
- Bypass of the guard hook or of redaction in responses and tool output
- The installer or the in-app removal doing anything as root beyond what they describe

## What is and isn't guaranteed

The guarantees are of different strengths. They are listed separately on
purpose: one blanket claim would overstate the weakest of them.

"The vault" below is what the macOS installer sets up (called helper mode on
the command line): a daemon under its own OS account. Running without it
(user mode, `pip install` only) is covered at the end.

### Structural: holds without anything having to behave well

- **The agent's account holds no key.** The vault, the policy decision, the
  worker that sends a request, the gateway and the record live under a
  separate OS account. The agent's account can only ask over a socket whose
  peer the kernel identifies. If the vault is not answering, requests are
  refused; nothing falls back to a store in your account.
- **The agent does not receive the key.** A request is sent by a short-lived
  worker inside the vault's account. No tool returns a secret and no command
  or screen shows one; the code path does not exist. Responses are redacted
  for registered keys before they are returned.
- **A key goes only where its rules allow.** Domain, method, path and rate are
  checked before the key is read. Requests carrying a key never follow
  redirects, and a request whose URL or body contains what looks like another
  key is refused.
- **Widening needs a human.** Adding or replacing a key, switching a key back
  on, adding a domain, loosening a scope, raising a limit, shortening how long
  records are kept: each is executed only after a signature by an enrolled
  approver key over a one-use challenge that names the exact change. On a Mac
  that key lives in the Secure Enclave and signs only after Touch ID or your
  password. Narrowing takes effect at once and needs no approval.
- **A tool using a stand-in key never receives the real one.** A stand-in maps
  to a key only inside the gateway on this machine. What the tool can do is
  use the key within its rules and limits; those limits are the defence
  against a malicious tool, and the daily dollar limit is an estimate.
- **Split custody (experimental): nothing stored holds the whole key.** Each
  of two machines holds a random-looking share. The key is whole only inside
  the worker during one request; a compromised machine that obtains one
  release can keep it.

### Best-effort: reduces exposure, is not a boundary

- **Finding and removing copies.** The app searches shell start-up files and
  dotenv-style files, and looks for other copies of a stored key by
  fingerprint. It recognises `NAME=value` forms and known key shapes; a key
  in an unusual format, in shell history, in another tool's settings or in a
  file it may not read is not found. Removal rewrites the file in place and
  keeps no backup.
- **The guard hook (Claude Code).** It blocks reads of key files and commands
  that print a secret, and redacts registered keys, known key shapes and
  high-entropy values under secret-looking names from tool output. It matches
  on text, so an agent that is deliberately trying can get around it. With
  the vault in its own account this protects keys that are *not yet* in the
  vault; the ones in it do not depend on the hook.
- **What the record says about who and why.** The process and session come
  from the kernel and macOS. The project and the stated purpose come from the
  agent and are shown as such. They identify the process that connected, not
  who controlled it.

## Known limitations

- **Root, the kernel and the vault's own account are outside the boundary.**
  The vault's store is a file protected by account separation; a daemon cannot
  use the macOS data-protection keychain. Anyone with root on the machine can
  read it. An administrator password typed into a prompt an agent raised is
  root: read what a password dialog says before answering it.
- **Misuse inside the rules is not prevented.** An agent allowed to call a
  host with a key can make any call the rules permit. Scope methods and
  paths, set a rate limit, and require approval for keys that can do damage.
- **The approval is shown in your account.** The summary you approve is
  produced by the vault from the request's own fields, but it is displayed by
  a program running as you. A compromised session could show a misleading
  description next to a genuine prompt.
- **The app in /Applications is root-owned, but an administrator can replace
  it.** macOS lets members of the admin group change the contents of
  `/Applications`. The code the vault itself runs is under
  `/Library/Application Support/agent-keychain` and is not affected; a
  replaced app could still show you false information.
- **Settings in your account stay editable by code running as you.** The
  agent registrations and the guard hook's entry in Claude Code's settings
  can be removed by an agent. That stops the agent from using the vault; it
  does not open the vault. The app reports registrations that are missing or
  overridden.
- **A key that was exposed before stays exposed.** Moving a key into the vault
  does not withdraw copies an agent, a log or a backup already has. Replace it
  at the service.
- **Records can be deleted by policy.** If you set a retention period, older
  records are removed for good. Shortening the period needs approval;
  the removal itself is noted in the record.
- **Tool-output redaction cannot unsee.** It changes what the model receives;
  the tool has already run, and local telemetry may have kept the original.
- **The software approver is a demonstration.** Its key is a file in your
  account. It exercises the protocol and proves no human presence.

### Without the separate-account vault (user mode)

Installed with `pip` alone, keys sit in your OS keychain or a file, reachable
by anything running as you. The agent still does not *receive* a key through
any tool, and the rules still apply to every request through the proxy, but a
hostile agent that runs arbitrary code can read the store directly. The hook
raises the cost of that and cannot prevent it. `exec`, available only in this
mode, hands a key to a command the agent chose; its allowlist limits which
commands, and `--sandbox` (macOS) denies a fixed list of file reads without
restricting the network. Use this mode where the machine itself is the
boundary, such as a disposable CI runner.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.0.x   | Yes       |
| < 2.0   | No        |
