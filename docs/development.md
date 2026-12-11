# Development

## Build and test

```bash
git clone https://github.com/Co5m0sbip1nnatus/agent-keychain.git
cd agent-keychain
python3 -m venv venv
./venv/bin/pip install -e ".[dev,app]"
./venv/bin/pytest
```

Python 3.10 or later. The tests use fake keys only, make no network calls, and need no privileges. CI runs them on macOS and Linux.

Run the app from the source tree:

```bash
./venv/bin/agent-keychain app    # its own window
./venv/bin/agent-keychain ui     # a browser tab
```

Without an installed vault this runs in user mode: keys are stored in your OS keychain and approval is unavailable. To develop against the real thing, install the vault from your tree (see [Command line](command-line.md)).

## Layout

```
agent_keychain/
├── helper/        The vault: daemon, operations, who may do what, installer
│   ├── daemon.py      event loop on the control socket and the gateway port
│   ├── service.py     operations on keys, rules, the record
│   ├── authz.py       which operations are immediate, signed, or root-only
│   ├── approval.py    challenges, signatures, approver keys
│   ├── peer.py        who is on the other end of the socket, from the kernel
│   └── install.py     account, folders, service, app bundle, removal
├── policy.py      The checks every request passes, in one place
├── vault/         Storage, rules per key (domains, scope, rate, approval)
├── proxy/         The short-lived worker that sends one request with a key
├── gateway/       Stand-in keys for third-party tools, limits, streaming redaction
├── audit/         The record: writing, reading, retention
├── ui/            The app: local server, page, set-up, finding copies in files
├── mcp_server/    The tools agents call
├── hooks/         The Claude Code guard
├── guard/         Recognising keys in text
├── approvers/     Signers: Secure Enclave (Swift) and a software demo
├── custody/       Split custody (experimental)
└── cli.py         The command line
scripts/           Installer template, bundle builder, app icon
tests/
```

## Building the installer

```bash
python scripts/build_bundle.py bundle out            # bundle for this Mac's processor
python scripts/build_bundle.py installer out --arm64 <sha256> --x86_64 <sha256>
```

The **Build macOS installer** workflow does this for both processors and attaches the bundles and `install.sh` to a release. Published releases of this repository cannot be changed, so the order is:

1. Push the tag (`v<version>`, matching `pyproject.toml`).
2. Create a **draft** release for that tag.
3. Run **Build macOS installer** with the tag.
4. Check the three files on the draft, then publish it.

Each bundle carries a build provenance attestation: `gh attestation verify <file> --repo Co5m0sbip1nnatus/agent-keychain` shows it was built by that workflow from that commit.

## Conventions

- No test, fixture or example contains a real key.
- A secret is never an argument, a log line, an error message or a return value. New code paths that touch one belong in the vault's account, not the user's.
- Anything that lets a key do more must go through approval; see `helper/authz.py`.
