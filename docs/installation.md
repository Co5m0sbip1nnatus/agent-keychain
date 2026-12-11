# Installation

## Install

```bash
curl -fsSL https://github.com/Co5m0sbip1nnatus/agent-keychain/releases/latest/download/install.sh | sh
```

Requirements: macOS 12 or later, Apple silicon or Intel, and an account that may administer the Mac.

To read the script before running it, download it first:

```bash
curl -fsSLO https://github.com/Co5m0sbip1nnatus/agent-keychain/releases/latest/download/install.sh
less install.sh
sh install.sh
```

## What the installer does

**As you**

1. Downloads two files into a temporary folder: a standalone Python and the Agent Keychain bundle for your Mac's processor.

**As root, after asking for your password once**

2. Copies both files into a folder only root can enter and checks their SHA-256 there against the values written into the installer. If either differs, nothing is installed.
3. Installs that Python under `/Library/Application Support/agent-keychain/python`.
4. Creates the account `_agentkeychain`, which will own your keys, and a group containing only you, which may talk to the vault.
5. Installs the code into a root-owned environment that neither you nor the vault's account can change.
6. Registers the vault as a system service, so it starts with the Mac.
7. Puts **Agent Keychain** in `/Applications` and opens it.

The root step is passed to `sudo` as text with a fixed environment and uses only system commands by their full path. Nothing already on your Mac (your own Python, pip packages, shell settings) is run as root.

## What is where

| Path | What | Owner |
|---|---|---|
| `/Applications/Agent Keychain.app` | The app | root |
| `/Library/Application Support/agent-keychain/versions/<version>` | The code | root |
| `/Library/Application Support/agent-keychain/python` | The Python it runs on | root |
| `/Library/Application Support/agent-keychain/state` | Your keys, their rules, the record | `_agentkeychain`, no one else may enter |
| `/Library/Application Support/agent-keychain/run` | The socket your account uses to ask the vault | vault and your group |
| `/Library/LaunchDaemons/com.agent-keychain.helper.plist` | The service definition | root |
| `/etc/agent-keychain/` | Two small settings files | root |

In your own account the app adds only what an agent needs to find the vault: one entry in each agent's settings, and for Claude Code the guard hook. The **Agents** tab shows and removes these.

## Update

Run the install command again. The new version is installed next to the old one and switched to; keys, rules and the record are kept. The **Status** tab says so when the app is newer than the running vault.

## Remove

In the app: **Status → Remove Agent Keychain**. It asks for your administrator password, then:

1. stops the vault and removes its service definition;
2. deletes the code, the Python and the app;
3. takes Agent Keychain out of your agents' settings, including the Claude Code guard.

Your stored keys are kept by default, readable only by the vault's account, and return when you install again. To delete them as well, tick **Also delete the stored keys** and type `DELETE`. Deleted keys cannot be recovered; make sure you can create new ones at each service.

If the app will not open, the command line does the same: `sudo agent-keychain helper uninstall`, with `--purge` to delete the keys.

## Other systems

Linux, and Macs where you prefer to build from source, are covered in [Command line](command-line.md).
