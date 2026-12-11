# Using the app

## First run

The app walks you through three steps the first time it opens.

| Step | What happens |
|---|---|
| **Turn on approval** | From then on, anything that allows more is confirmed by you with Touch ID or your Mac password. Asks for your administrator password once. |
| **Set up your agent** | One click each for Claude Code, Codex and Cursor. Every new session, in any project, can then use the vault. Sessions already open need a restart. |
| **Bring in your keys** | The app looks for keys in your shell settings and `.env` files and lists what it found, by name and place, never by value. Choose which to move. Each one is taken out of its file, so the vault holds the only copy. |

Taking a key out of its file has no undo, and no backup is kept. A program that read the key from that file stops working until it uses Agent Keychain. You can untick the option and leave the files as they are, but a key that stays in a file stays readable by an agent.

## Working with an agent

Ask for what you need. When a task needs a key, the agent asks the vault and says why:

> **You:** Create a GitHub repository for this project and push it.
>
> **Agent → vault:** `POST api.github.com/user/repos` with `github-prod`, "Create the repository for the new site."
>
> **Vault:** allowed. The request is sent with the key; the agent gets the answer without it.

If the request breaks a rule, the vault refuses and tells the agent which rule. If the key needs your approval, the request waits until you give it in the app.

## Keys

![The Keys tab, with one key's rules open](images/keys.png)

**Add Key** takes a name, the service, the value and the allowed domains. For well-known services the domain is filled in. The value goes straight to the vault and is never shown again.

Open a key to:

| | |
|---|---|
| **Domains, methods, paths, rate limit** | Edit where and how the key may be used. Allowing less applies at once; allowing more asks for your approval. |
| **Allow requests with this key** | Switch a key off without deleting it. Switching it back on asks for approval. |
| **Require my approval to use** | For every request, or once every 30 minutes. |
| **Replace the value** | After you renewed the key at the service. Name, rules and history stay. |
| **Check for copies in my files** | Finds the same value elsewhere under your home folder and removes it from the files you choose. |
| **View Activity** | This key's requests in Monitoring. |

## Monitoring

![The Monitoring tab: allowed and blocked requests over seven days](images/monitoring.png)

Every request, newest first: the key, the destination, the agent and project, the reason the agent gave, and the result.

- **Blocked** rows say which rule stopped the request. A burst of refusals is called out at the top.
- **Allowed** rows that the service then refused, or that never completed, say so.
- **Filters** narrow by key, session, result or text. **Analysis** shows totals by session and by key.
- **History** sets how long records are kept: for good, or a number of days (30 or more).

The process and session come from macOS. The project and the reason come from the agent and are marked "Agent says": useful for reading the record, not proof.

## Agents

Which agents are set up, and which open sessions started before set-up and need a restart. If an older setting in a project folder overrides Agent Keychain there, the app says where and offers to remove it.

## Status

![The Status tab](images/status.png)

| | |
|---|---|
| **Vault** | Running or not, how many keys, which version. If it is not running: restart the Mac; if that does not help, run the installer again. Your keys are kept. |
| **Approval** | Turn approval on this Mac on or off. |
| **Stand-in keys** | Values given to other tools in place of real keys. Revoking one stops that tool; the real key is untouched. |
| **Remove Agent Keychain** | Uninstalls everything. Your keys are kept unless you tick the box and type `DELETE`. |
