# How it works

![The agent asks the vault. The vault checks your rules, adds the key and sends the request. Anything else is refused.](images/how-it-works.svg)

## The vault

The vault is a small service that runs under its own macOS account, `_agentkeychain`. That account owns the keys, their rules and the record of requests. Your account cannot read any of it: the protection is the same one that keeps one user of a Mac out of another user's files.

Your account talks to the vault through a local socket. Only members of a group that contains just you may connect, and for every connection the vault asks the kernel who is on the other end. Nothing travels over the network to reach the vault.

If the vault is not running, requests are refused. There is no second, weaker store to fall back to.

## The path of a request

An agent set up with Agent Keychain has a tool called `secure_http_request`. It names a key, a URL, a method, and a purpose in one sentence. It never supplies or receives the key.

The vault then checks all of the following, and refuses at the first failure:

1. The URL is HTTPS.
2. The key exists and is switched on.
3. The record can be written. A key that needs approval is not used if its use could not be recorded.
4. The host is one of the key's allowed domains.
5. The method and path are within the key's scope, if it has one.
6. The URL and body do not contain what looks like another key.
7. The key's rate limit has room.
8. If the key requires your approval, you have given it.

Only then is the key read, by a worker process that exists for this one request. The worker sends the request, does not follow redirects, removes any stored key that appears in the answer, returns it, and exits.

Each attempt is written to the record before the request is sent and again when its outcome is known, so a request that was cut off shows as "outcome not recorded" rather than vanishing.

## Rules

Each key carries:

| Rule | Meaning | Default |
|---|---|---|
| Allowed domains | Hosts the key may be sent to. A domain covers its subdomains | Filled in for known services; otherwise you say |
| Methods | HTTP methods allowed | Any |
| Paths | URL path patterns allowed, such as `/repos/*` | Any |
| Rate limit | Requests per minute | None |
| Approval | Not required, every request, or once per 30 minutes | Not required |
| On / off | A key that is off is refused everywhere | On |

## Approval

The rule is: **making a key able to do less takes effect at once; making it able to do more needs you.**

Needs your approval: adding a key, replacing its value, switching it back on, adding a domain, widening methods or paths, raising a rate limit, turning approval off, shortening how long records are kept, deleting a key.

When something needs approval, the vault writes a challenge: the exact change or request, a readable summary of it, a number used once, and an expiry two minutes ahead. The app shows the summary and asks macOS for a signature. The signing key was created inside the Mac's Secure Enclave when you turned approval on; it cannot be copied out, and it signs only after Touch ID or your password. The vault checks the signature against the key it enrolled, uses the challenge once, and only then acts.

An agent running as you can see that something is waiting and can cancel it. It cannot sign.

A request that needs approval waits for up to 90 seconds and continues by itself when you approve, so the agent does not have to try again.

## The record

Every attempt is recorded, allowed or not:

| Field | Where it comes from |
|---|---|
| Time, key, host, method, result, reason | The vault |
| Process and session | macOS and the kernel: which process connected, and what started it |
| Project and purpose | The agent. Shown as "Agent says", and not verified |

Key values, full URLs and request or response bodies are never written.

Records are kept until you set a period under **Monitoring → History** (30 days or more). Older records are then removed daily. Shortening the period needs approval, and each removal leaves a note in the record saying how many were removed.

## Bringing keys in

The search looks in shell start-up files and in dotenv-style files under your home folder. It reports each finding by variable name, file and kind of key. Values are not shown, in the app or anywhere else.

When you move a key in, the value goes to the vault first. The app then finds that exact value again in the file, by a fingerprint held by the vault, and replaces it with the marker `moved-to-agent-keychain`. The file is rewritten in place and no backup is made, because a backup would contain the key. A file tracked by git is pointed out, since the key is also in that repository's history.

Later, **Check for copies in my files** on any key repeats that search.

## Agents

Setting up an agent adds one entry to that agent's own settings, telling it how to start the Agent Keychain tools. It applies to every new session in every project.

For Claude Code a guard is added as well. Before a tool runs, it stops reads of well-known key files and commands that print a secret. After a tool runs, it replaces stored keys and other recognisable secrets in the output before the model sees them. The guard works on text and is a safety net for keys you have not moved yet; the keys in the vault do not depend on it.

## Stand-in keys

Some tools insist on reading a key from a file. For OpenAI, Anthropic and OpenRouter keys the vault can issue a stand-in: a value that looks like a key but works only on this Mac, through the vault, within the real key's rules and daily limits. The **Status** tab lists the stand-ins and revokes them one at a time; the real key is untouched. Setting one up is done from the [command line](command-line.md).

## Further reading

- [Security](../SECURITY.md): each guarantee with its strength, and every known limit
- [Installation](installation.md): what is put where
- [Command line](command-line.md): Linux, CI, split custody
