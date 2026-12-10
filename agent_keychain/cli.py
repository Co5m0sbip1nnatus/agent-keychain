"""
Agent Keychain CLI
Unified entry point for all agent-keychain commands.
"""
import argparse
import getpass
import json
import os
import re
import shutil
import sys

CLAUDE_DIR = os.path.expanduser("~/.claude")
SETTINGS_PATH = os.path.join(CLAUDE_DIR, "settings.json")
HOOK_INSTALL_DIR = os.path.join(CLAUDE_DIR, "hooks")
HOOK_SCRIPT_NAME = "credential-guard"          # launcher installed into ~/.claude/hooks
LEGACY_HOOK_SCRIPT_NAME = "credential-guard.sh"  # pre-2.0 bash hook, removed on install/uninstall
HOOK_MODULE = "agent_keychain.hooks.credential_guard"
HOOK_SOURCE = os.path.join(os.path.dirname(__file__), "hooks", "credential_guard.py")

# The launcher pins the interpreter that has agent_keychain installed, so the
# hook works whatever shell/PATH Claude Code runs hooks with. `-I` (isolated
# mode) keeps the project's working directory and PYTHONPATH off sys.path, so
# a project cannot shadow the installed package with its own agent_keychain/.
LAUNCHER_TEMPLATE = """#!/bin/sh
# Agent Keychain credential guard (PreToolUse + PostToolUse). Installed by
# `agent-keychain install`; edits here are blocked by the guard itself.
exec "{python}" -I -m {module} "$@"
"""


def _hook_entry(event: str) -> dict:
    # PreToolUse: write-capable tools must reach the hook too, or its
    # self-protection layer never sees the edit that disables it.
    # PostToolUse: every tool's output is scanned (grep/log/ps output leaks too).
    matcher = "Read|Bash|Edit|Write|MultiEdit|NotebookEdit" if event == "PreToolUse" else ""
    return {"matcher": matcher,
            "hooks": [{"type": "command", "command": os.path.join(HOOK_INSTALL_DIR, HOOK_SCRIPT_NAME), "timeout": 10}]}


HOOK_EVENTS = ("PreToolUse", "PostToolUse")


def _helper_client():
    """HelperClient in helper mode, None in user mode. Fail closed: helper
    mode configured but unreachable is an error, never a fallback."""
    from agent_keychain.helper import client as helper_client
    if not helper_client.helper_mode():
        return None
    try:
        return helper_client.HelperClient.from_config()
    except helper_client.HelperUnavailable as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


def _vault():
    """The vault, or its helper-mode proxy."""
    h = _helper_client()
    if h is not None:
        from agent_keychain.helper.proxy import VaultProxy
        return VaultProxy(h)
    from agent_keychain.vault.keychain_vault import KeychainVault
    return KeychainVault()


def _registry():
    h = _helper_client()
    if h is not None:
        from agent_keychain.helper.proxy import RegistryProxy
        return RegistryProxy(h)
    from agent_keychain.gateway.registry import Registry
    return Registry()


def _needs_root_exit(exc) -> None:
    """A user-peer operation the helper refused because it widens access."""
    argv = " ".join(sys.argv)
    print(f"Error: {exc}\n\nIn helper mode this change needs the administrator path:\n  sudo {argv}",
          file=sys.stderr)
    sys.exit(3)


def load_settings():
    if os.path.exists(SETTINGS_PATH):
        with open(SETTINGS_PATH, "r") as f:
            return json.load(f)
    return {}


def save_settings(settings):
    os.makedirs(CLAUDE_DIR, exist_ok=True)
    with open(SETTINGS_PATH, "w") as f:
        json.dump(settings, f, indent=2)


def _is_our_hook(hook: dict) -> bool:
    """Exactly our launcher (current or legacy) or our module invocation —
    not any command that merely contains the words 'credential-guard'."""
    cmd = (hook.get("command") or "").strip()
    if re.search(r"-m\s+" + re.escape(HOOK_MODULE) + r"(\s|$)", cmd):
        return True
    first = cmd.split()[0] if cmd else ""
    base = os.path.basename(first)
    return base in (HOOK_SCRIPT_NAME, LEGACY_HOOK_SCRIPT_NAME) and os.path.basename(os.path.dirname(first)) == "hooks"


def _without_our_hook(entries: list) -> list:
    """Remove only Agent Keychain's hook from each entry; entries that also
    carry someone else's hook survive with that hook intact."""
    kept = []
    for entry in entries:
        others = [h for h in entry.get("hooks", []) if not _is_our_hook(h)]
        if len(others) == len(entry.get("hooks", [])):
            kept.append(entry)
        elif others:
            kept.append({**entry, "hooks": others})
    return kept


def _render_launcher() -> str:
    return LAUNCHER_TEMPLATE.format(python=sys.executable, module=HOOK_MODULE)


def cmd_install(args):
    """Install the credential guard (PreToolUse + PostToolUse) into Claude Code."""
    os.makedirs(HOOK_INSTALL_DIR, exist_ok=True)
    dest = os.path.join(HOOK_INSTALL_DIR, HOOK_SCRIPT_NAME)
    with open(dest, "w") as f:
        f.write(_render_launcher())
    os.chmod(dest, 0o755)
    legacy = os.path.join(HOOK_INSTALL_DIR, LEGACY_HOOK_SCRIPT_NAME)
    if os.path.exists(legacy):
        os.remove(legacy)

    settings = load_settings()
    hooks = settings.setdefault("hooks", {})
    changed = False
    for event in HOOK_EVENTS:
        entries = hooks.setdefault(event, [])
        # drop any earlier registration of ours (including the legacy bash
        # hook) but keep other hooks that share an entry with it
        kept = _without_our_hook(entries)
        kept.append(_hook_entry(event))
        if kept != entries:
            changed = True
        hooks[event] = kept
    if changed:
        save_settings(settings)
        print("Agent Keychain installed successfully.")
    else:
        print("Agent Keychain is already installed (launcher refreshed).")
    print(f"  Hook: {dest}  ({HOOK_MODULE} via {sys.executable})")
    print(f"  Settings: {SETTINGS_PATH}  (PreToolUse + PostToolUse)")
    print("\nAll projects are now protected. Restart Claude Code to apply.")


def cmd_uninstall(args):
    """Remove the credential guard from Claude Code."""
    settings = load_settings()
    hooks = settings.get("hooks", {})
    for event in list(hooks):
        hooks[event] = _without_our_hook(hooks[event])
        if not hooks[event]:
            del hooks[event]
    if "hooks" in settings and not settings["hooks"]:
        del settings["hooks"]
    save_settings(settings)
    for name in (HOOK_SCRIPT_NAME, LEGACY_HOOK_SCRIPT_NAME):
        path = os.path.join(HOOK_INSTALL_DIR, name)
        if os.path.exists(path):
            os.remove(path)
    print("Agent Keychain uninstalled. Restart Claude Code to apply.")


def cmd_doctor(args):
    """Verify that every protection layer is actually wired up.

    A security tool that is installed but silently unwired is worse than
    none — the user believes they are protected. Each check reports ok /
    warn / fail; any fail exits non-zero.
    """
    import time
    from agent_keychain.vault.keychain_vault import KeychainVault
    from agent_keychain.vault import rotation
    from agent_keychain.audit import audit_log
    from agent_keychain import sandbox

    OK, WARN, FAIL = "ok", "warn", "fail"
    results = []

    def check(status, label, detail=""):
        results.append((status, label, detail))

    # 1. Storage backend reachable
    backend_kind = os.environ.get("AGENT_KEYCHAIN_BACKEND", "keyring")
    creds = []
    try:
        vault = _vault()
        creds = vault.list_credentials()
        check(OK, f"storage backend '{backend_kind}' reachable",
              f"{len(creds)} credential(s)")
    except Exception as exc:  # keyring can fail many ways; report, don't crash
        check(FAIL, f"storage backend '{backend_kind}' unreachable", str(exc))

    # 2. Hook installed, registered for both events, and current
    hook_dest = os.path.join(HOOK_INSTALL_DIR, HOOK_SCRIPT_NAME)
    hook_installed = os.path.exists(hook_dest)
    legacy = os.path.join(HOOK_INSTALL_DIR, LEGACY_HOOK_SCRIPT_NAME)
    if os.path.exists(legacy):
        check(WARN, "legacy bash hook still present", "run: agent-keychain install (replaces it)")
    if not hook_installed:
        check(WARN, "credential-guard hook not installed",
              "file-read and tool-output channels unprotected — run: agent-keychain install")
    else:
        settings = load_settings()
        for event in HOOK_EVENTS:
            reg = None
            for entry in settings.get("hooks", {}).get(event, []):
                if any(_is_our_hook(h) for h in entry.get("hooks", [])):
                    reg = entry
                    break
            if reg is None:
                what = "file reads" if event == "PreToolUse" else "tool output redaction"
                check(FAIL, f"hook not registered for {event}", f"{what} unprotected — run: agent-keychain install")
            elif event == "PreToolUse" and ("Edit" not in reg.get("matcher", "") or "Write" not in reg.get("matcher", "")):
                check(WARN, "PreToolUse hook registered with an outdated matcher",
                      f"'{reg.get('matcher', '')}' never sees write-capable tools, so self-protection is off — "
                      f"reinstall: agent-keychain install")
            else:
                check(OK, f"hook registered for {event}")
        try:
            with open(hook_dest) as installed:
                if installed.read() != _render_launcher():
                    check(WARN, "installed hook launcher differs from this installation",
                          "run: agent-keychain install")
                else:
                    check(OK, "installed hook launcher is current")
        except OSError:
            pass
        try:
            import importlib
            importlib.import_module(HOOK_MODULE)
            check(OK, "hook module importable", HOOK_MODULE)
        except Exception as exc:
            check(FAIL, "hook module not importable", str(exc))

    # 4. MCP registration (project-level, so relative to cwd)
    candidates = [".mcp.json", os.path.join(".cursor", "mcp.json")]
    registered = []
    for path in candidates:
        try:
            with open(path) as f:
                if "agent-keychain" in f.read():
                    registered.append(path)
        except OSError:
            continue
    if registered:
        check(OK, "MCP server registered in this project", ", ".join(registered))
    else:
        check(WARN, "no MCP registration in this project",
              "run: agent-keychain register-mcp")

    # 5. Credential policy hygiene
    if creds:
        undomained = [c.name for c in creds if not c.allowed_domains]
        if undomained:
            check(WARN,
                  f"{len(undomained)} credential(s) without allowed domains",
                  "deny-by-default blocks them everywhere — run: agent-keychain migrate")
        else:
            check(OK, "every credential is domain-bound")
        now = time.time()
        overdue = [c.name for c in creds if rotation.is_rotation_due(c, now)]
        if overdue:
            check(WARN, f"rotation overdue: {', '.join(overdue)}",
                  "run: agent-keychain rotate <name>")
        else:
            check(OK, "no credential is overdue for rotation")

    # 6. Audit log writable — unauditable use is the thing we cannot allow
    audit_file = audit_log.audit_path()
    try:
        os.makedirs(os.path.dirname(audit_file), exist_ok=True)
        fd = os.open(audit_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
        check(OK, "audit log writable", audit_file)
    except OSError as exc:
        check(FAIL, "audit log NOT writable", f"{audit_file}: {exc}")

    # 6b. Helper mode: the daemon must answer; nothing may fall back to a user vault
    from agent_keychain.helper import client as hclient
    if hclient.helper_mode():
        try:
            info = hclient.HelperClient.from_config().hello()
            check(OK, "helper mode: daemon answering",
                  f"owner uid {info['owner_uid']}, {info['credentials']} credential(s), protocol v{info['version']}")
        except Exception as exc:
            check(FAIL, "helper mode configured but the daemon is not answering (everything fails closed)",
                  f"{exc} — run: agent-keychain helper status")
        from agent_keychain.helper import install as hinst
        installed_python = os.path.join(hinst.layout().prefix, "current", "venv", "bin", "python")
        exposed = hinst.interpreter_exposure(installed_python) if os.path.exists(installed_python) else []
        if exposed:
            check(FAIL, "the helper runs on a Python this account can modify: the separate account is not a boundary",
                  f"{exposed[0]} — reinstall the helper with a root-owned Python (e.g. the python.org installer)")
        elif os.path.exists(installed_python):
            check(OK, "the helper's Python interpreter is root-owned")
    else:
        check(WARN, "user mode: vault and agent share one OS account",
              "install the separate-account helper: agent-keychain helper plan")

    # 7. Gateway: if any tool has been handed a surrogate, the listener must be
    # reachable and the surrogates should have been seen in use.
    try:
        from agent_keychain.gateway.registry import Registry
        from agent_keychain.gateway import service as gw_service
        bindings = _registry().list_bindings()
    except Exception as exc:
        bindings = []
        check(WARN, "gateway registry unreadable", str(exc))
    if bindings and hclient.helper_mode():
        check(OK, "gateway served by the helper daemon", f"{len(bindings)} surrogate key(s)")
        unverified = [b.handle for b in bindings if b.verified_at is None]
        if unverified:
            check(WARN, f"{len(unverified)} surrogate key(s) never used: {', '.join(unverified)}",
                  "the tool may not honour the base URL — run: agent-keychain verify -- <command>")
    elif bindings:
        if not gw_service.is_installed():
            check(FAIL, "surrogate keys issued but the gateway service is not installed",
                  "tools holding them cannot reach a provider — run: agent-keychain gateway install")
        elif gw_service.is_listening():
            check(OK, f"gateway listening on 127.0.0.1:{gw_service.port()}", f"{len(bindings)} surrogate key(s)")
        else:
            check(FAIL, f"gateway service installed but not answering on 127.0.0.1:{gw_service.port()}",
                  "run: agent-keychain gateway status")
        unverified = [b.handle for b in bindings if b.verified_at is None]
        if unverified:
            check(WARN, f"{len(unverified)} surrogate key(s) never used: {', '.join(unverified)}",
                  "the tool may not honour the base URL — run: agent-keychain verify -- <command>")
        else:
            check(OK, "every surrogate key has been seen in use")
    try:
        from agent_keychain.vault.keychain_vault import fingerprint_cache_path
        if creds and any(getattr(c, "secret_sha256", None) for c in creds):
            if getattr(vault, "cache_repaired", False):
                check(WARN, "fingerprint cache was missing or stale — rebuilt", fingerprint_cache_path())
            elif vault.fingerprint_cache_current():
                check(OK, "fingerprint cache current", fingerprint_cache_path())
            else:
                vault.ensure_fingerprint_cache()
                if vault.fingerprint_cache_current():
                    check(WARN, "fingerprint cache was missing or stale — rebuilt", fingerprint_cache_path())
                else:
                    check(FAIL, "fingerprint cache cannot be written", f"{fingerprint_cache_path()} — the "
                          f"PostToolUse hook cannot recognise registered secrets")
    except Exception:
        pass
    missing_fp = [c.name for c in creds if not getattr(c, "secret_sha256", None)]
    if missing_fp:
        check(WARN, f"{len(missing_fp)} credential(s) without a fingerprint",
              "gateway responses cannot be scanned for them — run: agent-keychain migrate")

    # 8. exec sandbox availability (informational)
    if sandbox.is_available():
        check(OK, "exec --sandbox available (sandbox-exec)")
    else:
        check(WARN, "exec --sandbox unavailable on this platform",
              "exec still works; the --sandbox flag fails closed")

    icons = {OK: "✓", WARN: "⚠", FAIL: "✗"}
    print("\nagent-keychain doctor\n")
    for status, label, detail in results:
        line = f"  {icons[status]} {label}"
        if detail:
            line += f" — {detail}"
        print(line)
    fails = sum(1 for s, _, _ in results if s == FAIL)
    warns = sum(1 for s, _, _ in results if s == WARN)
    print(f"\n  {len(results)} checks — {fails} failing, {warns} warning(s)\n")
    if fails:
        sys.exit(1)


def _resolve_store_domains(args):
    """Determine the allowed domains for a credential being stored.

    Resolution order (deny-by-default with friction absorbed at setup time):
      1. Explicit --allowed-domain flags win.
      2. --allow-any marks the credential unrestricted (loud opt-out).
      3. Otherwise infer from the service type's built-in map.
      4. If the type is unknown, prompt once for domains rather than
         silently storing a credential that can never be used.

    Returns the resolved domain list (may be ["*"] for unrestricted).
    """
    from agent_keychain.vault.domain_policy import infer_domains, WILDCARD

    if args.allowed_domain:
        return list(args.allowed_domain)

    if args.allow_any:
        print("⚠  Storing as UNRESTRICTED — this credential may be sent to any host.")
        return [WILDCARD]

    inferred = infer_domains(args.service_type)
    if inferred:
        print(f"Bound to: {', '.join(inferred)}")
        return inferred

    # Unknown service type and no domains given — prompt instead of storing dead.
    print(f"No default domain is known for type '{args.service_type}'.")
    entered = input("Enter allowed domain(s), comma-separated (or leave blank to abort): ").strip()
    if not entered:
        print("Aborted: a credential needs at least one allowed domain "
              "(or use --allow-any to store it unrestricted).", file=sys.stderr)
        sys.exit(1)
    return [d.strip() for d in entered.split(",") if d.strip()]


def cmd_store(args):
    """Store a credential in the OS keychain."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    domains = _resolve_store_domains(args)
    vault = _vault()
    secret = getpass.getpass("Secret: ")
    vault.store(args.name, secret, args.service_type, args.description, args.auth_type,
                ttl=args.ttl, allowed_domains=domains, rotate_after_days=args.rotate_after,
                allowed_methods=args.allowed_method, allowed_paths=args.allowed_path,
                rate_limit_per_min=args.rate_limit, allowed_commands=args.allowed_command,
                require_approval=args.require_approval)
    ttl_info = f", ttl: {args.ttl}s" if args.ttl else ""
    rot_info = f", rotate every {args.rotate_after}d" if args.rotate_after else ""
    print(f"Stored '{args.name}' ({args.service_type}, auth: {args.auth_type}{ttl_info}{rot_info})")


def cmd_scope(args):
    """Set the request scope (methods/paths) for an existing credential."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    entry = vault.get(args.name)
    if entry is None:
        print(f"Credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    methods = args.allowed_method if args.allowed_method else None
    paths = args.allowed_path if args.allowed_path else None
    if methods is None and paths is None:
        print("Specify at least one --allowed-method or --allowed-path.", file=sys.stderr)
        sys.exit(1)
    vault.set_scope(args.name, allowed_methods=methods, allowed_paths=paths)
    e = vault.get(args.name)
    print(f"Updated scope for '{args.name}': "
          f"methods={', '.join(e.allowed_methods) or 'any'}, paths={', '.join(e.allowed_paths) or 'any'}")


def cmd_grant(args):
    """Open a time-limited approval window for a credential."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    from agent_keychain.vault.approval import parse_duration
    try:
        seconds = parse_duration(args.duration)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(2)
    vault = _vault()
    if not vault.grant(args.name, seconds):
        print(f"Credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    print(f"Granted '{args.name}' for {args.duration} ({seconds}s). The agent may use it until the window closes.")


def cmd_revoke(args):
    """Immediately close a credential's approval window."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    if not vault.revoke(args.name):
        print(f"Credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    print(f"Revoked grant for '{args.name}'.")


def cmd_rotate(args):
    """Replace the secret for an existing credential."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    if not vault.has(args.name):
        print(f"Credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    new_secret = getpass.getpass("New secret: ")
    vault.rotate(args.name, new_secret)
    entry = vault.get(args.name)
    print(f"Rotated '{args.name}' (rotation #{entry.rotation_count})")


def _format_domains(allowed_domains):
    """Human-readable domain status for display in `list`."""
    if not allowed_domains:
        return "NO DOMAINS (blocked) ⚠"
    if "*" in allowed_domains:
        return "UNRESTRICTED ⚠"
    return ", ".join(allowed_domains)


def _format_rotation(entry, now):
    """Human-readable rotation/age status for display in `list`."""
    from agent_keychain.vault.rotation import days_since_rotation, is_rotation_due
    age = days_since_rotation(entry, now)
    if age is None:
        return None
    age_str = f"{int(age)}d old"
    if entry.rotate_after_days:
        if is_rotation_due(entry, now):
            return f"{age_str} — ROTATION DUE (policy: {entry.rotate_after_days}d) ⚠"
        return f"{age_str} (rotate every {entry.rotate_after_days}d)"
    return age_str


def cmd_list(args):
    """List all stored credentials."""
    import time
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    creds = vault.list_credentials()
    if not creds:
        print("No credentials stored.")
        return
    now = time.time()
    for c in creds:
        desc = f" — {c.description}" if c.description else ""
        print(f"  {c.name} ({c.service_type}, auth: {c.auth_type}){desc}")
        print(f"      domains: {_format_domains(c.allowed_domains)}")
        if c.allowed_methods or c.allowed_paths:
            methods = ", ".join(c.allowed_methods) if c.allowed_methods else "any"
            paths = ", ".join(c.allowed_paths) if c.allowed_paths else "any"
            print(f"      scope: methods={methods}, paths={paths}")
        if c.rate_limit_per_min:
            print(f"      rate limit: {c.rate_limit_per_min}/min")
        if c.allowed_commands:
            print(f"      exec: {', '.join(c.allowed_commands)}")
        if c.require_approval:
            from agent_keychain.vault.approval import grant_active, grant_remaining
            if grant_active(c, now):
                print(f"      approval: GRANTED ({int(grant_remaining(c, now))}s left)")
            else:
                print(f"      approval: REQUIRED (no open window) ⚠")
        rotation = _format_rotation(c, now)
        if rotation:
            print(f"      rotation: {rotation}")


def cmd_allow_domain(args):
    """Add one or more allowed domains to an existing credential."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    entry = vault.get(args.name)
    if entry is None:
        print(f"Credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    existing = list(entry.allowed_domains)
    for d in args.allowed_domain:
        if d not in existing:
            existing.append(d)
    vault.set_allowed_domains(args.name, existing)
    print(f"Updated '{args.name}' domains: {_format_domains(existing)}")


def cmd_migrate(args):
    """Backfill allowed domains for credentials that have none, using their type."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    from agent_keychain.vault.domain_policy import infer_domains
    vault = _vault()
    backfilled, unmapped = [], []
    for c in vault.list_credentials():
        if c.allowed_domains:
            continue
        inferred = infer_domains(c.service_type)
        if inferred:
            vault.set_allowed_domains(c.name, inferred)
            backfilled.append((c.name, inferred))
        else:
            unmapped.append(c.name)

    if backfilled:
        print("Backfilled domains:")
        for name, domains in backfilled:
            print(f"  {name} -> {', '.join(domains)}")
    if unmapped:
        print("\nNo default domain known for these (set manually with "
              "`agent-keychain allow-domain <name> --allowed-domain <host>`):")
        for name in unmapped:
            print(f"  {name}")
    if not backfilled and not unmapped:
        print("Nothing to migrate — all credentials already have domains.")

    # Touching metadata through the CLI also moves a legacy file-backend store's
    # metadata into its sidecar, which the metadata-only gateway daemon requires.
    vault.reload()
    fingerprinted = vault.backfill_fingerprints()
    if fingerprinted:
        print(f"\nComputed fingerprints for {fingerprinted} credential(s) so the gateway can redact them.")


def _audit_events(limit: int, credential=None, blocked_only: bool = False, reported=None) -> list[dict]:
    """Audit events from wherever they are kept: the helper's log in helper
    mode (the only complete one there), the user's file otherwise."""
    from agent_keychain.audit import audit_log
    h = _helper_client()
    if h is not None:
        return h.call("audit", limit=limit, credential=credential, blocked_only=blocked_only,
                      reported=reported) or []
    return audit_log.read_events(limit=limit, credential=credential, blocked_only=blocked_only, reported=reported)


def _audit_suspicious() -> list[dict]:
    from agent_keychain.audit import audit_log
    h = _helper_client()
    if h is not None:
        return h.call("audit_summary", min_count=2) or []      # grouped in the daemon: the log can be long
    return audit_log.summarize_blocked(min_count=2)


def _audit_record(credential: str, host: str, method: str, decision: str, reason: str = "", **outcome) -> None:
    """Record an event this process decided. In helper mode it goes to the
    helper's log as a CLI-reported observation; nothing is written to a file
    the agent's account owns."""
    from agent_keychain.audit import audit_log
    h = _helper_client()
    if h is None:
        audit_log.record(credential, host, method, decision, reason, **outcome)
        return
    try:
        h.call("observe", observer="cli", credential=credential, host=host, method=method,
               decision=decision, reason=reason)
    except Exception as exc:
        print(f"Warning: this event could not be recorded in the helper's audit log ({exc}).", file=sys.stderr)


def _printable(value) -> str:
    """Audit fields come from requests, process paths and client reports:
    never let one move the cursor, start a new line or colour the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(value if value is not None else ""))


def _provenance(event: dict) -> str:
    """Short ' <who>' suffix for an audit line: the self-reported actor label,
    the process the helper observed, and whether a client reported the event."""
    parts = []
    if event.get("actor"):
        parts.append(_printable(event["actor"]))
    peer = event.get("peer") if isinstance(event.get("peer"), dict) else {}
    chain = peer.get("chain") if isinstance(peer.get("chain"), list) else []
    from agent_keychain.audit.audit_log import process_label
    chain = [_printable(process_label(x)) for x in chain if x]
    if chain:
        parts.append("via " + " < ".join(chain[:4]))
    elif peer.get("uid") is not None:
        parts.append(f"uid {_printable(peer['uid'])}")
    if event.get("observer"):
        parts.append(f"reported by {_printable(event['observer'])}")
    if event.get("suppressed"):
        parts.append(f"{_printable(event['suppressed'])} similar event(s) not recorded before this one")
    return f" <{'; '.join(parts)}>" if parts else ""


def cmd_audit(args):
    """Show recent credential-usage audit events."""
    from agent_keychain.audit import audit_log

    if args.suspicious:
        groups = _audit_suspicious()
        if not groups:
            print("No repeated blocked requests detected.")
            return
        print("Repeated blocked requests (possible probing / misuse):")
        for g in groups:
            hosts = f" — hosts: {', '.join(_printable(h) for h in g['hosts'])}" if g["hosts"] else ""
            print(f"  {g['count']:>4}x  {_printable(g['credential'])}  [{_printable(g['reason'])}]{hosts}")
        return

    # Decided events and client-reported observations are listed apart: the
    # agent can produce reports at will, and in one bounded list a handful of
    # them would push the vault's own decisions out of view.
    events = _audit_events(args.limit, args.credential, args.blocked_only, reported=False)
    reports = _audit_events(args.limit, args.credential, args.blocked_only, reported=True)
    if not events and not reports:
        print("No audit events recorded.")
        return
    for label, group in (("", events), ("Reported by the hook / CLI (not decided by the vault; unverified):", reports)):
        if label and group:
            print(label)
        _print_audit_events(group)


def _print_audit_events(events: list) -> None:
    from agent_keychain.audit import audit_log
    for e in events:
        decision = e.get("decision")
        mark = {audit_log.BLOCKED: "BLOCKED", audit_log.ATTEMPT: "SENT?"}.get(decision, "allowed")
        status = e.get("status")
        status_str = f" [{_printable(status)}]" if status is not None else ""
        reason = _printable(e.get("reason", ""))
        reason_str = f" — {reason}" if reason else ""
        actor_str = _provenance(e)
        print(f"  {_printable(e.get('ts',''))}  {mark:7}  {_printable(e.get('credential',''))}{actor_str} "
              f"{_printable(e.get('method',''))} {_printable(e.get('host',''))}{status_str}{reason_str}")


def cmd_exec(args):
    """Run a command with a stored secret injected, without exposing it."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    from agent_keychain.audit import audit_log
    from agent_keychain import exec_runner

    vault = _vault()
    command = args.exec_command
    # argparse REMAINDER includes a leading "--" when present; drop it.
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("Usage: agent-keychain exec --credential <name> --env VAR -- <command...>", file=sys.stderr)
        sys.exit(2)

    program = os.path.basename(command[0])
    result = exec_runner.run(vault, args.credential, args.env, command, sandbox=args.sandbox)

    if not result["ok"]:
        decision = audit_log.BLOCKED if result.get("blocked") else audit_log.ALLOWED
        _audit_record(args.credential, f"exec:{program}", "EXEC", decision, result["error"])
        print(f"Error: {result['error']}", file=sys.stderr)
        sys.exit(1)

    _audit_record(args.credential, f"exec:{program}", "EXEC", audit_log.ALLOWED, "ok",
                  status=result["returncode"], success=(result["returncode"] == 0))
    if result["redacted"]:
        print(f"[Response DLP: redacted {', '.join(result['redacted'])} from command output]", file=sys.stderr)
    if result["stdout"]:
        sys.stdout.write(result["stdout"])
    if result["stderr"]:
        sys.stderr.write(result["stderr"])
    sys.exit(result["returncode"])


def cmd_allow_command(args):
    """Add allowed exec command(s) to an existing credential."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    entry = vault.get(args.name)
    if entry is None:
        print(f"Credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    existing = list(entry.allowed_commands)
    for c in args.command:
        if c not in existing:
            existing.append(c)
    vault.set_allowed_commands(args.name, existing)
    print(f"Updated '{args.name}' allowed commands: {', '.join(existing) or '(none)'}")


def _sanitize_name(key: str, prefix: str = "") -> str:
    name = re.sub(r"[^A-Za-z0-9]+", "-", key.strip().lower()).strip("-")
    return f"{prefix}{name}" if prefix else name


def _existing_by_value(vault, value: str, service: str):
    """Credential already holding this exact secret *for the same service*
    (dedupe by fingerprint). The same bytes stored under another service keep
    their own entry and domain policy, so a surrogate can never widen where a
    credential may be sent."""
    from agent_keychain.vault.keychain_vault import fingerprint
    sha, length = fingerprint(value)
    if hasattr(vault, "lookup_by_fingerprint"):          # helper mode: the daemon compares
        name = vault.lookup_by_fingerprint(sha, length, service)
        return vault.get(name) if name else None
    for c in vault.list_credentials():
        if c.secret_sha256 == sha and c.secret_len == length and c.service_type == service:
            return c
    return None


def _enroll_file(vault, registry, path: str, found: list[dict], args, quiet: bool = False) -> dict:
    """Import the secrets of one KEY=value file and rewrite it in place.

    Gateway-capable services get a surrogate key and a base URL line so the
    tool that reads the file keeps working without ever holding the real key;
    everything else is replaced with the scrub marker. Returns a summary.
    """
    from agent_keychain.vault.domain_policy import infer_domains, WILDCARD
    from agent_keychain.gateway.profiles import profile_for
    from agent_keychain.gateway import service as gw_service
    from agent_keychain.onboarding import rewrite_file, _SCRUB_MARKER

    replacements, additions, rows, values = {}, {}, [], []
    per_assignment: dict[str, str] = {}   # KEY -> stand-in, when equal values need different surrogates
    for item in found:
        service = args.type or item["service"] or "imported"
        existing = _existing_by_value(vault, item["value"], service)
        if existing is not None:
            name = existing.name
        else:
            name = _sanitize_name(item["key"], args.prefix)
            if vault.has(name):
                name = f"{name}-{service}"
            if args.allowed_domain:
                domains = list(args.allowed_domain)
            elif args.allow_any:
                domains = [WILDCARD]
            else:
                domains = infer_domains(service)
            vault.store(name, item["value"], service, allowed_domains=domains)
        values.append(item["value"])
        profile = profile_for(service) if not getattr(args, "no_gateway", False) else None
        if profile is not None:
            from agent_keychain.helper import client as hclient
            if hclient.helper_mode():      # the helper daemon serves the gateway
                port = int((hclient.load_config() or {}).get("gateway_port") or gw_service.port())
            else:
                if not gw_service.is_installed():
                    print("  " + gw_service.install())
                port = gw_service.port()
            surrogate, binding = registry.issue(name, service, path)
            per_assignment[item["key"]] = surrogate
            replacements.setdefault(item["value"], surrogate)
            if profile.base_url_env:
                additions[profile.base_url_env] = profile.base_url(port)
            rows.append((item["key"], name, service, f"surrogate {binding.handle}…"
                         + (f", {profile.base_url_env} added" if profile.base_url_env else
                            ", set the tool's base URL to " + profile.base_url(port))))
        else:
            per_assignment[item["key"]] = _SCRUB_MARKER
            replacements.setdefault(item["value"], _SCRUB_MARKER)
            rows.append((item["key"], name, service, "scrubbed"))
    if args.scrub:
        rewrite_file(path, replacements, additions, per_assignment=per_assignment)
    return {"rows": rows, "values": values}


def cmd_import(args):
    """Import secrets from a KEY=value file into the vault (and optionally rewrite it)."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    from agent_keychain.onboarding import parse_secret_lines
    from agent_keychain.gateway.registry import Registry
    from agent_keychain.gateway.sweep import sweep, KIND_DOTENV

    path = os.path.realpath(os.path.expanduser(args.from_file))
    if not os.path.isfile(path):
        print(f"Error: file '{args.from_file}' not found.", file=sys.stderr)
        sys.exit(1)

    with open(path, "r", errors="replace") as f:
        found = parse_secret_lines(f.read())
    if not found:
        print(f"No KEY=value secrets found in {path}.")
        return

    vault = _vault()
    registry = _registry()
    summary = _enroll_file(vault, registry, path, found, args)

    print(f"Imported {len(summary['rows'])} secret(s) from {path}:")
    for key, name, service, how in summary["rows"]:
        print(f"  {key} -> vault '{name}' ({service}); {how}")

    if not args.scrub:
        print("\nThe file still contains the secrets. Re-run with --scrub to rewrite it in place "
              "(tools keep working through the local gateway; no backup copy is kept).")
        return

    print(f"\nRewrote {path} in place (no backup kept).")
    gateway_rows = [r for r in summary["rows"] if r[3].startswith("surrogate")]
    if gateway_rows:
        print("Gateway limits per credential default to an estimated $5/day, 250,000 tokens/day, 20 req/min; "
              "change with: agent-keychain budget <name> --daily-usd N")

    # Value sweep: other copies of the same secrets under the home directory.
    hits = [h for h in sweep(summary["values"]) if os.path.realpath(h.path) != path]
    if not hits:
        print("No other copies of these secrets found under your home directory.")
        return
    print(f"\nFound {len(hits)} other file(s) containing these secrets:")
    for h in hits:
        if h.kind == KIND_DOTENV:
            try:
                with open(h.path, "r", errors="replace") as f:
                    other_found = [i for i in parse_secret_lines(f.read()) if i["value"] in summary["values"]]
                if other_found:
                    _enroll_file(vault, registry, h.path, other_found, args)
                    print(f"  rewrote  {h.path}  ({h.count} occurrence(s); its own surrogate key)")
                    continue
            except OSError:
                pass
        print(f"  REVIEW   {h.path}  ({h.count} occurrence(s), {h.kind}) — not edited automatically; "
              f"remove the value by hand")


# --- gateway commands ----------------------------------------------------------

def cmd_helper(args):
    """Install / inspect / remove the separate-account helper, or migrate into it."""
    from agent_keychain.helper import install as hinst
    from agent_keychain.helper import client as hclient
    action = args.helper_action
    if action == "build-wheelhouse":
        files = hinst.build_wheelhouse(args.target)
        print(f"Built {len(files)} wheel(s) into {args.target}:")
        for f in files:
            print(f"  {f}")
        print("\nInstall with:  sudo agent-keychain helper install --wheelhouse " + args.target)
        return
    lay = hinst.layout(owner=args.owner, port=args.port or hinst.DEFAULT_PORT)
    if action == "plan":
        print(f"agent-keychain helper install would, as root:")
        for step in hinst.plan(lay, python=args.python):
            print(f"  - {step}")
        return
    if action == "install":
        try:
            log = hinst.install(lay, wheelhouse=args.wheelhouse, online=args.online, dry_run=args.dry_run,
                                python=args.python)
        except (PermissionError, FileNotFoundError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
        for line in log:
            print("  " + line)
        print("\nHelper installed." if not args.dry_run else "\n(dry run — nothing changed)")
        if not args.dry_run:
            print("Next: sudo agent-keychain helper migrate   (moves your user-mode credentials into the helper)")
        return
    if action == "uninstall":
        try:
            for line in hinst.uninstall(lay, purge_state=args.purge):
                print("  " + line)
        except PermissionError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
        return
    if action == "status":
        mode = hclient.helper_mode()
        print(f"mode:            {'helper' if mode else 'user'}")
        if not mode:
            print("Install with:    sudo agent-keychain helper install --wheelhouse DIR  (or --online)")
            return
        cfg = hclient.load_config() or {}
        print(f"control socket:  {cfg.get('control_socket')}")
        print(f"gateway:         127.0.0.1:{cfg.get('gateway_port')}")
        try:
            info = hclient.HelperClient.from_config().hello()
            print(f"daemon:          answering (protocol v{info['version']}, {info['credentials']} credential(s), "
                  f"owner uid {info['owner_uid']})")
        except Exception as exc:
            print(f"daemon:          NOT answering — {exc}")
            sys.exit(1)
        return
    if action == "migrate":
        from agent_keychain.helper.migrate import run_migration
        rc = run_migration(delete_source=not args.keep_source)
        sys.exit(rc)


# --- human approval ---------------------------------------------------------------

def _approver_or_exit():
    from agent_keychain.approvers import load_approver, touch_id
    h = _helper_client()
    # this Mac's Touch ID / password approver, if set up, comes first
    approver = (touch_id.device(h) if h is not None else None) or load_approver()
    if approver is None:
        print("Error: no approver device is set up on this machine. Run: agent-keychain approver setup",
              file=sys.stderr)
        sys.exit(1)
    return approver


def cmd_pending(args):
    h = _helper_client()
    if h is None:
        print("Approvals are a helper-mode feature (agent-keychain helper plan).")
        return
    pending = h.call("pending_approvals")
    if not pending:
        print("Nothing is waiting for approval.")
        return
    import time as _time
    for c in pending:
        left = int(c["expires_at"] - _time.time())
        print(f"{c['id']}  [{c['kind']}]  {c['summary']}  ({left}s left)")
    print(f"\nApprove with: agent-keychain approve <id>   (or `agent-keychain approve` for the oldest)")


def cmd_approve(args):
    """Sign a pending challenge with this machine's approver device."""
    import base64
    h = _helper_client()
    if h is None:
        print("Approvals are a helper-mode feature (agent-keychain helper plan).", file=sys.stderr)
        sys.exit(1)
    approver = _approver_or_exit()
    if not approver.approver_id:
        print("Error: this approver is not enrolled with the helper yet. Run: agent-keychain approver add",
              file=sys.stderr)
        sys.exit(1)
    pending = h.call("pending_approvals")
    if not pending:
        print("Nothing is waiting for approval.")
        return
    chosen = None
    if args.challenge_id:
        chosen = next((c for c in pending if c["id"].startswith(args.challenge_id)), None)
        if chosen is None:
            print(f"Error: no pending approval matches '{args.challenge_id}'", file=sys.stderr)
            sys.exit(1)
    elif len(pending) == 1:
        chosen = pending[0]
    else:
        cmd_pending(args)
        print("\nSeveral approvals are waiting; name one explicitly.", file=sys.stderr)
        sys.exit(1)
    print(f"[{chosen['kind']}] {chosen['summary']}")
    statement = chosen["statement"].encode("utf-8")
    try:
        signature = approver.sign(statement, chosen["summary"])
    except PermissionError as exc:
        print(f"Not approved: {exc}", file=sys.stderr)
        sys.exit(1)
    h.call("approve", challenge_id=chosen["id"], approver_id=approver.approver_id,
           signature_b64=base64.b64encode(signature).decode(), statement_b64=base64.b64encode(statement).decode())
    print(f"Approved {chosen['id']} ({chosen['kind']}).")


def cmd_deny(args):
    h = _helper_client()
    if h is None:
        print("Approvals are a helper-mode feature.", file=sys.stderr)
        sys.exit(1)
    h.call("deny", challenge_id=args.challenge_id)
    print(f"Denied {args.challenge_id}.")


def cmd_approver(args):
    """Set up this machine's approver device and enroll it with the helper."""
    from agent_keychain import approvers as apr
    action = args.approver_action
    if action == "setup":
        wanted = args.kind or ("secure-enclave" if sys.platform == "darwin" else "software")
    elif action == "add":
        wanted = args.kind or (apr.load_config() or {}).get("kind") or "software"
    else:
        wanted = None
    if wanted == "secure-enclave":
        # A public key read from a file in the user's account is whatever that
        # account last wrote there. Touch ID enrollment creates the key and
        # enrolls it inside one root-owned step instead.
        print("Touch ID approval is set up from the app, or with: agent-keychain touchid on", file=sys.stderr)
        sys.exit(1)
    if action == "setup":
        kind = args.kind or ("secure-enclave" if sys.platform == "darwin" else "software")
        base = os.path.dirname(apr.config_path())
        if kind == "secure-enclave":
            from agent_keychain.approvers.secure_enclave import SecureEnclaveApprover, build_signer
            installed = "/Library/Application Support/agent-keychain/current/bin/akc-approver"
            signer = args.signer or (installed if os.path.exists(installed) else os.path.join(base, "bin", "akc-approver"))
            if not os.path.exists(signer):
                print(f"  building the Secure Enclave signer at {signer} (swiftc)")
                build_signer(signer)
            approver = SecureEnclaveApprover.generate(signer, os.path.join(base, "approver-se.blob"))
            cfg = {"kind": kind, "signer": signer, "blob_path": approver.blob_path}
            note = "Secure Enclave key created; every approval will ask for Touch ID / Face ID."
        else:
            from agent_keychain.approvers.software import SoftwareApprover
            approver = SoftwareApprover.generate(os.path.join(base, "approver-software.pem"))
            cfg = {"kind": kind, "key_path": approver.key_path}
            note = ("DEMO ONLY: a software key readable by this account is not a human-presence proof. "
                    "Use it to try the protocol, not to protect anything.")
        pub_path = os.path.join(base, "approver.pub.pem")
        with open(pub_path, "w") as f:
            f.write(approver.public_key_pem())
        apr.save_config(cfg)
        print(f"Approver ({kind}) set up. {note}")
        print(f"Public key written to {pub_path}")
        print(f"\nEnroll it with the helper (first approver needs the administrator path):")
        print(f"  sudo agent-keychain approver add --label {args.label or 'this-mac'} --public-key {pub_path}")
        return
    if action == "add":
        h = _helper_client()
        if h is None:
            print("Approvers are a helper-mode feature.", file=sys.stderr)
            sys.exit(1)
        with open(args.public_key) as f:
            pem = f.read()
        cfg = apr.load_config() or {}
        kind = args.kind or cfg.get("kind") or "software"
        record = h.call("register_approver", label=args.label or "approver", kind=kind, public_key_pem=pem)
        # remember our own id so `approve` can present it
        if cfg and cfg.get("kind") == kind and not cfg.get("approver_id"):
            cfg["approver_id"] = record["id"]
            apr.save_config(cfg)
        print(f"Enrolled approver {record['id']} ({record['label']}, {record['kind']}, {record['algorithm']}).")
        return
    if action == "list":
        h = _helper_client()
        if h is None:
            print("Approvers are a helper-mode feature.")
            return
        rows = h.call("approvers")
        if not rows:
            print("No approver enrolled. Run: agent-keychain approver setup")
            return
        for a in rows:
            state = "revoked" if a.get("revoked_at") else "active"
            flag = "  (DEMO ONLY — not a human-presence proof)" if a["kind"] == "software" else ""
            print(f"{a['id']}  {a['label']:<16}{a['kind']:<16}{a['algorithm']:<12}{state}{flag}")
        return
    if action == "revoke":
        h = _helper_client()
        if h is None:
            print("Approvers are a helper-mode feature.", file=sys.stderr)
            sys.exit(1)
        ok = h.call("revoke_approver", approver_id=args.approver_id)
        print("Revoked." if ok else "No active approver with that id.")
        return


# --- Touch ID approval: one switch over the approver machinery ---------------------

def _root_helper_call(action: str):
    """The privileged set-up step, asking for the administrator password in
    the terminal. Without a terminal sudo cannot ask, which is the point: a
    process with no human at the keyboard cannot flip this switch."""
    from agent_keychain.approvers import touch_id
    return touch_id.sudo_root_call(action)


def cmd_touchid(args):
    """Turn approval with Touch ID / the login password on or off for this
    Mac, or show which it is. The app does the same from its key settings;
    this is the terminal route. Switching needs the administrator password."""
    from agent_keychain.approvers import touch_id
    action = args.touchid_action
    if action in ("on", "off") and os.geteuid() == 0:
        print("Run this without sudo: it asks for the administrator password itself, for the one step that "
              "needs it.", file=sys.stderr)
        sys.exit(1)
    h = _helper_client()
    if h is None:
        print("Approval works with the separate-account helper (agent-keychain helper plan).", file=sys.stderr)
        sys.exit(1)
    if sys.platform != "darwin":
        print("Touch ID approval is available on macOS only.", file=sys.stderr)
        sys.exit(1)
    mine = touch_id.device(h)

    if action == "status":
        print(f"Touch ID approval: {'on' if mine else 'off'}")
        if mine:
            print(f"  approver {mine.approver_id}; unlocks with Touch ID or your Mac password; approve in the app")
        else:
            print("  changes that widen access need sudo. Turn on in the app, or: agent-keychain touchid on")
        for a in h.call("approvers"):
            if not a.get("revoked_at") and (mine is None or a["id"] != mine.approver_id):
                flag = " — DEMO ONLY, not a human-presence proof" if a["kind"] == "software" else ""
                print(f"  other active approver: {a['id']} ({a['label']}, {a['kind']}){flag}")
        return

    root_call = lambda act: _root_helper_call(act)      # looked up at call time
    try:
        if action == "on":
            if mine:
                print("Touch ID approval is already on.")
                return
            print("Setting up approval on this Mac (administrator password):")
            record = touch_id.enable(h, root_call)
            print(f"Touch ID approval is on (approver {record['id']}).")
            return
        if not mine:
            print("Touch ID approval is already off.")
            return
        print("Removing this Mac as an approver (administrator password):")
        touch_id.disable(h, root_call)
        print("Touch ID approval is off.\nChanges that widen access need sudo again.")
    except (touch_id.SetupError, PermissionError, ValueError) as exc:
        print(f"Not turned {action}: {_printable(exc)}", file=sys.stderr)
        sys.exit(1)


def cmd_approval_mode(args):
    vault = _vault()
    if args.mode is None:
        entry = vault.get(args.name)
        if entry is None:
            print(f"Error: credential '{args.name}' not found.", file=sys.stderr)
            sys.exit(1)
        from agent_keychain.helper.approval import approval_mode_for
        print(f"{args.name}: {approval_mode_for(entry)}")
        return
    if not vault.set_approval_mode(args.name, args.mode):
        print(f"Error: credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    print(f"{args.name}: approval mode set to {args.mode}.")


def cmd_approve_broker(args):
    """User-session loop: notify once per new pending approval (no auto-prompt;
    the human decides when to run `agent-keychain approve`)."""
    import time as _time
    from agent_keychain.gateway.notify import notify
    h = _helper_client()
    if h is None:
        print("Approvals are a helper-mode feature.", file=sys.stderr)
        sys.exit(1)
    seen: set = set()
    print("agent-keychain approve-broker: watching for pending approvals (Ctrl-C to stop)")
    while True:
        try:
            for c in h.call("pending_approvals"):
                if c["id"] in seen:
                    continue
                seen.add(c["id"])
                notify("Agent Keychain approval", f"{c['summary'][:140]} — run: agent-keychain approve {c['id'][:8]}")
                print(f"pending {c['id']}: {c['summary']}")
        except Exception as exc:
            print(f"(helper unreachable: {exc})", file=sys.stderr)
        _time.sleep(args.interval)


# --- split custody -------------------------------------------------------------------

def cmd_custodian(args):
    """Run / manage a custodian on this (second) host."""
    import asyncio
    from agent_keychain.custody import certs
    from agent_keychain.custody.custodian import CustodianStore, CustodianServer
    state = os.path.abspath(os.path.expanduser(args.state))
    os.makedirs(state, mode=0o700, exist_ok=True)
    key, cert = os.path.join(state, "custodian.key"), os.path.join(state, "custodian.crt")
    store = CustodianStore(os.path.join(state, "custodian.db"))
    action = args.custodian_action
    if action == "init":
        fp = certs.generate_identity("agent-keychain custodian", key, cert, hosts=args.host_names or None)
        print(f"Custodian {store.custodian_id} identity created.")
        print(f"  certificate: {cert}\n  fingerprint: {fp}")
        print("\nOn the helper machine: agent-keychain custody pair --host <this host> --port <port> "
              f"--server-cert <copy of {cert}>, then compare the fingerprints shown on both sides.")
        return
    if not (os.path.exists(key) and os.path.exists(cert)):
        print("Error: run `agent-keychain custodian init` first.", file=sys.stderr)
        sys.exit(1)
    if action == "trust":
        with open(args.cert) as f:
            pem = f.read()
        fp = store.trust_peer(pem, args.label or "helper")
        print(f"Trusted helper {fp} ({args.label or 'helper'}). Compare this fingerprint with the one the helper printed.")
        return
    if action == "status":
        with open(cert, "rb") as f:
            fp = certs.spki_fingerprint(f.read())
        print(f"custodian {store.custodian_id}  fingerprint {fp}")
        for pr in store.peers():
            print(f"  peer {pr['fingerprint']}  {pr['label']}")
        shares = store._conn.execute("SELECT credential_id, name, epoch FROM shares").fetchall()
        for sh in shares:
            print(f"  share {sh['credential_id']}  {sh['name']}  epoch {sh['epoch']}")
        return
    if action == "log":
        import time as _time
        for e in store.log(args.limit):
            print(f"{_time.strftime('%Y-%m-%d %H:%M:%S', _time.localtime(e['ts']))}  {e['credential_id']}  "
                  f"{e['outcome']:<9}{e['reason'] or ''}  {e['digest'][:12]}…")
        return
    if action == "serve":
        host, _, port = args.listen.rpartition(":")
        server = CustodianServer(store, key, cert)
        if not store.peers():
            print("No helper is trusted yet; run `agent-keychain custodian trust <helper.crt>` first.", file=sys.stderr)
            sys.exit(1)
        print(f"custodian {store.custodian_id} serving on {host or '0.0.0.0'}:{port} (TLS 1.3 mTLS, "
              f"{len(store.peers())} trusted helper(s)); Ctrl-C to stop")
        asyncio.run(server.serve(host or "0.0.0.0", int(port)))


def cmd_custody(args):
    """Helper side: identity, pairing, status."""
    from agent_keychain.custody.client import ensure_identity, identity_paths
    action = args.custody_action
    if action == "init":
        fp = ensure_identity()
        _, cert = identity_paths()
        print(f"Helper custody identity ready.\n  certificate: {cert}\n  fingerprint: {fp}")
        print("\nCopy the certificate to the custodian host and run there: agent-keychain custodian trust <file>")
        return
    h = _helper_client()
    if action == "pair":
        with open(args.server_cert) as f:
            pem = f.read()
        if h is None:
            print("Pairing is a helper-mode operation (agent-keychain helper plan).", file=sys.stderr)
            sys.exit(1)
        info = h.call("custody_pair", host=args.host, port=args.port, server_cert_pem=pem, label=args.label or "")
        print(f"Custodian {info['id']} at {info['host']}:{info['port']} pinned ({info['fingerprint']}).")
        print(f"Helper fingerprint: {info['helper_fingerprint']}")
        if not info["paired"]:
            print("The custodian does not trust this helper yet: copy the helper certificate there and run "
                  "`agent-keychain custodian trust <file>`, then compare both fingerprints.")
        return
    if action == "status":
        rows = h.call("custodians") if h is not None else []
        if not rows:
            print("No custodian paired. Steps: `agent-keychain custodian init` on the second host, then "
                  "`agent-keychain custody pair` here.")
            return
        for r in rows:
            print(f"{r['id']}  {r['host']}:{r['port']}  {r.get('label', '')}  {r['fingerprint']}")
        return


def cmd_split(args):
    h = _helper_client()
    if h is None:
        print("Split custody is a helper-mode feature (agent-keychain helper plan).", file=sys.stderr)
        sys.exit(1)
    entry = h.call("split", name=args.name, custodian=args.custodian)
    print(f"'{args.name}' is now split: k1 stays in the helper, k2 is held by custodian {entry['split_custodian']} "
          f"(epoch {entry['share_epoch']}).\nLabel to remember: split custody at rest — the full token exists only "
          f"in the isolated worker during an attempt.")


def cmd_gateway(args):
    from agent_keychain.gateway import service as gw_service
    from agent_keychain.gateway.profiles import PROFILES
    from agent_keychain.helper import client as hclient
    action = args.gateway_action
    if hclient.helper_mode() and action in ("install", "uninstall", "run"):
        print("Error: in helper mode the gateway is served by the helper daemon; use `agent-keychain helper status`.",
              file=sys.stderr)
        sys.exit(1)
    if action == "install":
        print(gw_service.install(args.port))
    elif action == "uninstall":
        print(gw_service.uninstall())
    elif action == "run":
        gw_service.run(foreground=True, listen_port=args.port)
    else:  # status
        installed = gw_service.is_installed()
        listening = gw_service.is_listening() if installed else False
        print(f"service:   {'installed' if installed else 'not installed'}")
        print(f"listener:  127.0.0.1:{gw_service.port()} ({'answering' if listening else 'not answering'})")
        print("base URLs for tools:")
        for name, profile in PROFILES.items():
            env_hint = f"  ({profile.base_url_env})" if profile.base_url_env else "  (set in the tool's config)"
            print(f"  {name:<11}{profile.base_url(gw_service.port())}{env_hint}")


def cmd_keys(args):
    from agent_keychain.gateway.registry import Registry
    registry = _registry()
    bindings = registry.list_bindings(include_revoked=args.all)
    if not bindings:
        print("No surrogate keys issued. `agent-keychain import --from-file <dotenv> --scrub` creates them.")
        return
    print(f"{'HANDLE':<20}{'CREDENTIAL':<20}{'SERVICE':<12}{'STATUS':<12}{'TODAY':<22}SOURCE")
    for b in bindings:
        if b.revoked_at:
            status = "revoked"
        elif b.verified_at:
            status = "verified"
        else:
            status = "unverified"
        reqs, tokens, usd = registry.usage_summary(b.id)
        today = f"{reqs} req, {tokens:,} tok, ${usd:.2f}"
        print(f"{b.handle + '…':<20}{b.credential:<20}{b.service_type:<12}{status:<12}{today:<22}{b.source}")


def cmd_revoke_key(args):
    from agent_keychain.gateway.registry import Registry
    registry = _registry()
    matches = [b for b in registry.find_by_handle(args.handle.rstrip("…")) if b.active]
    if not matches:
        print(f"No active surrogate key matches '{args.handle}'.", file=sys.stderr)
        sys.exit(1)
    if len(matches) > 1:
        print(f"'{args.handle}' is ambiguous: " + ", ".join(b.handle for b in matches), file=sys.stderr)
        sys.exit(1)
    registry.revoke(matches[0].id)
    print(f"Revoked {matches[0].handle}… (credential '{matches[0].credential}' is untouched; "
          f"the tool at {matches[0].source} can no longer use it).")


def cmd_alerts(args):
    from agent_keychain.gateway.registry import Registry
    import time as _time
    registry = _registry()
    alerts = registry.pending_alerts()
    if not alerts:
        print("No pending alerts.")
        return
    for a in alerts:
        when = _time.strftime("%Y-%m-%d %H:%M", _time.localtime(a["ts"]))
        print(f"[{when}] {a['kind']}: {a['message']}")
    if args.ack:
        print(f"\nAcknowledged {registry.acknowledge_alerts()} alert(s).")


def cmd_budget(args):
    """Set or show a credential's gateway limits (daily spend / tokens / rpm / max output)."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    from agent_keychain.gateway.profiles import profile_for, limits_for
    vault = _vault()
    entry = vault.get(args.name)
    if entry is None:
        print(f"Error: credential '{args.name}' not found.", file=sys.stderr)
        sys.exit(1)
    profile = profile_for(entry.service_type)
    if profile is None:
        print(f"Error: '{args.name}' ({entry.service_type}) is not a gateway-capable service.", file=sys.stderr)
        sys.exit(1)
    values = (args.daily_usd, args.daily_tokens, args.rpm, args.rpm_credential, args.max_output)
    if any(v is not None for v in values) or args.reset:
        try:
            vault.set_budget(args.name, daily_usd=args.daily_usd, daily_tokens=args.daily_tokens, rpm=args.rpm,
                             rpm_credential=args.rpm_credential, max_output_tokens=args.max_output, reset=args.reset)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(2)
        entry = vault.get(args.name)
    lim = limits_for(profile, entry)
    defaults = limits_for(profile)

    def show(label, value, default, fmt):
        tag = "" if value == default else "  (custom; default " + fmt.format(default) + ")"
        print(f"  {label:<24}{fmt.format(value)}{tag}")

    print(f"Gateway limits for '{args.name}' ({entry.service_type}):")
    show("daily estimated spend", lim.daily_usd, defaults.daily_usd, "${:.2f}")
    show("daily tokens", lim.daily_tokens, defaults.daily_tokens, "{:,}")
    show("requests/min per surrogate", lim.rpm_per_surrogate, defaults.rpm_per_surrogate, "{}")
    show("requests/min credential-wide", lim.rpm_per_credential, defaults.rpm_per_credential, "{}")
    show("max output tokens", lim.max_output_tokens, defaults.max_output_tokens, "{:,}")
    print("\nThe spend figure is an estimate from a versioned price table, not a billing guarantee.")


def cmd_verify(args):
    """Run a command and report which surrogate keys it exercised."""
    import subprocess
    from agent_keychain.gateway.registry import Registry
    command = list(args.verify_command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("Usage: agent-keychain verify -- <command> [args...]", file=sys.stderr)
        sys.exit(2)
    registry = _registry()
    before = {b.id: b.request_count for b in registry.list_bindings()}
    rc = subprocess.call(command)
    exercised = [b for b in registry.list_bindings() if b.request_count > before.get(b.id, 0)]
    print()
    if exercised:
        for b in exercised:
            print(f"✓ {b.handle}… ({b.credential}) was used through the gateway "
                  f"({b.request_count - before.get(b.id, 0)} request(s))")
    else:
        print("✗ No gateway traffic observed. The tool may ignore the base URL variable or hard-code "
              "its endpoint; in that case it cannot be protected by the gateway (see `agent-keychain gateway status`).")
    sys.exit(rc)


def cmd_register_mcp(args):
    """Register the Agent Keychain MCP server for Claude Code or Cursor."""
    server_cmd = sys.executable
    server_args = ["-m", "agent_keychain.mcp_server.server"]
    entry = {"command": server_cmd, "args": server_args}

    if args.cursor:
        target = os.path.join(os.getcwd(), ".cursor", "mcp.json")
    else:
        target = os.path.join(os.getcwd(), ".mcp.json")

    os.makedirs(os.path.dirname(target), exist_ok=True) if os.path.dirname(target) else None
    config = {}
    if os.path.isfile(target):
        try:
            with open(target) as f:
                config = json.load(f)
        except (json.JSONDecodeError, OSError):
            config = {}
    config.setdefault("mcpServers", {})["agent-keychain"] = entry
    with open(target, "w") as f:
        json.dump(config, f, indent=2)
    client = "Cursor" if args.cursor else "Claude Code"
    print(f"Registered Agent Keychain MCP server for {client} in {target}.")
    print("Restart the client to load it.")


def cmd_scan(args):
    """Find credentials living outside the vault (env vars + common files)."""
    from agent_keychain.guard.env_scanner import scan_environment
    findings = scan_environment(extra_files=args.path or None)
    if not findings:
        print("No credentials found outside the vault. ✓")
        return

    # Group by source for a readable report (values are never shown).
    by_source: dict[str, list[dict]] = {}
    for f in findings:
        by_source.setdefault(f["source"], []).append(f)

    print(f"Found credentials outside the vault in {len(by_source)} location(s):\n")
    for source, items in by_source.items():
        kinds = ", ".join(f"{i['count']}x {i['type']}" for i in items)
        print(f"  {source}\n      {kinds}")
    print("\nThese are readable by any agent with shell access. Move them into the")
    print("vault so requests go through the proxy instead:")
    print("  agent-keychain store <name> --type <service> --allowed-domain <host>")


def cmd_ui(args):
    """Serve the local management app on 127.0.0.1 and open it in a browser."""
    from agent_keychain.ui.server import run
    sys.exit(run(port=args.port, open_browser=not args.no_open))


def cmd_app(args):
    """Open the local management app in its own window."""
    from agent_keychain.ui.app import run_app
    sys.exit(run_app())


def cmd_delete(args):
    """Delete a credential from the OS keychain."""
    from agent_keychain.vault.keychain_vault import KeychainVault
    vault = _vault()
    if vault.delete(args.name):
        print(f"Deleted '{args.name}'")
    else:
        print(f"Credential '{args.name}' not found.")


def main():
    parser = argparse.ArgumentParser(
        prog="agent-keychain",
        description="Credential isolation framework for AI coding agents",
    )
    sub = parser.add_subparsers(dest="command")

    # install
    sub.add_parser("install", help="Install credential guard hook for Claude Code")

    sub.add_parser("doctor", help="Verify every protection layer is wired up")

    # uninstall
    sub.add_parser("uninstall", help="Remove credential guard hook")

    # store
    p_store = sub.add_parser("store", help="Store a credential in the OS keychain")
    p_store.add_argument("name", help="Credential name (e.g. github-personal)")
    p_store.add_argument("--type", required=True, dest="service_type", help="Service type (e.g. github, aws)")
    p_store.add_argument("--description", default="", help="Optional description")
    p_store.add_argument("--auth-type", default="bearer", dest="auth_type",
                         choices=["bearer", "basic", "api-key"],
                         help="Authentication type (default: bearer)")
    p_store.add_argument("--ttl", type=int, default=None,
                         help="Time-to-live in seconds (credential expires after this duration)")
    p_store.add_argument("--allowed-domain", dest="allowed_domain", action="append", default=[],
                         help="Domain this credential may be used against (repeatable, suffix match)")
    p_store.add_argument("--allow-any", dest="allow_any", action="store_true",
                         help="Store the credential unrestricted (sendable to any host) — use with care")
    p_store.add_argument("--rotate-after", dest="rotate_after", type=int, default=None,
                         help="Rotation policy in days; the credential is flagged overdue after this long")
    p_store.add_argument("--allowed-method", dest="allowed_method", action="append", default=[],
                         help="Restrict to an HTTP method (repeatable, e.g. GET). Default: any")
    p_store.add_argument("--allowed-path", dest="allowed_path", action="append", default=[],
                         help="Restrict to a URL path glob (repeatable, e.g. /repos/*). Default: any")
    p_store.add_argument("--rate-limit", dest="rate_limit", type=int, default=None,
                         help="Max requests per minute for this credential (default: unlimited)")
    p_store.add_argument("--allowed-command", dest="allowed_command", action="append", default=[],
                         help="Command this credential may be injected into via exec (repeatable, e.g. aws)")
    p_store.add_argument("--require-approval", dest="require_approval", action="store_true",
                         help="Block use until a human opens a grant window (agent-keychain grant)")

    # list
    sub.add_parser("list", help="List stored credentials")

    # rotate
    p_rotate = sub.add_parser("rotate", help="Replace the secret for an existing credential")
    p_rotate.add_argument("name", help="Credential name to rotate")

    # grant / revoke
    p_grant = sub.add_parser("grant", help="Open a time-limited approval window for a credential")
    p_grant.add_argument("name", help="Credential name")
    p_grant.add_argument("--for", dest="duration", required=True, help="Window length, e.g. 30s, 5m, 2h")
    p_revoke = sub.add_parser("revoke", help="Close a credential's approval window immediately")
    p_revoke.add_argument("name", help="Credential name")

    # scope
    p_scope = sub.add_parser("scope", help="Set request scope (methods/paths) for an existing credential")
    p_scope.add_argument("name", help="Credential name")
    p_scope.add_argument("--allowed-method", dest="allowed_method", action="append", default=[],
                         help="HTTP method to allow (repeatable)")
    p_scope.add_argument("--allowed-path", dest="allowed_path", action="append", default=[],
                         help="URL path glob to allow (repeatable)")

    # allow-domain
    p_allow = sub.add_parser("allow-domain", help="Add allowed domain(s) to an existing credential")
    p_allow.add_argument("name", help="Credential name")
    p_allow.add_argument("--allowed-domain", dest="allowed_domain", action="append", required=True,
                         help="Domain to allow (repeatable, suffix match)")

    # migrate
    sub.add_parser("migrate", help="Backfill allowed domains for credentials that have none")

    # audit
    p_audit = sub.add_parser("audit", help="Show recent credential-usage audit events")
    p_audit.add_argument("--limit", type=int, default=20, help="Max events to show (default: 20)")
    p_audit.add_argument("--credential", default=None, help="Filter by credential name")
    p_audit.add_argument("--blocked-only", dest="blocked_only", action="store_true",
                         help="Show only blocked (denied) requests")
    p_audit.add_argument("--suspicious", action="store_true",
                         help="Summarize repeated blocked requests (probing / misuse signal)")

    # exec
    p_exec = sub.add_parser("exec", help="Run a command with a stored secret injected (never exposed)")
    p_exec.add_argument("--credential", required=True, help="Credential to inject")
    p_exec.add_argument("--env", action="append", default=[],
                        help="Env var to set to the secret in the child (repeatable)")
    p_exec.add_argument("--sandbox", action="store_true",
                        help="Run under an OS sandbox that denies reads of credential files (macOS only)")
    p_exec.add_argument("exec_command", nargs=argparse.REMAINDER, metavar="-- command ...",
                        help="-- followed by the command to run (use {secret} as an arg placeholder)")

    # allow-command
    p_allow_cmd = sub.add_parser("allow-command", help="Add allowed exec command(s) to a credential")
    p_allow_cmd.add_argument("name", help="Credential name")
    p_allow_cmd.add_argument("--command", action="append", required=True,
                             help="Command basename to allow (repeatable)")

    # import
    p_import = sub.add_parser("import", help="Import secrets from a KEY=value file into the vault")
    p_import.add_argument("--from-file", dest="from_file", required=True, help="File to import from (.env, credentials, ...)")
    p_import.add_argument("--type", default="", dest="type", help="Service type override for imported secrets")
    p_import.add_argument("--allowed-domain", dest="allowed_domain", action="append", default=[],
                          help="Bind imported secrets to a domain (repeatable)")
    p_import.add_argument("--allow-any", dest="allow_any", action="store_true", help="Import unrestricted")
    p_import.add_argument("--prefix", default="", help="Name prefix for imported credentials")
    p_import.add_argument("--scrub", action="store_true",
                          help="Rewrite the file in place: gateway surrogates for LLM keys, scrub marker for the rest (no backup)")
    p_import.add_argument("--no-gateway", dest="no_gateway", action="store_true",
                          help="Do not issue surrogate keys; scrub every secret with the marker")

    # helper (separate-account daemon)
    p_helper = sub.add_parser("helper", help="Run the credential holder under its own OS account")
    p_helper.add_argument("helper_action", choices=["plan", "install", "uninstall", "status", "migrate", "build-wheelhouse"])
    p_helper.add_argument("target", nargs="?", default="./wheelhouse", help="build-wheelhouse: output directory")
    p_helper.add_argument("--owner", default=None, help="Installation owner account (default: the sudo caller)")
    p_helper.add_argument("--port", type=int, default=None, help="Gateway loopback port (default 7421)")
    p_helper.add_argument("--wheelhouse", default=None, help="install: directory of wheels (offline, default)")
    p_helper.add_argument("--online", action="store_true", help="install: fetch agent-keychain from the package index instead")
    p_helper.add_argument("--python", default=None,
                          help="install: the Python the helper runs on (use a root-owned one; default: this interpreter)")
    p_helper.add_argument("--dry-run", dest="dry_run", action="store_true", help="install: print the commands only")
    p_helper.add_argument("--purge", action="store_true", help="uninstall: also delete the helper's state (credentials)")
    p_helper.add_argument("--keep-source", dest="keep_source", action="store_true",
                          help="migrate: leave the user-mode copies in place (default: remove after verification)")

    # approvals
    sub.add_parser("pending", help="List requests and changes waiting for a human's approval")
    p_approve = sub.add_parser("approve", help="Approve a pending request/change with this machine's approver device")
    p_approve.add_argument("challenge_id", nargs="?", default=None, help="Approval id (prefix); default: the only one pending")
    p_deny = sub.add_parser("deny", help="Deny (cancel) a pending approval")
    p_deny.add_argument("challenge_id")
    p_tid = sub.add_parser("touchid", help="Turn approval by Touch ID on or off (helper mode, macOS)")
    p_tid.add_argument("touchid_action", choices=["on", "off", "status"], nargs="?", default="status")

    p_apr = sub.add_parser("approver", help="Set up / enroll / list / revoke approver devices")
    p_apr.add_argument("approver_action", choices=["setup", "add", "list", "revoke"])
    p_apr.add_argument("approver_id", nargs="?", default=None, help="revoke: approver id")
    p_apr.add_argument("--kind", choices=["secure-enclave", "software"], default=None)
    p_apr.add_argument("--label", default=None)
    p_apr.add_argument("--public-key", dest="public_key", default=None, help="add: PEM public key file")
    p_apr.add_argument("--signer", default=None, help="setup (secure-enclave): path of the compiled signer")
    p_am = sub.add_parser("approval-mode", help="Show or set a credential's approval mode")
    p_am.add_argument("name")
    p_am.add_argument("mode", nargs="?", choices=["quiet", "window", "per-request"], default=None)
    p_broker = sub.add_parser("approve-broker", help="Watch for pending approvals and notify (user session)")
    p_broker.add_argument("--interval", type=float, default=2.0)

    # split custody
    p_cust = sub.add_parser("custodian", help="Run a custodian (second host) holding k2 shares")
    p_cust.add_argument("custodian_action", choices=["init", "trust", "serve", "status", "log"])
    p_cust.add_argument("cert", nargs="?", default=None, help="trust: the helper's certificate file")
    p_cust.add_argument("--state", default="~/.agent-keychain-custodian", help="State directory")
    p_cust.add_argument("--listen", default="0.0.0.0:7443", help="serve: HOST:PORT")
    p_cust.add_argument("--label", default=None)
    p_cust.add_argument("--host-names", dest="host_names", action="append", default=[], help="init: extra SANs")
    p_cust.add_argument("--limit", type=int, default=50)
    p_cdy = sub.add_parser("custody", help="Helper side of split custody: identity and pairing")
    p_cdy.add_argument("custody_action", choices=["init", "pair", "status"])
    p_cdy.add_argument("--host", default=None)
    p_cdy.add_argument("--port", type=int, default=7443)
    p_cdy.add_argument("--server-cert", dest="server_cert", default=None, help="pair: the custodian's certificate file")
    p_cdy.add_argument("--label", default=None)
    p_split = sub.add_parser("split", help="Split a credential: k1 here, k2 at a paired custodian")
    p_split.add_argument("name")
    p_split.add_argument("--custodian", required=True, help="Custodian id from `agent-keychain custody status`")

    # gateway
    p_gw = sub.add_parser("gateway", help="Manage the local gateway that serves surrogate keys to tools")
    p_gw.add_argument("gateway_action", choices=["install", "uninstall", "status", "run"])
    p_gw.add_argument("--port", type=int, default=None, help="Loopback port (default 7421)")

    # keys / revoke-key / alerts / verify
    p_keys = sub.add_parser("keys", help="List surrogate keys handed to tools, with today's usage")
    p_keys.add_argument("--all", action="store_true", help="Include revoked keys")
    p_rk = sub.add_parser("revoke-key", help="Revoke one surrogate key (the real credential stays)")
    p_rk.add_argument("handle", help="Handle shown by `agent-keychain keys` (prefix is enough)")
    p_alerts = sub.add_parser("alerts", help="Show gateway alerts (budget, unknown models)")
    p_alerts.add_argument("--ack", action="store_true", help="Mark shown alerts as acknowledged")
    p_budget = sub.add_parser("budget", help="Show or set a credential's gateway limits (spend, tokens, rpm, output)")
    p_budget.add_argument("name", help="Credential name")
    p_budget.add_argument("--daily-usd", dest="daily_usd", type=float, default=None, help="Daily estimated-spend cap in USD")
    p_budget.add_argument("--daily-tokens", dest="daily_tokens", type=int, default=None, help="Daily token cap")
    p_budget.add_argument("--rpm", type=int, default=None, help="Requests per minute per surrogate key")
    p_budget.add_argument("--rpm-credential", dest="rpm_credential", type=int, default=None,
                          help="Requests per minute across all surrogates of this credential")
    p_budget.add_argument("--max-output", dest="max_output", type=int, default=None,
                          help="Max output tokens per request (larger requests are clamped)")
    p_budget.add_argument("--reset", action="store_true", help="Return every limit to the service default")
    p_verify = sub.add_parser("verify", help="Run a tool and confirm it talks to the gateway")
    p_verify.add_argument("verify_command", nargs=argparse.REMAINDER, metavar="-- command ...")

    # register-mcp
    p_reg = sub.add_parser("register-mcp", help="Register the MCP server for Claude Code (or Cursor)")
    p_reg.add_argument("--cursor", action="store_true", help="Write Cursor config (.cursor/mcp.json) instead of .mcp.json")

    # scan
    p_scan = sub.add_parser("scan", help="Find credentials living outside the vault (env vars + common files)")
    p_scan.add_argument("--path", action="append", default=[],
                        help="Additional file to scan (repeatable)")

    # delete
    p_ui = sub.add_parser("ui", help="Open the local app: manage keys and see where each was used")
    p_ui.add_argument("--port", type=int, default=7421, help="Loopback port to listen on (default: 7421)")
    p_ui.add_argument("--no-open", action="store_true", help="Print the URL instead of opening a browser")

    sub.add_parser("app", help="Open the local app in its own window (needs: pip install 'agent-keychain[app]')")

    p_delete = sub.add_parser("delete", help="Delete a credential")
    p_delete.add_argument("name", help="Credential name to delete")

    args = parser.parse_args()

    commands = {
        "install": cmd_install,
        "uninstall": cmd_uninstall,
        "doctor": cmd_doctor,
        "store": cmd_store,
        "list": cmd_list,
        "rotate": cmd_rotate,
        "grant": cmd_grant,
        "revoke": cmd_revoke,
        "scope": cmd_scope,
        "allow-domain": cmd_allow_domain,
        "migrate": cmd_migrate,
        "audit": cmd_audit,
        "exec": cmd_exec,
        "allow-command": cmd_allow_command,
        "import": cmd_import,
        "helper": cmd_helper,
        "pending": cmd_pending,
        "approve": cmd_approve,
        "deny": cmd_deny,
        "approver": cmd_approver,
        "touchid": cmd_touchid,
        "approval-mode": cmd_approval_mode,
        "approve-broker": cmd_approve_broker,
        "custodian": cmd_custodian,
        "custody": cmd_custody,
        "split": cmd_split,
        "gateway": cmd_gateway,
        "keys": cmd_keys,
        "revoke-key": cmd_revoke_key,
        "alerts": cmd_alerts,
        "budget": cmd_budget,
        "verify": cmd_verify,
        "register-mcp": cmd_register_mcp,
        "scan": cmd_scan,
        "ui": cmd_ui,
        "app": cmd_app,
        "delete": cmd_delete,
    }

    if args.command in commands:
        try:
            commands[args.command](args)
        except Exception as exc:  # helper-mode errors get a readable exit
            from agent_keychain.helper.proxy import NeedsRoot
            from agent_keychain.helper.client import HelperUnavailable, HelperError
            if isinstance(exc, NeedsRoot):
                _needs_root_exit(exc)
            if isinstance(exc, HelperUnavailable):
                print(f"Error: {exc}", file=sys.stderr)
                sys.exit(1)
            if isinstance(exc, HelperError):
                print(f"Error: helper refused: {exc.message}", file=sys.stderr)
                sys.exit(1)
            raise
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
