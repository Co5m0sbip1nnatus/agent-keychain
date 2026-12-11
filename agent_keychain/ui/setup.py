"""First-run set-up behind the app: connect an AI agent, find keys that are
already lying around on this machine.

Connecting an agent means two different things, and the app shows both:

* configured — the agent's own settings name our MCP server. Those files
  belong to the user's account; an agent can edit them, so this alone says
  little.
* connected — the helper received a connection from a process that the
  operating system reports as running under that agent (the MCP server's
  parent chain). That is observed rather than claimed, and it is the
  evidence the app goes by. It is provenance, not authentication: anything
  in the user's account can start a program with an agent's name. Nothing
  is granted on the strength of it; it answers "has the human wired an agent
  up", so that they are not left thinking they are protected when no agent
  uses the vault.

Finding keys reads files in the user's account. Values never leave this
process on their way to the page: the page gets the variable's name, where
it was found and a guess at the service."""
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

SERVER_NAME = "agent-keychain"
SERVER_MODULE = "agent_keychain.mcp_server.server"

# Where agents' own command-line tools usually live. An app started from the
# Dock gets a bare PATH, so these are searched as well.
_EXTRA_PATH = ("~/.local/bin", "~/.claude/local", "/opt/homebrew/bin", "/usr/local/bin", "~/.npm-global/bin",
               "~/.bun/bin", "~/.cargo/bin")


@dataclass(frozen=True)
class Agent:
    id: str
    label: str
    binary: Optional[str]          # its command-line tool, if it has one that registers MCP servers
    names: tuple                   # what its processes are called, lower case, for the observed chain
    restart: str                   # what the human has to do for the agent to start our server


AGENTS = (
    Agent("claude-code", "Claude Code", "claude", ("claude",),
          "Quit Claude Code and start it again (or start a new session)."),
    Agent("codex", "Codex", "codex", ("codex",),
          "Quit Codex and start it again (or start a new session)."),
    Agent("cursor", "Cursor", None, ("cursor",),
          "Quit Cursor and open it again."),
)
_BY_ID = {a.id: a for a in AGENTS}


class SetupError(Exception):
    """Set-up could not be carried out; the message is for the human."""


# --- the command an agent is told to run ---------------------------------------------

def server_command() -> list:
    """The MCP server as the agent should start it: from the root-owned
    installation when there is one (a path that stays put and that the
    agent's account cannot change), otherwise from this interpreter."""
    from agent_keychain.approvers import touch_id
    python = touch_id.INSTALLED_PYTHON if os.path.isfile(touch_id.INSTALLED_PYTHON) else sys.executable
    return [python, "-m", SERVER_MODULE]


def _which(binary: str) -> Optional[str]:
    path = os.pathsep.join([os.environ.get("PATH", "")] + [os.path.expanduser(p) for p in _EXTRA_PATH])
    return shutil.which(binary, path=path)


def _run(cmd: list, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=cwd)


def _atomic_json(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".akc-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path: str) -> Optional[dict]:
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


# --- configured ----------------------------------------------------------------------

def installed(agent: Agent, home: Optional[str] = None) -> bool:
    home = home or os.path.expanduser("~")
    if agent.binary:
        return _which(agent.binary) is not None
    return os.path.isdir(os.path.join(home, ".cursor")) or os.path.isdir("/Applications/Cursor.app")


def configured(agent: Agent, home: Optional[str] = None) -> bool:
    """Do the agent's own settings name our server? Read-only."""
    return _starts_our_server(registered(agent, home))


def _starts_our_server(entry) -> bool:
    """An entry under our name that starts something else is not ours."""
    if not isinstance(entry, dict):
        return False
    args = entry.get("args")
    return isinstance(entry.get("command"), str) and isinstance(args, list) and SERVER_MODULE in args


def registered(agent: Agent, home: Optional[str] = None) -> Optional[dict]:
    """The agent's entry under our name ({"command", "args"}), or None."""
    home = home or os.path.expanduser("~")
    if agent.id in ("claude-code", "cursor"):
        path = os.path.join(home, ".claude.json") if agent.id == "claude-code" else os.path.join(home, ".cursor", "mcp.json")
        servers = (_read_json(path) or {}).get("mcpServers")
        entry = servers.get(SERVER_NAME) if isinstance(servers, dict) else None
        return entry if isinstance(entry, dict) else None
    if agent.id == "codex":
        try:
            import tomllib
            with open(os.path.join(home, ".codex", "config.toml"), "rb") as f:
                servers = tomllib.load(f).get("mcp_servers")
        except (OSError, ValueError, ImportError):
            return None
        entry = servers.get(SERVER_NAME) if isinstance(servers, dict) else None
        return entry if isinstance(entry, dict) else None
    return None


def manual_instructions(agent: Agent) -> str:
    cmd = server_command()
    if agent.id == "claude-code":
        return "claude mcp add --scope user %s -- %s" % (SERVER_NAME, " ".join(_quote(c) for c in cmd))
    if agent.id == "codex":
        return "codex mcp add %s -- %s" % (SERVER_NAME, " ".join(_quote(c) for c in cmd))
    return 'Add to ~/.cursor/mcp.json under "mcpServers": "%s": %s' % (
        SERVER_NAME, json.dumps({"command": cmd[0], "args": cmd[1:]}))


def _quote(arg: str) -> str:
    return arg if re.fullmatch(r"[A-Za-z0-9_./:=+-]+", arg) else "'" + arg.replace("'", "'\\''") + "'"


def connect(agent_id: str, home: Optional[str] = None, install_hook: Optional[Callable[[], None]] = None) -> dict:
    """Register our MCP server with the agent, through the agent's own tool
    where it has one (it knows its settings format; we do not edit a file it
    is busy writing). For Claude Code the guard hook is installed as well."""
    agent = _BY_ID.get(agent_id)
    if agent is None:
        raise SetupError("Unknown agent.")
    home = home or os.path.expanduser("~")
    cmd = server_command()
    if agent.binary:
        tool = _which(agent.binary)
        if tool is None:
            raise SetupError(f"{agent.label} was not found on this Mac. Install it first, or connect another agent.")
        before = registered(agent, home)
        wanted = {"command": cmd[0], "args": cmd[1:]}
        if before is not None and before.get("command") == cmd[0] and before.get("args") == cmd[1:]:
            done = None                                   # already exactly this: nothing to change
        else:
            def add(entry: dict):
                if agent.id == "claude-code":
                    return _run([tool, "mcp", "add-json", "--scope", "user", SERVER_NAME,
                                 json.dumps({"type": "stdio", "command": entry["command"], "args": entry["args"]})])
                return _run([tool, "mcp", "add", SERVER_NAME, "--", entry["command"], *entry["args"]])

            def remove():
                scope = ["--scope", "user"] if agent.id == "claude-code" else []
                return _run([tool, "mcp", "remove", *scope, SERVER_NAME])
            try:
                done = add(wanted)
                if done.returncode != 0 and before is not None:
                    # an entry of that name is in the way: take it out, put ours
                    # in, and if that fails put back what was there
                    remove()
                    done = add(wanted)
                    if done.returncode != 0 and isinstance(before.get("command"), str) \
                            and isinstance(before.get("args"), list):
                        add({"command": before["command"], "args": [str(a) for a in before["args"]]})
            except (OSError, subprocess.SubprocessError) as exc:
                raise SetupError(f"{agent.label}'s own tool could not be run ({type(exc).__name__}).")
        if done is not None and done.returncode != 0:
            detail = (done.stderr or done.stdout or "").strip().splitlines()[-1:] or [""]
            raise SetupError(f"{agent.label} did not accept the registration. {detail[0][:160]}".strip())
    else:
        path = os.path.join(home, ".cursor", "mcp.json")
        data = _read_json(path)
        if data is None and os.path.exists(path):
            raise SetupError("~/.cursor/mcp.json could not be read; it was left untouched.")
        data = data or {}
        servers = data.setdefault("mcpServers", {})
        if not isinstance(servers, dict):
            raise SetupError("~/.cursor/mcp.json has an unexpected shape; it was left untouched.")
        servers[SERVER_NAME] = {"command": cmd[0], "args": cmd[1:]}
        _atomic_json(path, data)
    hook = False
    if agent.id == "claude-code" and install_hook is not None:
        try:
            install_hook()
            hook = True
        except Exception:
            hook = False
    return {"agent": agent.id, "configured": configured(agent, home), "hook": hook, "restart": agent.restart,
            "checked": _check_now(agent, home)}


def disconnect(agent_id: str, home: Optional[str] = None) -> dict:
    """Take our registration out of the agent again (undo of connect). Only an
    entry that starts our server is removed: one of the same name that someone
    pointed elsewhere is theirs."""
    agent = _BY_ID.get(agent_id)
    if agent is None:
        raise SetupError("Unknown agent.")
    home = home or os.path.expanduser("~")
    if not configured(agent, home):
        return {"agent": agent.id, "configured": False}
    if agent.binary:
        tool = _which(agent.binary)
        if tool is None:
            raise SetupError(f"{agent.label} was not found on this Mac.")
        scope = ["--scope", "user"] if agent.id == "claude-code" else []
        try:
            done = _run([tool, "mcp", "remove", *scope, SERVER_NAME])
        except (OSError, subprocess.SubprocessError) as exc:
            raise SetupError(f"{agent.label}'s own tool could not be run ({type(exc).__name__}).")
        if done.returncode != 0:
            detail = (done.stderr or done.stdout or "").strip().splitlines()[-1:] or [""]
            raise SetupError(f"{agent.label} did not remove the registration. {detail[0][:160]}".strip())
    else:
        path = os.path.join(home, ".cursor", "mcp.json")
        data = _read_json(path)
        if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
            raise SetupError("~/.cursor/mcp.json could not be read; it was left untouched.")
        data["mcpServers"].pop(SERVER_NAME, None)
        _atomic_json(path, data)
    return {"agent": agent.id, "configured": configured(agent, home)}


# --- folders where another setting takes our place --------------------------------------
#
# Claude Code reads MCP servers from three places and, for one name, uses the
# most specific: a setting kept for one folder ("local"), then the folder's
# own .mcp.json ("project"), then the account-wide one this app writes. An
# older entry under our name in either of the first two wins in that folder,
# so sessions there start something else (or nothing) while the app, looking
# at the account-wide entry, would call the agent set up.

MAX_SHADOW_FOLDERS = 300


def _short(path: str, home: str) -> str:
    return "~" + path[len(home):] if path == home or path.startswith(home + os.sep) else path


def shadowed(home: Optional[str] = None) -> list:
    """Folders in which Claude Code would not use our registration, each with
    where the other entry is: "local" (kept by Claude Code for that folder;
    this app can remove it) or "project" (the folder's .mcp.json, which may
    be shared with other people and is left to the user)."""
    home = home or os.path.expanduser("~")
    ours = registered(_BY_ID["claude-code"], home)
    if not _starts_our_server(ours):
        return []
    projects = (_read_json(os.path.join(home, ".claude.json")) or {}).get("projects")
    if not isinstance(projects, dict):
        return []

    def launch(entry: dict) -> tuple:
        # everything that decides what gets started: the same command with
        # another environment (a PYTHONPATH, say) starts other code
        return entry.get("command"), entry.get("args"), entry.get("env") or {}

    def other(servers) -> bool:
        entry = servers.get(SERVER_NAME) if isinstance(servers, dict) else None
        return isinstance(entry, dict) and launch(entry) != launch(ours)
    found, looked = [], 0
    for folder, settings in projects.items():
        if not isinstance(folder, str) or not isinstance(settings, dict) or not os.path.isdir(folder):
            continue
        looked += 1                       # folders that still exist, not entries in the file
        if looked > MAX_SHADOW_FOLDERS:
            break
        if other(settings.get("mcpServers")):
            found.append({"folder": _short(folder, home), "path": folder, "where": "local"})
        elif other((_read_json(os.path.join(folder, ".mcp.json")) or {}).get("mcpServers")):
            found.append({"folder": _short(folder, home), "path": folder, "where": "project"})
    return found


def unshadow(path: str, home: Optional[str] = None) -> None:
    """Remove the per-folder entry that takes our place in ``path``, through
    Claude Code's own tool. Only a folder ``shadowed`` reports as "local"."""
    home = home or os.path.expanduser("~")
    if not any(row["path"] == path and row["where"] == "local" for row in shadowed(home)):
        raise SetupError("That folder has no setting of its own to remove.")
    tool = _which("claude")
    if tool is None:
        raise SetupError("Claude Code was not found on this Mac.")
    try:
        done = _run([tool, "mcp", "remove", "--scope", "local", SERVER_NAME], cwd=path)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SetupError(f"Claude Code's own tool could not be run ({type(exc).__name__}).")
    if done.returncode != 0:
        detail = (done.stderr or done.stdout or "").strip().splitlines()[-1:] or [""]
        raise SetupError(f"Claude Code did not remove the setting. {detail[0][:160]}".strip())


def _check_now(agent: Agent, home: str) -> bool:
    """Have the agent start our server once, right away, so the human does not
    have to restart anything to learn that the registration works. Claude Code's
    own status command does exactly that; the server it starts announces itself
    to the helper like any other, which is what "connected" is read from. Agents
    without such a command are confirmed the next time they start."""
    if agent.id != "claude-code":
        return False
    tool = _which(agent.binary)
    if tool is None:
        return False
    try:
        done = subprocess.run([tool, "mcp", "get", SERVER_NAME], capture_output=True, text=True,
                              timeout=45, stdin=subprocess.DEVNULL, cwd=home)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


# --- connected -----------------------------------------------------------------------

def _chain(peer: dict) -> list:
    chain = peer.get("chain") if isinstance(peer, dict) else None
    out = [str(peer.get("exe", ""))] if isinstance(peer, dict) and peer.get("exe") else []
    if isinstance(chain, list):
        out += [str(c) for c in chain]
    return out


def observed_agent(peer: dict) -> Optional[Agent]:
    """Which agent the operating system says this connection came from."""
    from agent_keychain.audit.audit_log import process_label
    # entries are executable paths (".../claude/versions/2.1.339") or labels
    # already shortened ("claude 2.1.339"); either way the first word names it
    names = [process_label(part).split(" ")[0].lower() for part in _chain(peer) if part]
    for agent in AGENTS:
        if any(name == n or name.startswith(n + "-") or name.startswith(n + " ") or name.startswith(n + ".")
               for name in names for n in agent.names):
            return agent
    return None


def status(connections: list, home: Optional[str] = None, since: Optional[dict] = None) -> list:
    """One row per agent: installed, configured, and the latest connection
    the helper saw from it (None if it never saw one). `since` holds, per
    agent, when this app last registered it: a connection seen before that
    belongs to an earlier registration and says nothing about this one."""
    latest: dict = {}
    since = since or {}
    for c in connections or []:
        if not isinstance(c, dict) or c.get("client") != "mcp":
            continue
        agent = observed_agent(c.get("peer") or {})
        if agent is not None and str(c.get("ts") or "") >= str(since.get(agent.id) or ""):
            latest[agent.id] = {"at": c.get("ts"), "via": " < ".join(_chain(c.get("peer") or {}))[:200]}
    rows = []
    for agent in AGENTS:
        is_configured = configured(agent, home)
        seen = latest.get(agent.id)
        rows.append({"id": agent.id, "label": agent.label, "installed": installed(agent, home),
                     "configured": is_configured, "seen": seen,
                     # both: a connection seen once does not outlive its registration
                     "connected": bool(is_configured and seen), "restart": agent.restart})
    return rows


# --- the agent sessions that are open right now ----------------------------------------

PS, LSOF = "/bin/ps", "/usr/sbin/lsof"
MAX_SESSIONS = 40


def _processes() -> list:
    """This account's processes: (pid, parent, has a terminal, started, executable)."""
    done = subprocess.run([PS, "-x", "-o", "pid=,ppid=,tty=,lstart=,comm="], capture_output=True, text=True,
                          timeout=10, stdin=subprocess.DEVNULL)
    rows = []
    for line in done.stdout.splitlines():
        parts = line.split(None, 8)
        if len(parts) < 9 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        try:
            started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.mktime(
                time.strptime(" ".join(parts[3:8]), "%a %b %d %H:%M:%S %Y"))))
        except (ValueError, OverflowError):
            started = ""
        rows.append((int(parts[0]), int(parts[1]), parts[2] not in ("??", "-"), started, parts[8]))
    return rows


def _folder(pid: int, home: str) -> str:
    """The folder a process is working in, written with ~ (empty if unknown)."""
    try:
        done = subprocess.run([LSOF, "-a", "-p", str(pid), "-d", "cwd", "-Fn"], capture_output=True, text=True,
                              timeout=5, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""
    for line in done.stdout.splitlines():
        if line.startswith("n/"):
            path = line[1:]
            return "~" + path[len(home):] if path == home or path.startswith(home + os.sep) else path
    return ""


def sessions(connections: list, home: Optional[str] = None, processes: Optional[list] = None,
             folder: Optional[Callable[[int, str], str]] = None) -> list:
    """Agent sessions open in a terminal, and for each whether it is using the
    vault: it is when a server it started (its child, still running) is one the
    helper recorded a connection from. A session opened before the agent was
    registered has no such child until it is restarted."""
    home = home or os.path.expanduser("~")
    try:
        procs = _processes() if processes is None else processes
    except (OSError, subprocess.SubprocessError):
        return []
    announced = {int(c["peer"]["pid"]) for c in connections or []
                 if isinstance(c, dict) and c.get("client") == "mcp" and isinstance(c.get("peer"), dict)
                 and isinstance(c["peer"].get("pid"), int)}
    parent = {pid: ppid for pid, ppid, _t, _s, _e in procs}
    agent_of = {}
    for pid, _ppid, _tty, _started, exe in procs:
        agent = observed_agent({"exe": exe})
        if agent is not None:
            agent_of[pid] = agent

    def inside_another(pid: int) -> bool:
        seen, cur = set(), parent.get(pid)
        while cur and cur not in seen:
            if cur in agent_of:
                return True
            seen.add(cur)
            cur = parent.get(cur)
        return False

    out = []
    for pid, _ppid, tty, started, _exe in procs:
        agent = agent_of.get(pid)
        if agent is None or not tty or inside_another(pid):
            continue          # no terminal: a status check or a helper process, not a session someone is in
        using = any(p in announced for p, pp, _t, _s, _e in procs if pp == pid)
        out.append({"agent": agent.id, "pid": pid, "started": started,
                    "folder": (folder or _folder)(pid, home), "connected": using})
        if len(out) >= MAX_SESSIONS:
            break
    out.sort(key=lambda r: r["started"], reverse=True)
    return out


# --- keys already on this machine -----------------------------------------------------

_SHELL_FILES = (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".env")
_SKIP_DIRS = {"node_modules", "venv", "env", "site-packages", "__pycache__", "Library", "Applications", "Pictures",
              "Music", "Movies", "Public", "dist", "build", "target", "vendor", "Pods", "DerivedData"}
_NOT_REAL = (".example", ".sample", ".template", ".dist", ".defaults")
MAX_FILE_BYTES = 256 * 1024
MAX_FINDINGS = 200


@dataclass
class Finding:
    id: str
    key: str                 # the variable's name in the file
    name: str                # proposed name in the vault
    service: str
    source: str              # path, shown with ~
    path: str
    value: str = field(repr=False, default="")     # stays in this process
    # the file as it was when searched: removing the key later is refused if
    # the file is no longer this one, byte for byte (see ui/copies.py)
    file_id: tuple = field(repr=False, default=(0, 0))
    digest: str = field(repr=False, default="")

    def public(self, domains: list, exists: bool) -> dict:
        return {"id": self.id, "key": self.key, "name": self.name, "service": self.service,
                "source": self.source, "domains": domains, "exists": exists}


def _is_dotenv(filename: str) -> bool:
    return (filename == ".env" or filename.startswith(".env.")) and not filename.endswith(_NOT_REAL)


def candidate_files(home: str, max_depth: int = 4, deadline: Optional[float] = None, max_files: int = 300,
                    refused: Optional[list] = None) -> list:
    """Shell start-up files in the home directory, and dotenv files in the
    folders under it (not hidden folders, not dependency folders). Folders
    that could not be entered (permissions, macOS privacy settings) are
    appended to ``refused`` so the caller can say what was not looked at."""
    found = [os.path.join(home, f) for f in _SHELL_FILES if os.path.isfile(os.path.join(home, f))]
    base_depth = home.rstrip(os.sep).count(os.sep)

    def could_not_enter(error: OSError) -> None:
        if refused is not None and error.filename:
            refused.append(error.filename)
    for root, dirs, files in os.walk(home, onerror=could_not_enter):
        if deadline is not None and time.monotonic() > deadline or len(found) >= max_files:
            break
        depth = root.rstrip(os.sep).count(os.sep) - base_depth
        dirs[:] = [] if depth >= max_depth else sorted(
            d for d in dirs if not d.startswith(".") and d not in _SKIP_DIRS
            and not os.path.islink(os.path.join(root, d)))
        if depth == 0:
            continue                      # the home directory's own files were taken above
        found += [os.path.join(root, f) for f in sorted(files) if _is_dotenv(f)]
    return list(dict.fromkeys(found))[:max_files]


def _read_plain_file(path: str) -> Optional[str]:
    """The text of a regular file that is not a link, or None. A link could
    lead out of the folders that were promised; a pipe or a device could
    block or never end."""
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        data = os.read(fd, MAX_FILE_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if len(data) > MAX_FILE_BYTES else data.decode("utf-8", errors="replace")


def _identity(path: str, content: str) -> tuple:
    """(device, inode) and SHA-256 of the file, if it still reads as the text
    just parsed; otherwise nothing, and removal from it will be refused."""
    import hashlib
    from agent_keychain.ui import copies
    got = copies.read(path)
    if got is None or got[0] != content:
        return (0, 0), ""
    return (got[2].st_dev, got[2].st_ino), hashlib.sha256(got[1]).hexdigest()


def _vault_name(key: str, taken: set) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")[:56] or "key"
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    taken.add(name)
    return name


def find_keys(home: Optional[str] = None, seconds: float = 8.0) -> list:
    """Secrets in the files above. Values stay in the returned objects."""
    from agent_keychain.onboarding import parse_secret_lines
    home = home or os.path.expanduser("~")
    findings, taken, seen = [], set(), set()
    for path in candidate_files(home, deadline=time.monotonic() + seconds):
        content = _read_plain_file(path)
        if content is None:
            continue
        file_id, digest = _identity(path, content)
        for item in parse_secret_lines(content):
            value = item["value"]
            # a reference to another variable or a command is not a key
            if value.startswith(("$", "`")) or (path, item["key"]) in seen or len(value) < 8:
                continue
            seen.add((path, item["key"]))
            shown = "~" + path[len(home):] if path.startswith(home + os.sep) else path
            findings.append(Finding(id=secrets.token_hex(8), key=item["key"], name=_vault_name(item["key"], taken),
                                    service=item.get("service") or "", source=shown, path=path, value=value,
                                    file_id=file_id, digest=digest))
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


# --- whether set-up has been gone through ----------------------------------------------

def state_path(home: Optional[str] = None) -> str:
    return os.path.join(home or os.path.expanduser("~"), ".agent-keychain", "app.json")


def finished(path: str) -> bool:
    return bool((_read_json(path) or {}).get("setup_finished"))


def mark_finished(path: str) -> None:
    data = _read_json(path) or {}
    data["setup_finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _atomic_json(path, data)
    os.chmod(path, 0o600)


def note_registration(path: str, agent_id: str) -> None:
    """Remember when this app registered an agent (called before it does)."""
    data = _read_json(path) or {}
    marks = data.get("registered_at")
    if not isinstance(marks, dict):
        marks = {}
    marks[agent_id] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    data["registered_at"] = marks
    _atomic_json(path, data)
    os.chmod(path, 0o600)


def registrations(path: str) -> dict:
    marks = (_read_json(path) or {}).get("registered_at")
    return {k: v for k, v in marks.items() if isinstance(v, str)} if isinstance(marks, dict) else {}
