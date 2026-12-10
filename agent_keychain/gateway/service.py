"""
Gateway lifecycle: socket-activated user service on macOS (launchd) and Linux
(systemd --user), plus a foreground mode for development and for platforms
without either.

Socket activation means nothing runs until a tool connects: the service
manager owns the loopback listener, starts the daemon on the first connection
and hands it the socket; the daemon exits after an idle period. No stale
daemon survives an upgrade and there is no port race between two daemons.
"""

import json
import os
import plistlib
import shutil
import socket
import subprocess
import sys
from typing import Optional

from agent_keychain.gateway.server import DEFAULT_PORT

CONFIG_DIR = os.path.expanduser("~/.agent-keychain")
CONFIG_PATH = os.path.join(CONFIG_DIR, "gateway.json")
LAUNCHD_LABEL = "com.agent-keychain.gateway"
LAUNCHD_PLIST = os.path.expanduser(f"~/Library/LaunchAgents/{LAUNCHD_LABEL}.plist")
SYSTEMD_DIR = os.path.expanduser("~/.config/systemd/user")
SYSTEMD_UNIT = "agent-keychain-gateway"
IDLE_EXIT_SECONDS = 300


def load_config() -> dict:
    try:
        with open(CONFIG_PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_config(cfg: dict) -> None:
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    fd = os.open(CONFIG_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)


def port() -> int:
    return int(load_config().get("port", DEFAULT_PORT))


def base_url_for(profile) -> str:
    return profile.base_url(port())


# --- socket activation ------------------------------------------------------

def inherited_socket() -> Optional[socket.socket]:
    """The listening socket handed over by launchd or systemd, if any."""
    # systemd: LISTEN_FDS sockets start at fd 3
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and int(os.environ.get("LISTEN_FDS", "0")) >= 1:
        return socket.socket(fileno=3)
    if sys.platform == "darwin":
        try:
            import ctypes
            libc = ctypes.CDLL(None)
            fds = ctypes.POINTER(ctypes.c_int)()
            count = ctypes.c_size_t(0)
            rc = libc.launch_activate_socket(b"Listener", ctypes.byref(fds), ctypes.byref(count))
            if rc == 0 and count.value >= 1:
                return socket.socket(fileno=fds[0])
        except (OSError, AttributeError):
            return None
    return None


# --- install ----------------------------------------------------------------

def _program_args() -> list[str]:
    return [sys.executable, "-m", "agent_keychain.gateway.service", "run"]


def _service_env() -> dict:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.path.expanduser("~")}
    for k, v in os.environ.items():
        if k.startswith("AGENT_KEYCHAIN_"):
            env[k] = v
    return env


def install(listen_port: Optional[int] = None) -> str:
    """Register the socket-activated service. Returns a human-readable status."""
    cfg = load_config()
    cfg["port"] = int(listen_port or cfg.get("port") or DEFAULT_PORT)
    cfg["python"] = sys.executable
    save_config(cfg)
    if sys.platform == "darwin" and shutil.which("launchctl"):
        return _install_launchd(cfg["port"])
    if shutil.which("systemctl"):
        return _install_systemd(cfg["port"])
    return ("no launchd/systemd found: run `agent-keychain gateway run --foreground` in a terminal "
            f"(listening on 127.0.0.1:{cfg['port']})")


def _install_launchd(listen_port: int) -> str:
    os.makedirs(os.path.dirname(LAUNCHD_PLIST), exist_ok=True)
    log_path = os.path.join(CONFIG_DIR, "gateway.log")
    plist = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": _program_args(),
        "EnvironmentVariables": _service_env(),
        "Sockets": {"Listener": {"SockNodeName": "127.0.0.1", "SockServiceName": str(listen_port),
                                 "SockType": "stream", "SockFamily": "IPv4"}},
        "RunAtLoad": False,
        "KeepAlive": False,
        "StandardErrorPath": log_path,
        "StandardOutPath": log_path,
    }
    with open(LAUNCHD_PLIST, "wb") as f:
        plistlib.dump(plist, f)
    os.chmod(LAUNCHD_PLIST, 0o600)
    domain = f"gui/{os.getuid()}"
    subprocess.run(["launchctl", "bootout", domain, LAUNCHD_PLIST], capture_output=True)
    rc = subprocess.run(["launchctl", "bootstrap", domain, LAUNCHD_PLIST], capture_output=True, text=True)
    if rc.returncode != 0:
        return f"launchd registration failed: {rc.stderr.strip() or rc.stdout.strip()}"
    return f"launchd socket-activated service registered on 127.0.0.1:{listen_port} ({LAUNCHD_PLIST})"


def _install_systemd(listen_port: int) -> str:
    os.makedirs(SYSTEMD_DIR, exist_ok=True)
    env_lines = "\n".join(f'Environment="{k}={v}"' for k, v in _service_env().items())
    socket_unit = f"""[Unit]
Description=Agent Keychain local gateway (socket)

[Socket]
ListenStream=127.0.0.1:{listen_port}
Accept=no
NoDelay=true

[Install]
WantedBy=sockets.target
"""
    service_unit = f"""[Unit]
Description=Agent Keychain local gateway
Requires={SYSTEMD_UNIT}.socket

[Service]
Type=simple
ExecStart={" ".join(_program_args())}
{env_lines}
NoNewPrivileges=true
"""
    with open(os.path.join(SYSTEMD_DIR, f"{SYSTEMD_UNIT}.socket"), "w") as f:
        f.write(socket_unit)
    with open(os.path.join(SYSTEMD_DIR, f"{SYSTEMD_UNIT}.service"), "w") as f:
        f.write(service_unit)
    for cmd in (["systemctl", "--user", "daemon-reload"],
                ["systemctl", "--user", "enable", "--now", f"{SYSTEMD_UNIT}.socket"]):
        rc = subprocess.run(cmd, capture_output=True, text=True)
        if rc.returncode != 0:
            return f"systemd registration failed: {rc.stderr.strip() or rc.stdout.strip()}"
    return f"systemd socket-activated service enabled on 127.0.0.1:{listen_port}"


def uninstall() -> str:
    if sys.platform == "darwin" and os.path.exists(LAUNCHD_PLIST):
        subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}", LAUNCHD_PLIST], capture_output=True)
        os.remove(LAUNCHD_PLIST)
        return "launchd service removed"
    removed = False
    for name in (f"{SYSTEMD_UNIT}.socket", f"{SYSTEMD_UNIT}.service"):
        path = os.path.join(SYSTEMD_DIR, name)
        if os.path.exists(path):
            if name.endswith(".socket") and shutil.which("systemctl"):
                subprocess.run(["systemctl", "--user", "disable", "--now", name], capture_output=True)
            os.remove(path)
            removed = True
    if removed and shutil.which("systemctl"):
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
    return "systemd service removed" if removed else "no gateway service registered"


def is_installed() -> bool:
    if sys.platform == "darwin":
        return os.path.exists(LAUNCHD_PLIST)
    return os.path.exists(os.path.join(SYSTEMD_DIR, f"{SYSTEMD_UNIT}.socket"))


def is_listening(timeout: float = 2.0) -> bool:
    """Connect and expect the gateway's own 401 (no surrogate) answer."""
    try:
        with socket.create_connection(("127.0.0.1", port()), timeout=timeout) as s:
            s.sendall(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            s.settimeout(timeout)
            data = s.recv(4096)
        return b"X-Agent-Keychain-Error" in data or b"akc_" in data
    except OSError:
        return False


# --- run --------------------------------------------------------------------

def run(foreground: bool = False, listen_port: Optional[int] = None) -> None:
    import asyncio
    from agent_keychain.gateway.registry import Registry
    from agent_keychain.gateway.server import Gateway, serve
    from agent_keychain.vault.keychain_vault import KeychainVault

    # The daemon reads vault metadata only; with the file backend this keeps
    # the secrets file unparsed in this process (see FileBackend.get).
    os.environ.setdefault("AGENT_KEYCHAIN_METADATA_ONLY", "1")
    gateway = Gateway(Registry(), KeychainVault())
    sock = inherited_socket()
    if sock is not None:
        asyncio.run(serve(gateway, sock=sock, idle_exit=IDLE_EXIT_SECONDS))
    else:
        asyncio.run(serve(gateway, host="127.0.0.1", port=listen_port or port(),
                          idle_exit=None if foreground else IDLE_EXIT_SECONDS))


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "run":
        run(foreground="--foreground" in sys.argv)
    else:
        print("usage: python -m agent_keychain.gateway.service run [--foreground]", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
