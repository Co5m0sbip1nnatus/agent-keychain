"""
Client side of the helper protocol, used by the CLI, the MCP server and the
hook.

Mode detection: a root-owned config file (``/etc/agent-keychain/helper.json``,
override with AGENT_KEYCHAIN_HELPER_CONFIG) names the control socket and the
gateway port. If it exists, the machine is in helper mode and **every**
credential operation goes through the daemon; if the daemon cannot be reached
the caller fails closed (``HelperUnavailable``) — it never falls back to a
user-mode vault, which would silently recreate the account-sharing the helper
exists to remove. Without the file, user mode applies and this module is not
consulted.
"""

import json
import os
import socket
from typing import Any, Optional

from agent_keychain.helper.protocol import (
    Request, ProtocolError, read_frame_sync, MAX_RESPONSE_FRAME, MAX_RESPONSE_TOTAL, REQUEST_DEADLINE,
)

DEFAULT_CONFIG = "/etc/agent-keychain/helper.json"


class HelperUnavailable(Exception):
    """Helper mode is configured but the daemon did not answer: fail closed."""


class HelperError(Exception):
    def __init__(self, code: str, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def config_path() -> str:
    """The mode file to trust.

    The root-owned default always wins when it exists: an environment
    variable set in the agent's account must not be able to switch helper
    mode off (that would re-enable user-mode fallback) or point clients at an
    impersonating socket. A root process never honours the override at all.
    The override exists for development and tests, where no root-owned file
    is present.
    """
    if os.path.isfile(DEFAULT_CONFIG) or os.geteuid() == 0:
        return DEFAULT_CONFIG
    return os.environ.get("AGENT_KEYCHAIN_HELPER_CONFIG", DEFAULT_CONFIG)


def _trusted_mode_file(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    if path == DEFAULT_CONFIG:
        # must be root-owned and not writable by group/other
        return st.st_uid == 0 and not (st.st_mode & 0o022)
    return True   # dev/test override (only reachable when no root-owned file exists and not root)


def load_config() -> Optional[dict]:
    path = config_path()
    if not _trusted_mode_file(path):
        return None
    try:
        with open(path) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return None
    return cfg if isinstance(cfg, dict) and cfg.get("control_socket") else None


def helper_mode() -> bool:
    """True when this machine is configured for helper mode (fail-closed from here on)."""
    return os.path.isfile(config_path())


class HelperClient:
    def __init__(self, control_socket: str, timeout: float = REQUEST_DEADLINE):
        self.control_socket = control_socket
        self.timeout = timeout

    @classmethod
    def from_config(cls) -> "HelperClient":
        cfg = load_config()
        if cfg is None:
            raise HelperUnavailable(f"helper mode is configured ({config_path()}) but the config is unreadable "
                                    f"or incomplete; refusing to fall back to a user-mode vault")
        return cls(cfg["control_socket"])

    def call(self, op: str, **args: Any) -> Any:
        """Perform one operation; returns the result frame's data (or the list
        of streamed frames for http_request-style ops)."""
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect(self.control_socket)
        except OSError as exc:
            raise HelperUnavailable(f"cannot reach the agent-keychain helper at {self.control_socket} ({exc}); "
                                    f"run `agent-keychain helper status`") from exc
        try:
            sock.sendall(Request(op=op, args=args).encode())
            data = None
            total = 0
            while True:
                frame = read_frame_sync(sock, MAX_RESPONSE_FRAME)
                if frame is None:
                    raise HelperUnavailable("helper closed the connection without completing the request")
                total += len(json.dumps(frame))
                if total > MAX_RESPONSE_TOTAL:
                    raise HelperError("too_large", "helper response exceeded the client limit")
                t = frame.get("t")
                if t == "result":
                    data = frame.get("data")
                elif t == "end":
                    return data
                elif t == "error":
                    raise HelperError(frame.get("code", "error"), frame.get("message", "helper error"), frame.get("status"))
        except ProtocolError as exc:
            raise HelperError(exc.code, exc.message) from exc
        except socket.timeout as exc:
            raise HelperUnavailable("helper did not answer in time") from exc
        finally:
            sock.close()

    # convenience wrappers -----------------------------------------------------

    def hello(self) -> dict:
        return self.call("hello")

    def redact(self, text: str) -> dict:
        return self.call("redact", text=text)

    def is_surrogate(self, candidates: list) -> bool:
        return bool(self.call("is_surrogate", candidates=list(candidates)))

    def alert(self, kind: str, key: str, message: str) -> bool:
        return bool(self.call("alert", kind=kind, key=key, message=message))

    def http_request(self, credential_name: str, url: str, method: str = "GET", body: str = "",
                     purpose: str = "", project: str = "") -> str:
        said = {k: v for k, v in (("purpose", purpose), ("project", project)) if v}
        try:
            data = self.call("http_request", credential_name=credential_name, url=url, method=method, body=body, **said)
        except HelperError as exc:
            # A helper from before these fields existed refuses them as unknown
            # arguments, before it looks at the request at all. Ask again the
            # old way rather than fail every request until it is upgraded.
            if not said or exc.code != "bad_args":
                raise
            data = self.call("http_request", credential_name=credential_name, url=url, method=method, body=body)
        return data["text"] if isinstance(data, dict) else str(data)
