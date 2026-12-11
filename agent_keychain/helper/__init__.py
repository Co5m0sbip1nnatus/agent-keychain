"""
Helper mode: the credential holder runs under its own OS account.

In user mode (the default) the vault, policy engine, gateway and audit log
all run as the user — the same account the agent runs as. Helper mode moves
them into a daemon under a dedicated unprivileged account. The user's
processes (the MCP server inside the agent, the CLI, the hook) talk to it over
a Unix domain socket whose peer credentials the daemon verifies; the loopback
gateway for third-party tools is served by the same daemon.

Modules:
  protocol  -- framing, operations, errors shared by daemon and clients
  peer      -- kernel peer credentials of a Unix-socket connection
  authz     -- which peer (user / root) may perform which operation
  service   -- the operations themselves, on top of vault/registry/audit
  daemon    -- socket-activated event loop serving control + gateway
  client    -- client used by CLI / MCP / hook; mode detection, fail-closed
  install   -- account, directories, launchd/systemd definitions
"""
