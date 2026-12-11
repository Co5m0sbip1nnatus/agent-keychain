"""
Agent Keychain Logger
Structured logging that never includes secret values.

The log directory is ``~/.agent-keychain`` for user-mode processes and
whatever AGENT_KEYCHAIN_LOG_DIR names for the helper daemon (its state
directory; the service account has no usable home). If the directory cannot
be created or written, logging degrades to the console instead of refusing to
start: a security daemon that cannot start protects nothing.
"""

import logging
import os


def log_dir() -> str:
    return os.environ.get("AGENT_KEYCHAIN_LOG_DIR") or os.path.expanduser("~/.agent-keychain")


def get_logger(name: str) -> logging.Logger:
    """Get a logger instance with file (best-effort) and console handlers."""
    logger = logging.getLogger(f"agent-keychain.{name}")

    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    # File handler — detailed logs; best-effort
    try:
        directory = log_dir()
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fh = logging.FileHandler(os.path.join(directory, "agent-keychain.log"))
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        logger.addHandler(fh)
    except OSError:
        pass

    # Console handler — warnings and above only
    ch = logging.StreamHandler()
    ch.setLevel(logging.WARNING)
    ch.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(ch)

    return logger
