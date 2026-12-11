"""
Value sweep: after a secret is registered, find every other copy of its exact
value under the home directory so nothing readable is left for an agent to
stumble on.

Bounded and read-only: skips VCS metadata, dependency trees, caches,
virtualenvs, symlinks, binaries and files over 1 MiB; reports paths and
counts, never values. Files that are plainly ``KEY=value`` configuration
(dotenv-style) can be rewritten by the caller with the same safe scrubber used
at import; shell histories, logs, backups and anything else are *reported
only* -- they may be live, rotated, or structurally meaningful, and editing
them blindly risks more than it protects.
"""

import os
from dataclasses import dataclass

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__", ".cache",
             "Library", ".Trash", ".npm", ".cargo", ".rustup", "go", ".gradle", ".m2", ".docker",
             "site-packages", "dist", "build", ".pytest_cache", ".mypy_cache", ".tox"}
MAX_FILE_BYTES = 1024 * 1024

KIND_DOTENV = "dotenv"      # safe to rewrite with the import scrubber
KIND_HISTORY = "history"
KIND_LOG = "log"
KIND_BACKUP = "backup"
KIND_OTHER = "other"


@dataclass
class Hit:
    path: str
    count: int
    kind: str


def classify(path: str) -> str:
    name = os.path.basename(path)
    lower = name.lower()
    if lower.endswith("_history") or lower in (".lesshst",):
        return KIND_HISTORY
    if lower.endswith((".log", ".out", ".err")) or "/logs/" in path.replace("\\", "/"):
        return KIND_LOG
    if lower.endswith((".bak", ".orig", "~", ".old", ".backup")):
        return KIND_BACKUP
    if lower.startswith(".env") or lower.endswith((".env", ".envrc", ".properties", ".ini", ".toml", ".cfg")) \
            or lower in ("credentials", "config"):
        return KIND_DOTENV
    return KIND_OTHER


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def sweep(values: list[str], root: str = None) -> list[Hit]:
    """Find files under root containing any of the exact values."""
    root = root or os.path.expanduser("~")
    needles = [v.encode("utf-8") for v in values if v]
    if not needles:
        return []
    hits: list[Hit] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            try:
                if os.path.islink(path):
                    continue
                st = os.stat(path)
                if not os.path.isfile(path) or st.st_size > MAX_FILE_BYTES or st.st_size == 0:
                    continue
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            if _looks_binary(data[:4096]):
                continue
            count = sum(data.count(n) for n in needles)
            if count:
                hits.append(Hit(path=path, count=count, kind=classify(path)))
    return hits
