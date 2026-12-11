"""
Copies of a stored key that are still readable in the user's own files.

Storing a key in the vault does not take it out of the file it came from. As
long as it sits in a dotenv file or a shell start-up file, an agent running as
the user reads it there and the vault protects nothing. This module finds
those copies and takes them out.

What it does, and deliberately does not do:

  * It looks only where the first-run search looks (shell start-up files in
    the home folder, dotenv files in the folders under it). History files,
    logs, backups and anything else are not checked, and the caller says so,
    along with anything in those places it could not read or did not reach.
  * A copy is recognised by its fingerprint. The vault is asked "do you hold
    a key with this fingerprint?" about a value read from the file; no secret
    ever comes out of the vault for this.
  * Removing a copy replaces the value, and only the value, with a marker.
    The line stays, so a program that reads the file fails on an obviously
    wrong value instead of quietly running without one.
  * Only an assignment this module can rewrite without guessing is changed:
    ``NAME=value`` on a line of its own, optionally exported, optionally
    quoted. Anything else is reported for the human to edit.
  * The change is written through one open file: the file is opened, checked
    to be the very file that was looked at (same file, same bytes), and
    rewritten through that same handle. There is no moment at which a path is
    trusted again, so swapping the file for another cannot redirect the write;
    at worst the write lands in a file that has just been replaced and that
    nothing refers to any more. Permissions and other attributes of the file
    stay as they are, because the file itself is never replaced.
  * No backup and no temporary file is made. Either would be another copy.

Writing in place is not atomic: a crash in the middle of the write could
leave the file half old, half new. The files are small and the write is one
call, and the alternative (write a new file, rename it over the old one)
cannot be tied to the file that was checked.

A file's history in git, the shell's history, and the environment of programs
that are already running are other copies this cannot reach. The honest
remedy when a key may have been read is to replace it at its provider.
"""

import hashlib
import os
import re
import secrets
import stat
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from agent_keychain.ui.setup import MAX_FILE_BYTES, candidate_files

# Plain letters and dashes: safe unquoted in a shell file and in a dotenv file.
# (The older "<scrubbed-by-...>" would be read by a shell as a redirection.)
MARKER = "moved-to-agent-keychain"
MAX_COPIES = 200
MAX_FILES = 300

# An assignment that can be rewritten without guessing: nothing after the
# value, and a value with no spaces, quotes, expansions or comment characters.
_PLAIN = re.compile(r"""^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=)(["']?)([^\s"'`$#\\;|&<>()]+)(\3)(\s*)$""")
# Anything that looks like an assignment at all, to report what cannot be rewritten.
_LOOSE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.+?)\s*$")
_QUOTED = re.compile(r"""^(["'])(.*?)\1""")
_FIRST_WORD = re.compile(r"""^([^\s"'`;#]+)""")


class CopyError(Exception):
    """Why a copy was not removed, in words for the human."""


@dataclass
class Copy:
    id: str
    path: str
    source: str                      # the path as shown, with ~
    variable: str                    # the name it is assigned to in the file
    line: int                        # 1-based
    name: str                        # the stored key it is a copy of
    fixable: bool
    why_not: str = ""
    tracked: bool = False            # the file is tracked by git
    file_id: tuple = field(default=(0, 0), repr=False)
    digest: str = field(default="", repr=False)       # of the whole file, when it was read
    value: str = field(default="", repr=False)        # stays in this process

    def public(self) -> dict:
        return {"id": self.id, "source": self.source, "variable": self.variable, "line": self.line,
                "name": self.name, "fixable": self.fixable, "why_not": self.why_not, "tracked": self.tracked}


def _shown(path: str, home: str) -> str:
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def _read_fd(fd: int) -> Optional[tuple]:
    """(bytes, stat) of an open small regular file with a single name."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES or st.st_nlink != 1:
        return None
    chunks, offset = [], 0
    while offset <= MAX_FILE_BYTES:
        chunk = os.pread(fd, MAX_FILE_BYTES + 1 - offset, offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    data = b"".join(chunks)
    return None if len(data) > MAX_FILE_BYTES else (data, st)


def read(path: str) -> Optional[tuple]:
    """(text, bytes, stat) of a small regular file that is not a link and has
    no second name, or None. Text that is not valid UTF-8 is not offered for
    rewriting: writing it back could change bytes that were never looked at."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        got = _read_fd(fd)
    except OSError:
        return None
    finally:
        os.close(fd)
    if got is None:
        return None
    try:
        return got[0].decode("utf-8"), got[0], got[1]
    except UnicodeDecodeError:
        return None


def assignments(text: str) -> list:
    """Every assignment in the text: (line number, variable, value, plain).
    ``plain`` says the line can be rewritten without guessing."""
    out = []
    for i, line in enumerate(text.split("\n"), 1):
        if line.strip().startswith(("#", ";")):
            continue
        body = line[:-1] if line.endswith("\r") else line
        m = _PLAIN.match(body)
        if m:
            out.append((i, m.group(2), m.group(4), True))
            continue
        m = _LOOSE.match(body)
        if m:
            # The value as far as it can be told: what is inside the quotes,
            # or the first word. Enough to recognise a key, not to rewrite the line.
            rest = m.group(2)
            inner = _QUOTED.match(rest)
            word = inner.group(2) if inner else (_FIRST_WORD.match(rest) or [None, ""])[1]
            if word:
                out.append((i, m.group(1), word, False))
    return out


def tracked_by_git(path: str) -> bool:
    """Is the file tracked by a git repository? Then earlier versions of it,
    with the key, are in the repository's history whatever happens here."""
    try:
        done = subprocess.run(
            ["/usr/bin/git", "-c", "core.fsmonitor=false", "-C", os.path.dirname(path), "ls-files", "--error-unmatch",
             "--", os.path.basename(path)],
            capture_output=True, timeout=4, stdin=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_CONFIG_NOSYSTEM": "1", "HOME": os.path.expanduser("~")})
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _copy(path: str, home: str, got: tuple, line: int, variable: str, value: str, plain: bool, name: str,
          tracked: Optional[bool] = None) -> Copy:
    _, data, st = got
    return Copy(id=secrets.token_hex(8), path=path, source=_shown(path, home), variable=variable, line=line, name=name,
                fixable=plain, why_not="" if plain else "This line has more on it than a name and a value. Edit it by hand.",
                tracked=tracked_by_git(path) if tracked is None else tracked,
                file_id=(st.st_dev, st.st_ino), digest=hashlib.sha256(data).hexdigest(), value=value)


def copy_of(path: str, variable: str, value: str, name: str, home: str) -> Optional[Copy]:
    """The first place ``value`` is assigned to ``variable`` in ``path``, as
    the file is right now; None if it is not there."""
    got = read(path)
    if got is None:
        return None
    for line, var, val, plain in assignments(got[0]):
        if var == variable and val == value:
            return _copy(path, home, got, line, var, val, plain, name)
    return None


def find(match: Callable[[str], Optional[str]], home: Optional[str] = None, seconds: float = 8.0) -> dict:
    """Copies of stored keys in the usual files.

    ``match(value)`` names the stored key that has this value, or None; it is
    how the vault is asked without giving anything away (the caller decides
    which key to name when several hold the same value). Returns the copies
    and an account of what was and was not looked at.
    """
    home = home or os.path.expanduser("~")
    deadline = time.monotonic() + seconds
    refused: list = []
    files = candidate_files(home, deadline=deadline, max_files=MAX_FILES + 1, refused=refused)
    limited = len(files) > MAX_FILES
    copies, checked, asked = [], 0, {}
    unread = [_shown(folder, home) + os.sep for folder in refused]          # folders that could not be entered
    # complete = every usual place was looked at, all the way through
    complete = not limited and not refused and time.monotonic() <= deadline

    def out_of_budget() -> bool:
        return time.monotonic() > deadline or len(copies) >= MAX_COPIES
    for path in files[:MAX_FILES]:
        if out_of_budget():
            complete = False
            break
        got = read(path)
        if got is None:
            unread.append(_shown(path, home))
            complete = False                       # a usual place that was not looked at
            continue
        checked += 1
        tracked = None
        for line, variable, value, plain in assignments(got[0]):
            if len(value) < 8 or value == MARKER or value.startswith(("$", "`")):
                continue
            if out_of_budget():                    # also within one long file: every new value is a question to the vault
                complete = False
                break
            if value not in asked:
                asked[value] = match(value)
            name = asked[value]
            if name is None:
                continue
            if tracked is None:
                tracked = tracked_by_git(path)
            copies.append(_copy(path, home, got, line, variable, value, plain, name, tracked))
    return {"copies": copies, "checked": checked, "unread": unread[:20], "unread_count": len(unread),
            "complete": complete}


def remove(copy: Copy) -> str:
    """Replace the copy's value in its file with the marker, and return the
    file's new digest. Raises CopyError and writes nothing unless the file
    opened is exactly the file that was looked at."""
    if not copy.fixable:
        raise CopyError(copy.why_not or "This line cannot be changed safely. Edit it by hand.")
    changed = CopyError("The file changed since it was checked. Check again.")
    try:
        fd = os.open(copy.path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise CopyError("The file could not be opened for writing. Edit it by hand.")
    try:
        # From here on only this handle is used: whatever happens to the path,
        # the bytes checked and the bytes written belong to the same file.
        try:
            got = _read_fd(fd)
        except OSError:
            got = None
        if got is None:
            raise changed
        data, st = got
        if (st.st_dev, st.st_ino) != copy.file_id or hashlib.sha256(data).hexdigest() != copy.digest:
            raise changed
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise changed
        lines = text.split("\n")
        index = copy.line - 1
        if index >= len(lines):
            raise changed
        ending = "\r" if lines[index].endswith("\r") else ""
        m = _PLAIN.match(lines[index][:-1] if ending else lines[index])
        if not m or m.group(2) != copy.variable or m.group(4) != copy.value:
            raise changed
        lines[index] = m.group(1) + m.group(3) + MARKER + m.group(5) + m.group(6) + ending
        new = "\n".join(lines).encode("utf-8")
        try:
            written = 0
            while written < len(new):
                step = os.pwrite(fd, new[written:], written)
                if step <= 0:
                    raise OSError("no progress")
                written += step
            os.ftruncate(fd, len(new))
            os.fsync(fd)
        except OSError:
            raise CopyError("The file could not be written completely. Open it and check that line by hand.")
        return hashlib.sha256(new).hexdigest()
    finally:
        os.close(fd)
