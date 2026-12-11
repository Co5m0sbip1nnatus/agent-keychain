"""
Kernel peer credentials of a connected Unix-domain socket.

The daemon must know *which account* is on the other end before it parses a
single byte: only the installation owner and root are allowed in. Socket
file permissions (0660 + group) are a convenience, not the boundary.

  * Linux:  getsockopt(SOL_SOCKET, SO_PEERCRED) -> struct ucred {pid, uid, gid}
  * macOS / BSD: getsockopt(SOL_LOCAL, LOCAL_PEERCRED) -> struct xucred
    (cr_version, cr_uid, cr_ngroups, cr_groups[16]); equivalent to getpeereid().
"""

import socket
import struct
import sys
from typing import Optional


class PeerCredentialError(Exception):
    pass


def peer_uid(sock: socket.socket) -> int:
    """Effective UID of the process that connected, from the kernel."""
    if sys.platform.startswith("linux"):
        so_peercred = getattr(socket, "SO_PEERCRED", 17)
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid
    if sys.platform == "darwin" or "bsd" in sys.platform:
        sol_local = 0            # <sys/un.h> SOL_LOCAL
        local_peercred = 1       # <sys/un.h> LOCAL_PEERCRED
        # struct xucred: u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16];
        size = struct.calcsize("IiH16I")
        raw = sock.getsockopt(sol_local, local_peercred, size)
        version, uid = struct.unpack_from("Ii", raw)
        if version != 0:
            raise PeerCredentialError(f"unexpected xucred version {version}")
        return uid
    raise PeerCredentialError(f"peer credentials not supported on {sys.platform}")


def peer_uid_or_none(sock: socket.socket) -> Optional[int]:
    try:
        return peer_uid(sock)
    except (OSError, PeerCredentialError, struct.error):
        return None


# --- observed process provenance ---------------------------------------------
#
# The UID above is the authorization fact. What follows is *observation* for
# the audit log: which process held the other end of the socket and what
# started it. Every process of the owner's account has the same UID, so this
# does not authenticate anything — a PID can be reused, the process can exec
# or exit between connect and lookup, and it can pick its own parent. It is
# still the difference between "something ran this" and "python started by
# claude ran this" when a human reads the log afterwards.

MAX_CHAIN = 5
MAX_EXE = 200


def peer_pid(sock: socket.socket) -> Optional[int]:
    """PID of the process that connected, from the kernel, or None."""
    try:
        if sys.platform.startswith("linux"):
            so_peercred = getattr(socket, "SO_PEERCRED", 17)
            raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
            pid, _uid, _gid = struct.unpack("3i", raw)
            return pid if pid > 0 else None
        if sys.platform == "darwin":
            local_peerpid = 2        # <sys/un.h> LOCAL_PEERPID
            raw = sock.getsockopt(0, local_peerpid, struct.calcsize("i"))
            (pid,) = struct.unpack("i", raw)
            return pid if pid > 0 else None
    except (OSError, struct.error):
        return None
    return None


def _libproc():
    import ctypes
    import ctypes.util
    return ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib", use_errno=True)


# macOS: parent pid from sysctl kern.proc.pid.<pid> (struct kinfo_proc), the
# interface ps uses. It answers for processes of ANY account, which matters
# here: the daemon runs as the helper account and looks at the owner's
# processes, and proc_pidinfo() refuses that with EPERM. The struct is not a
# stable ABI, so the offsets are checked against this very process once and
# the lookup is switched off if they do not hold.
_KINFO_SIZE, _KINFO_PID, _KINFO_PPID = 648, 40, 560
_kinfo_ok: Optional[bool] = None


def _darwin_kinfo(pid: int) -> Optional[bytes]:
    import ctypes
    import ctypes.util
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "/usr/lib/libSystem.B.dylib", use_errno=True)
    mib = (ctypes.c_int * 4)(1, 14, 1, pid)          # CTL_KERN, KERN_PROC, KERN_PROC_PID, pid
    size = ctypes.c_size_t(_KINFO_SIZE)
    buf = ctypes.create_string_buffer(_KINFO_SIZE)
    if libc.sysctl(mib, 4, buf, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0 or size.value != _KINFO_SIZE:
        return None
    return buf.raw


def _darwin_ppid(pid: int) -> Optional[int]:
    global _kinfo_ok
    import os
    try:
        if _kinfo_ok is None:
            own = _darwin_kinfo(os.getpid())
            _kinfo_ok = bool(own) and struct.unpack_from("i", own, _KINFO_PID)[0] == os.getpid() \
                and struct.unpack_from("i", own, _KINFO_PPID)[0] == os.getppid()
        if not _kinfo_ok:
            return None
        raw = _darwin_kinfo(pid)
        if raw is None or struct.unpack_from("i", raw, _KINFO_PID)[0] != pid:
            return None
        ppid = struct.unpack_from("i", raw, _KINFO_PPID)[0]
        return ppid if ppid > 0 else None
    except (OSError, AttributeError, struct.error, ValueError):
        return None


def _started(pid: int) -> Optional[int]:
    """When a live process started (seconds since the epoch), best effort.
    With the pid it names one run of a program: pids are reused, start times
    are not, so the pair tells two sessions of the same agent apart."""
    if sys.platform != "darwin":
        return None
    try:
        if _darwin_ppid(pid) is None and not _kinfo_ok:
            return None
        raw = _darwin_kinfo(pid)
        if raw is None or struct.unpack_from("i", raw, _KINFO_PID)[0] != pid:
            return None
        seconds = struct.unpack_from("q", raw, 0)[0]          # kp_proc.p_starttime.tv_sec
        return seconds if 0 < seconds < 1 << 40 else None
    except (OSError, AttributeError, struct.error, ValueError):
        return None


def _exe_and_parent(pid: int) -> tuple[Optional[str], Optional[int]]:
    """(executable path, parent pid) of a live process, best effort."""
    if sys.platform.startswith("linux"):
        exe = ppid = None
        try:
            import os
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            try:
                with open(f"/proc/{pid}/comm") as f:
                    exe = f.read().strip() or None
            except OSError:
                pass
        try:
            with open(f"/proc/{pid}/stat") as f:
                # pid (comm) state ppid ... ; comm may contain spaces and parentheses
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            pass
        return exe, ppid
    if sys.platform == "darwin":
        import ctypes
        exe = None
        try:
            lib = _libproc()
            buf = ctypes.create_string_buffer(4096)
            if lib.proc_pidpath(pid, buf, len(buf)) > 0:
                exe = buf.value.decode("utf-8", "replace") or None
        except (OSError, AttributeError):
            pass
        return exe, _darwin_ppid(pid)
    return None, None


def peer_info(sock: socket.socket) -> dict:
    """Kernel-observed provenance of a connection for the audit log:
    ``{"uid", "pid", "exe", "chain", "procs"}`` where ``chain`` lists the
    process and its ancestors (executable paths, nearest first) and ``procs``
    gives, in the same order, each one's ``[pid, start time]``. Missing pieces
    are simply absent; this never raises."""
    info: dict = {}
    uid = peer_uid_or_none(sock)
    if uid is not None:
        info["uid"] = uid
    pid = peer_pid(sock)
    if pid is None:
        return info
    info["pid"] = pid
    chain = []
    procs = []
    seen = set()
    current: Optional[int] = pid
    while current and current > 1 and current not in seen and len(chain) < MAX_CHAIN:
        seen.add(current)
        exe, parent = _exe_and_parent(current)
        if exe is None and parent is None:
            break
        # a path is chosen by whoever started the process: keep it printable
        chain.append("".join(ch if ch.isprintable() else "?" for ch in (exe or "?"))[:MAX_EXE])
        procs.append([current, _started(current)])
        current = parent
    if chain:
        info["exe"] = chain[0]
        info["chain"] = chain
        info["procs"] = procs
    return info
