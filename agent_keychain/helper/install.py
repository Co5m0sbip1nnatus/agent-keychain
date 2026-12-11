"""
Installing the helper: account, directories, code, service definitions.

Layout (macOS / Linux):

  code    /Library/Application Support/agent-keychain/versions/<v>/venv
          /opt/agent-keychain/versions/<v>/venv            root-owned, r-x for all
          .../current -> versions/<v>                      root-owned symlink
  state   /Library/Application Support/agent-keychain/state
          /var/lib/agent-keychain                          helper-owned, 0700
  run     /Library/Application Support/agent-keychain/run/control.sock
          /run/agent-keychain/control.sock                 manager-created, 0660 helper:<client group>
  config  /etc/agent-keychain/helper.json                  mode file read by clients (root-owned, world-readable)
          /etc/agent-keychain/runtime.json                 daemon runtime (root-owned, helper-readable)
  service /Library/LaunchDaemons/com.agent-keychain.helper.plist
          /etc/systemd/system/agent-keychain.{socket,service}, agent-keychain-gateway.socket

Neither the installation owner (the agent's account) nor the helper account
can write the code or the service definitions. The helper's code is a
dedicated venv populated from a local wheelhouse by default; pulling from the
network is an explicit option, because "same version" from an index does not
identify the reviewed tree.

Everything here needs root. ``plan()`` describes what ``install()`` will do so
the user can read it before typing their password, and the generated plist /
units are plain functions so tests can inspect them without privileges.
"""

import getpass
import json
import functools
import re
import os
import plistlib
import stat
import pwd
import grp
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

from agent_keychain.gateway.server import DEFAULT_PORT

HELPER_USER_MAC = "_agentkeychain"
HELPER_USER_LINUX = "agent-keychain"
CLIENT_GROUP = "agentkeychain"
LAUNCHD_LABEL = "com.agent-keychain.helper"
SYSTEMD_SERVICE = "agent-keychain"
CONFIG_DIR = "/etc/agent-keychain"
APP_BUNDLE = "/Applications/Agent Keychain.app"
APP_BUNDLE_ID = "com.agent-keychain.app"
MODE_FILE = os.path.join(CONFIG_DIR, "helper.json")
RUNTIME_FILE = os.path.join(CONFIG_DIR, "runtime.json")


@dataclass
class Layout:
    platform: str
    helper_user: str
    client_group: str
    owner: str            # installation owner (the human's account)
    owner_uid: int
    prefix: str
    state_dir: str
    run_dir: str
    control_socket: str
    gateway_port: int
    version: str

    @property
    def code_dir(self) -> str:
        return os.path.join(self.prefix, "versions", self.version)

    @property
    def venv(self) -> str:
        return os.path.join(self.code_dir, "venv")

    @property
    def python(self) -> str:
        return os.path.join(self.prefix, "current", "venv", "bin", "python")


def layout(owner: Optional[str] = None, port: int = DEFAULT_PORT) -> Layout:
    from agent_keychain import __version__ as version
    owner = owner or os.environ.get("SUDO_USER") or getpass.getuser()
    owner_uid = pwd.getpwnam(owner).pw_uid
    if sys.platform == "darwin":
        prefix = "/Library/Application Support/agent-keychain"
        return Layout("darwin", HELPER_USER_MAC, CLIENT_GROUP, owner, owner_uid, prefix,
                      os.path.join(prefix, "state"), os.path.join(prefix, "run"),
                      os.path.join(prefix, "run", "control.sock"), port, version)
    return Layout("linux", HELPER_USER_LINUX, CLIENT_GROUP, owner, owner_uid, "/opt/agent-keychain",
                  "/var/lib/agent-keychain", "/run/agent-keychain", "/run/agent-keychain/control.sock", port, version)


# --- definitions -----------------------------------------------------------------

def launchd_plist(lay: Layout) -> dict:
    helper = pwd.getpwnam(lay.helper_user) if _user_exists(lay.helper_user) else None
    group = grp.getgrnam(lay.client_group) if _group_exists(lay.client_group) else None
    return {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": [lay.python, "-I", "-m", "agent_keychain.helper.daemon", "--config", RUNTIME_FILE],
        "UserName": lay.helper_user,
        "GroupName": lay.helper_user,
        "EnvironmentVariables": {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "AGENT_KEYCHAIN_HELPER_RUNTIME": RUNTIME_FILE},
        "Sockets": {
            "Control": {"SockPathName": lay.control_socket, "SockPathMode": 0o660,
                        **({"SockPathOwner": helper.pw_uid} if helper else {}),
                        **({"SockPathGroup": group.gr_gid} if group else {}),
                        "SockType": "stream", "SockFamily": "Unix"},
            "Gateway": {"SockNodeName": "127.0.0.1", "SockServiceName": str(lay.gateway_port),
                        "SockType": "stream", "SockFamily": "IPv4"},
        },
        "RunAtLoad": True,       # warm for the per-tool-call hook
        "KeepAlive": True,
        "ProcessType": "Background",
        "Umask": 0o077,
        "HardResourceLimits": {"CoreFileSize": 0},
        "SoftResourceLimits": {"CoreFileSize": 0},
        "StandardOutPath": os.path.join(lay.state_dir, "helper.log"),
        "StandardErrorPath": os.path.join(lay.state_dir, "helper.log"),
    }


def systemd_units(lay: Layout) -> dict[str, str]:
    control_socket = f"""[Unit]
Description=Agent Keychain helper (control socket)

[Socket]
ListenStream={lay.control_socket}
FileDescriptorName=Control
Service={SYSTEMD_SERVICE}.service
Accept=no
SocketUser={lay.helper_user}
SocketGroup={lay.client_group}
SocketMode=0660
DirectoryMode=0755

[Install]
WantedBy=sockets.target
"""
    gateway_socket = f"""[Unit]
Description=Agent Keychain helper (loopback gateway)

[Socket]
ListenStream=127.0.0.1:{lay.gateway_port}
FileDescriptorName=Gateway
Service={SYSTEMD_SERVICE}.service
Accept=no
NoDelay=true

[Install]
WantedBy=sockets.target
"""
    service = f"""[Unit]
Description=Agent Keychain helper daemon
Requires={SYSTEMD_SERVICE}.socket {SYSTEMD_SERVICE}-gateway.socket
After=network.target

[Service]
Type=simple
User={lay.helper_user}
Group={lay.helper_user}
Sockets={SYSTEMD_SERVICE}.socket {SYSTEMD_SERVICE}-gateway.socket
ExecStart={lay.python} -I -m agent_keychain.helper.daemon --config {RUNTIME_FILE}
Environment=AGENT_KEYCHAIN_HELPER_RUNTIME={RUNTIME_FILE}
StateDirectory=agent-keychain
StateDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
UMask=0077
LimitCORE=0
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""
    return {f"{SYSTEMD_SERVICE}.socket": control_socket,
            f"{SYSTEMD_SERVICE}-gateway.socket": gateway_socket,
            f"{SYSTEMD_SERVICE}.service": service}


def mode_file(lay: Layout) -> dict:
    """What clients read to discover helper mode (world-readable, root-owned)."""
    from agent_keychain.helper.protocol import PROTOCOL_VERSION
    return {"control_socket": lay.control_socket, "gateway_port": lay.gateway_port,
            "protocol": PROTOCOL_VERSION, "version": lay.version}


def runtime_file(lay: Layout) -> dict:
    """What the daemon reads (root-owned, readable by the helper account)."""
    return {"owner_uid": lay.owner_uid, "state_dir": lay.state_dir, "gateway_port": lay.gateway_port,
            "control_socket": lay.control_socket, "version": lay.version}


# --- the interpreter under the helper ----------------------------------------------------

def interpreter_exposure(python: str) -> list[str]:
    """Parts of the interpreter behind ``python`` that someone other than
    root can modify: the real executable, its standard library, its
    extension modules.

    The helper's own code is installed root-owned, but a venv only *points*
    at an interpreter. If that interpreter lives in the user's account
    (Homebrew, conda, pyenv), the account can rewrite the standard library
    and thereby run code as the helper — and as root during the steps that
    run with privilege. Then the separate account separates nothing."""
    probe = ("import os,sys,sysconfig,json;"
             "p=sysconfig.get_paths();"
             "print(json.dumps([os.path.realpath(sys.executable),p.get('stdlib'),p.get('platstdlib'),"
             "os.path.join(p.get('platstdlib') or '', 'lib-dynload')]))")
    try:
        out = subprocess.run([python, "-I", "-c", probe], capture_output=True, text=True, timeout=30, check=True).stdout
        paths = [p for p in json.loads(out) if p]
    except (OSError, ValueError, subprocess.SubprocessError):
        return [f"{python} (could not be inspected)"]
    # the path as given comes first: it is what gets executed, and a link in
    # a directory someone else can write to can be pointed elsewhere after
    # the check
    paths.insert(0, os.path.abspath(python))
    # and where each really lives: a root-owned link may lead into a
    # directory someone else can rename things in
    paths += [os.path.realpath(p) for p in paths]
    exposed = []
    for path in dict.fromkeys(paths):
        node = path
        while node and node != "/":
            try:
                stats = (os.lstat(node), os.stat(node))
            except OSError:
                break
            if any(_modifiable(st) for st in stats) or _acl_grants_write(node):
                exposed.append(path if node == path else f"{path} (via {node})")
                break
            node = os.path.dirname(node)
    return exposed


def path_exposure(path: str) -> Optional[str]:
    """The first place along ``path`` (the file, then each folder above it)
    that an account other than root can change, or None. A file is only as
    trustworthy as every folder it is reached through: whoever can rename
    things in one of them chooses what the path leads to."""
    for start in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
        node = start
        while node and node != "/":
            try:
                link, target = os.lstat(node), os.stat(node)
            except OSError:
                return node
            if _entry_exposed(link, target) or _acl_grants_write(node):
                return node
            node = os.path.dirname(node)
    return None


def _entry_exposed(link: os.stat_result, target: os.stat_result) -> bool:
    """One name on the path: ``link`` is the entry itself, ``target`` what it
    leads to. A link's own mode bits say nothing (Linux shows every link as
    rwxrwxrwx) and a link cannot be edited, only replaced, which takes write
    access to its folder: that is checked on the way up. What a link does
    carry is an owner, who may replace it in a sticky folder."""
    link_exposed = link.st_uid != 0 if stat.S_ISLNK(link.st_mode) else _modifiable(link)
    return link_exposed or _modifiable(target)


def _modifiable(st: os.stat_result) -> bool:
    """Can an account other than root change this file or directory?"""
    if st.st_uid != 0 or st.st_mode & 0o002:
        return True
    return bool(st.st_mode & 0o020) and not _group_is_root_only(st.st_gid)


_ACL_WRITE = ("write", "append", "delete", "add_file", "add_subdirectory", "writeattr", "writeextattr",
              "writesecurity", "chown")


@functools.lru_cache(maxsize=512)
def _acl_grants_write(path: str) -> bool:
    """macOS: does an access-control entry let some account change this
    path? The mode bits do not show these. Unreadable is treated as yes."""
    if sys.platform != "darwin":
        return False
    try:
        out = subprocess.run(["/bin/ls", "-lde", path], capture_output=True, text=True, timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return True
    for line in out.splitlines()[1:]:
        m = re.match(r"\s*\d+:\s+(\S+)\s+(?:inherited\s+)?allow\s+(.*)", line)
        if m and m.group(1) not in ("user:root",) and any(
                perm.strip() in _ACL_WRITE or perm.strip() == "delete_child" for perm in m.group(2).split(",")):
            return True
    return False


def _group_is_root_only(gid: int) -> bool:
    """True when every member of the group is root (macOS ``wheel`` as
    shipped). Unknown is treated as not."""
    import grp
    import pwd
    try:
        members = set(grp.getgrgid(gid).gr_mem)
        members.update(u.pw_name for u in pwd.getpwall() if u.pw_gid == gid)
        return all(pwd.getpwnam(m).pw_uid == 0 for m in members)
    except (KeyError, OSError):
        return False


class ExposedInterpreter(PermissionError):
    """The interpreter the helper would run on can be changed by an account
    other than root. Installation stops."""


INTERPRETER_WARNING = (
    "WARNING: this Python can be modified by a non-root account:\n{paths}\n"
    "  The helper would run on it. Anything in that account, including an AI agent, could change it and\n"
    "  run code as the helper, so the helper account would NOT protect your keys from that account.\n"
    "  Install on a root-owned Python instead (the python.org macOS installer puts one under\n"
    "  /Library/Frameworks; a distribution's system Python on Linux):\n"
    "    sudo agent-keychain helper install --python /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 ...")


# --- plan / install ------------------------------------------------------------------

def plan(lay: Layout, python: Optional[str] = None) -> list[str]:
    steps = [
        f"create account {lay.helper_user} (hidden, no login shell) and client group {lay.client_group} containing {lay.owner}",
        f"create {lay.code_dir}/venv (root-owned, read-only) and install agent-keychain {lay.version} into it",
        f"create {lay.state_dir} (owned by {lay.helper_user}, mode 0700) and {lay.run_dir}",
        f"write {MODE_FILE} (clients: control socket, gateway port) and {RUNTIME_FILE} (daemon)",
    ]
    if lay.platform == "darwin":
        steps.append(f"write /Library/LaunchDaemons/{LAUNCHD_LABEL}.plist and bootstrap it (socket activation, KeepAlive)")
    else:
        steps.append(f"write /etc/systemd/system/{SYSTEMD_SERVICE}.socket, {SYSTEMD_SERVICE}-gateway.socket, {SYSTEMD_SERVICE}.service and enable them")
    steps.append("from now on, the MCP server, CLI and hook use the helper; the user-mode vault is no longer consulted (fail closed)")
    exposed = interpreter_exposure(python or sys.executable)
    if exposed:
        steps.append(INTERPRETER_WARNING.format(paths="\n".join(f"    {p}" for p in exposed)))
    return steps


def app_info_plist(lay: Layout) -> dict:
    return {
        "CFBundleName": "Agent Keychain", "CFBundleDisplayName": "Agent Keychain",
        "CFBundleIdentifier": APP_BUNDLE_ID, "CFBundleExecutable": "Agent Keychain",
        "CFBundlePackageType": "APPL", "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleShortVersionString": lay.version, "CFBundleVersion": lay.version,
        "LSMinimumSystemVersion": "12.0", "NSHighResolutionCapable": True,
        "CFBundleIconFile": "AppIcon",
    }


def _app_icon() -> str:
    """The icon that ships with the package (drawn in scripts/app-icon.svg)."""
    from agent_keychain import ui
    return os.path.join(os.path.dirname(os.path.abspath(ui.__file__)), "AppIcon.icns")


def app_launcher(lay: Layout) -> str:
    """What the app in /Applications runs: the root-owned copy of this
    package, through the ``current`` link so an update needs no new bundle.
    ``-I`` keeps the user's environment and working directory out of it."""
    return ("#!/bin/sh\n"
            f"exec '{lay.python}' -I -c 'import sys; from agent_keychain.ui.app import run_app; sys.exit(run_app())'\n")


def install_app_bundle(lay: Layout, bundle: str = APP_BUNDLE) -> None:
    """Assemble the app that opens from Applications or the Dock. Everything
    in it is root-owned, so its contents cannot be edited by the user's
    account. That is not a guarantee about what opens: /Applications itself
    is writable by administrators, so an administrator's account (or an agent
    running as one) can put another app under the same name. The app is a
    convenience, not what approvals rest on: those are confirmed in the
    system prompt of the root-owned signer."""
    macos = os.path.join(bundle, "Contents", "MacOS")
    if os.path.lexists(bundle):
        if os.path.islink(bundle) or not os.path.isdir(bundle):
            raise PermissionError(f"{bundle} exists and is not an app; move it away and install again")
        shutil.rmtree(bundle)
    os.makedirs(macos, mode=0o755)
    with open(os.path.join(bundle, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump(app_info_plist(lay), f)
    exe = os.path.join(macos, "Agent Keychain")
    with open(exe, "w") as f:
        f.write(app_launcher(lay))
    os.chmod(exe, 0o755)
    icon = _app_icon()
    if os.path.isfile(icon) and not os.path.islink(icon):       # without it the app still opens, with a plain icon
        resources = os.path.join(bundle, "Contents", "Resources")
        os.makedirs(resources, mode=0o755)
        shutil.copyfile(icon, os.path.join(resources, "AppIcon.icns"))
    _chown_tree(bundle, 0, 0)
    _chmod_tree(bundle, 0o755, 0o644, keep_exec=True)


def install(lay: Layout, wheelhouse: Optional[str] = None, online: bool = False, dry_run: bool = False,
            python: Optional[str] = None, signer: Optional[str] = None, app: bool = False) -> list[str]:
    """Perform the installation. Returns the log of actions. Requires root.

    ``signer`` is a prebuilt approval signer to install instead of compiling
    one here (a Mac without developer tools has no compiler). ``app`` also
    installs what the app window needs and puts the app in /Applications."""
    if os.geteuid() != 0 and not dry_run:
        raise PermissionError("helper install must run as root: sudo agent-keychain helper install")
    log: list[str] = []

    def run(cmd: list[str], **kw):
        log.append("$ " + " ".join(cmd))
        if not dry_run:
            subprocess.run(cmd, check=True, **kw)

    # 0. before anything is changed
    # The interpreter the helper will run on: by default the one running this
    # command, or the one named with --python (so a root-owned Python can be
    # used even when the CLI itself lives in a user-owned environment).
    base_python = python or sys.executable
    if python and not os.path.isfile(python):
        raise FileNotFoundError(f"--python {python}: no such interpreter")
    if signer and (os.path.islink(signer) or not os.path.isfile(signer)):
        raise FileNotFoundError(f"--signer {signer}: not a regular file")
    if signer and not dry_run:
        # This file becomes the program that asks the human for Touch ID and
        # whose answer the helper believes. Unlike the wheels it is not
        # re-checked after copying, so it must come from where only root can
        # put or swap files (the installer's own staging folder is such a place).
        weak = path_exposure(signer)
        if weak:
            raise PermissionError(f"--signer {signer} can be changed by an account other than root (at {weak}); "
                                  "use the installer, or leave --signer out to compile it here")
    requirement = f"agent-keychain{'[app]' if app else ''}=={lay.version}"
    exposed = interpreter_exposure(base_python)
    if exposed:
        warning = INTERPRETER_WARNING.format(paths="\n".join(f"    {p}" for p in exposed))
        if not dry_run:
            # not a warning to scroll past: on such an interpreter the helper
            # account protects nothing, and this very command would go on to
            # run it as root
            raise ExposedInterpreter(warning.replace("WARNING: ", "", 1))
        log.append(warning)

    # 1. account + group
    if lay.platform == "darwin":
        if not _user_exists(lay.helper_user):
            uid = _free_system_uid()
            for args in (["-create", f"/Users/{lay.helper_user}"],
                         ["-create", f"/Users/{lay.helper_user}", "UniqueID", str(uid)],
                         ["-create", f"/Users/{lay.helper_user}", "PrimaryGroupID", str(uid)],
                         ["-create", f"/Users/{lay.helper_user}", "UserShell", "/usr/bin/false"],
                         ["-create", f"/Users/{lay.helper_user}", "NFSHomeDirectory", "/var/empty"],
                         ["-create", f"/Users/{lay.helper_user}", "IsHidden", "1"],
                         ["-create", f"/Groups/{lay.helper_user}"],
                         ["-create", f"/Groups/{lay.helper_user}", "PrimaryGroupID", str(uid)]):
                run(["dscl", ".", *args])
        if not _group_exists(lay.client_group):
            gid = _free_system_uid(start=600, end=699)
            run(["dscl", ".", "-create", f"/Groups/{lay.client_group}"])
            run(["dscl", ".", "-create", f"/Groups/{lay.client_group}", "PrimaryGroupID", str(gid)])
        run(["dscl", ".", "-append", f"/Groups/{lay.client_group}", "GroupMembership", lay.owner])
    else:
        if not _group_exists(lay.client_group):
            run(["groupadd", "--system", lay.client_group])
        if not _user_exists(lay.helper_user):
            run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin",
                 "--user-group", lay.helper_user])
        run(["usermod", "-aG", lay.client_group, lay.owner])

    # 2. code — every ancestor of the executed code must be root-owned and not
    # writable by anyone else, or the user account could swap the version the
    # helper runs. Pre-existing directories are fixed up, not trusted.
    if not dry_run:
        for d in (lay.prefix, os.path.join(lay.prefix, "versions"), lay.code_dir):
            os.makedirs(d, mode=0o755, exist_ok=True)
            _secure_dir(d)
    if os.path.isdir(lay.venv) and not dry_run:
        shutil.rmtree(lay.venv)              # never keep a venv that points at another interpreter
    run([base_python, "-m", "venv", lay.venv])
    pip = os.path.join(lay.venv, "bin", "pip")
    if online:
        run([pip, "install", "--isolated", "--no-cache-dir", "--only-binary=:all:", requirement])
    else:
        if not wheelhouse or not os.path.isdir(wheelhouse):
            raise FileNotFoundError("offline install needs --wheelhouse DIR (build one with "
                                    "`agent-keychain helper build-wheelhouse DIR`), or pass --online explicitly")
        # Snapshot the wheels into a root-owned directory first: the user's
        # wheelhouse stays writable by the agent's account, so it must not be
        # read by pip after being checked. Verify the copy, install from it.
        staging = os.path.join(lay.code_dir, "wheelhouse")
        if not dry_run:
            os.makedirs(staging, mode=0o755, exist_ok=True)
            for n in sorted(os.listdir(wheelhouse)):
                src = os.path.join(wheelhouse, n)
                if os.path.islink(src) or not os.path.isfile(src):
                    raise PermissionError(f"wheelhouse entry {n} is not a regular file")
                shutil.copyfile(src, os.path.join(staging, n))
                os.chmod(os.path.join(staging, n), 0o644)
            _chown_tree(staging, 0, 0)
            _check_wheelhouse(staging, lay.version, log)
        else:
            _check_wheelhouse(wheelhouse, lay.version, log)
        # wheels only (no sdist build step runs as root), the exact reviewed version.
        # --force-reinstall: installing over an existing venv of the SAME version
        # must replace the code with what was just verified, not keep whatever
        # was there ("requirement already satisfied").
        # --isolated: under sudo, HOME can still be the user's, and a pip
        # configuration file there could add another place to find packages.
        run([pip, "install", "--isolated", "--no-cache-dir", "--no-index", "--only-binary=:all:", "--force-reinstall",
             "--find-links", staging if not dry_run else wheelhouse, requirement])
    if not dry_run:
        _chown_tree(lay.code_dir, 0, 0)
        _chmod_tree(lay.code_dir, 0o755, 0o644, keep_exec=True)
        current = os.path.join(lay.prefix, "current")
        tmp_link = current + ".new"
        if os.path.lexists(tmp_link):
            os.unlink(tmp_link)
        os.symlink(lay.code_dir, tmp_link)
        os.replace(tmp_link, current)
    log.append(f"link {lay.prefix}/current -> {lay.code_dir}")

    # 2b. approver signer (macOS): compiled into the root-owned code dir so the
    # binary that asks for Touch ID is not something the user account can swap
    if lay.platform == "darwin" and signer:
        target = os.path.join(lay.code_dir, "bin", "akc-approver")
        if not dry_run:
            os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
            shutil.copyfile(signer, target)
            os.chown(target, 0, 0)
            os.chmod(target, 0o755)
        log.append(f"installed approver signer {target}")
    elif lay.platform == "darwin" and shutil.which("swiftc"):
        signer = os.path.join(lay.code_dir, "bin", "akc-approver")
        if not dry_run:
            from agent_keychain.approvers.secure_enclave import build_signer
            try:
                build_signer(signer)
                os.chown(signer, 0, 0)
                os.chmod(signer, 0o755)
                log.append(f"built Secure Enclave approver signer {signer}")
            except Exception as exc:  # swiftc missing/failed: approvals fall back to the software demo approver
                log.append(f"approver signer not built ({type(exc).__name__}); `agent-keychain approver setup` can build one")
        else:
            log.append(f"would build Secure Enclave approver signer {signer}")

    # 2c. the app in /Applications (macOS): a root-owned launcher for the code above
    if app and lay.platform == "darwin":
        if not dry_run:
            install_app_bundle(lay)
        log.append(f"app {APP_BUNDLE}")

    # 3. state + run dirs
    if not dry_run:
        helper = pwd.getpwnam(lay.helper_user)
        os.makedirs(lay.state_dir, mode=0o700, exist_ok=True)
        os.chown(lay.state_dir, helper.pw_uid, helper.pw_gid)
        os.chmod(lay.state_dir, 0o700)
        os.makedirs(lay.run_dir, mode=0o755, exist_ok=True)
        os.chown(lay.run_dir, helper.pw_uid, grp.getgrnam(lay.client_group).gr_gid)
        os.chmod(lay.run_dir, 0o755)
    log.append(f"state {lay.state_dir} ({lay.helper_user}, 0700); run {lay.run_dir}")

    # 4. config
    if not dry_run:
        os.makedirs(CONFIG_DIR, mode=0o755, exist_ok=True)
        _write_root_file(MODE_FILE, json.dumps(mode_file(lay), indent=2), 0o644)
        _write_root_file(RUNTIME_FILE, json.dumps(runtime_file(lay), indent=2), 0o644)
    log.append(f"wrote {MODE_FILE}, {RUNTIME_FILE}")

    # 5. service
    if lay.platform == "darwin":
        path = f"/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist"
        if not dry_run:
            with open(path, "wb") as f:
                plistlib.dump(launchd_plist(lay), f)
            os.chmod(path, 0o644)
            os.chown(path, 0, 0)
            subprocess.run(["launchctl", "bootout", "system", path], capture_output=True)
        run(["launchctl", "bootstrap", "system", path])
        log.append(f"launchd daemon {LAUNCHD_LABEL} bootstrapped")
    else:
        for name, text in systemd_units(lay).items():
            if not dry_run:
                _write_root_file(os.path.join("/etc/systemd/system", name), text, 0o644)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", f"{SYSTEMD_SERVICE}.socket", f"{SYSTEMD_SERVICE}-gateway.socket"])
        run(["systemctl", "enable", "--now", f"{SYSTEMD_SERVICE}.service"])
        log.append("systemd units enabled")
    return log


def uninstall(lay: Layout, purge_state: bool = False, remove_code: bool = False) -> list[str]:
    """Stop and remove the helper. ``purge_state`` also deletes the stored
    keys. ``remove_code`` also deletes the installed code and Python, so that
    nothing of the installation is left but the keys (or, with both, nothing
    but the helper's empty account)."""
    if os.geteuid() != 0:
        raise PermissionError("helper uninstall must run as root")
    if remove_code and os.path.lexists(lay.prefix):
        # Deleting below the prefix as root is only safe if the prefix is what
        # the installer made: a real folder of root's. A link there, or a
        # folder someone else owns, could lead the deletion anywhere.
        st = os.lstat(lay.prefix)
        if os.path.islink(lay.prefix) or not os.path.isdir(lay.prefix) or st.st_uid != 0:
            raise PermissionError(f"{lay.prefix} is not a folder owned by root; nothing was removed")
    log = []
    if lay.platform == "darwin":
        path = f"/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist"
        subprocess.run(["launchctl", "bootout", "system", path], capture_output=True)
        if os.path.exists(path):
            os.remove(path)
            log.append(f"removed {path}")
    else:
        subprocess.run(["systemctl", "disable", "--now", f"{SYSTEMD_SERVICE}.service",
                        f"{SYSTEMD_SERVICE}.socket", f"{SYSTEMD_SERVICE}-gateway.socket"], capture_output=True)
        for name in systemd_units(lay):
            p = os.path.join("/etc/systemd/system", name)
            if os.path.exists(p):
                os.remove(p)
                log.append(f"removed {p}")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    for p in (MODE_FILE, RUNTIME_FILE):
        if os.path.exists(p):
            os.remove(p)
            log.append(f"removed {p}")
    if lay.platform == "darwin" and os.path.isdir(APP_BUNDLE) and not os.path.islink(APP_BUNDLE):
        shutil.rmtree(APP_BUNDLE)
        log.append(f"removed {APP_BUNDLE}")
    if purge_state and os.path.isdir(lay.state_dir):
        shutil.rmtree(lay.state_dir)
        log.append(f"purged {lay.state_dir} (credentials destroyed)")
    if remove_code:
        left = []
        for part in ("current", "versions", "python", "approvers", "run"):
            target = os.path.join(lay.prefix, part)
            if os.path.islink(target):
                os.unlink(target)                       # the link itself, never what it points at
            elif os.path.isdir(target):
                shutil.rmtree(target, ignore_errors=True)
            if os.path.lexists(target):
                left.append(target)
        if left:
            # said, not swallowed: "removed" must mean the code is gone
            raise OSError("could not remove " + ", ".join(left))
        log.append(f"removed the code under {lay.prefix}")
        if not os.path.isdir(lay.state_dir):
            try:
                os.rmdir(lay.prefix)                 # only if nothing is left in it
            except OSError:
                pass
        log.append(f"the account {lay.helper_user} was not removed")
    else:
        log.append(f"code under {lay.prefix}/versions left in place; the account {lay.helper_user} was not removed")
    return log


def build_wheelhouse(target: str) -> list[str]:
    """Build wheels of this package and its dependencies into target (no root)."""
    os.makedirs(target, exist_ok=True)
    project = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    cmd = [sys.executable, "-m", "pip", "wheel", "--wheel-dir", target, project]
    subprocess.run(cmd, check=True)
    return sorted(os.listdir(target))


# --- helpers -------------------------------------------------------------------------

def _secure_dir(path: str) -> None:
    """Root-owned, 0755: nobody but root can replace what is inside."""
    st = os.stat(path)
    if st.st_uid != 0 or st.st_gid != 0:
        os.chown(path, 0, 0)
    if st.st_mode & 0o022:
        os.chmod(path, 0o755)


def _check_wheelhouse(wheelhouse: str, version: str, log: list) -> None:
    """A wheelhouse the user account could have modified is not a trusted
    source; the installer still refuses anything but wheels, pins the exact
    version, and prints the hash of the agent-keychain wheel so the human can
    compare it with the published release before trusting the result."""
    import hashlib
    st = os.stat(wheelhouse)
    if st.st_mode & 0o002:
        raise PermissionError(f"{wheelhouse} is world-writable; refusing to install from it")
    names = sorted(os.listdir(wheelhouse))
    non_wheels = [n for n in names if not n.endswith(".whl")]
    if non_wheels:
        raise PermissionError(f"wheelhouse contains non-wheel files (source distributions would be built as root): "
                              f"{', '.join(non_wheels[:5])}")
    ours = [n for n in names if n.startswith("agent_keychain-")]
    if not any(f"-{version}-" in n for n in ours):
        raise FileNotFoundError(f"wheelhouse has no agent_keychain-{version} wheel (found: {', '.join(ours) or 'none'})")
    for n in ours:
        with open(os.path.join(wheelhouse, n), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        log.append(f"wheel {n} sha256 {digest}  <- compare with the published release hash")


def _user_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def _group_exists(name: str) -> bool:
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def _free_system_uid(start: int = 400, end: int = 499) -> int:
    used = {p.pw_uid for p in pwd.getpwall()} | {g.gr_gid for g in grp.getgrall()}
    for uid in range(start, end + 1):
        if uid not in used:
            return uid
    raise RuntimeError("no free system UID/GID in range")


def _write_root_file(path: str, text: str, mode: int) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.chown(tmp, 0, 0)
    os.replace(tmp, path)


def _chown_tree(root: str, uid: int, gid: int) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        os.chown(dirpath, uid, gid)
        for n in filenames:
            try:
                os.lchown(os.path.join(dirpath, n), uid, gid)
            except OSError:
                pass


def _chmod_tree(root: str, dir_mode: int, file_mode: int, keep_exec: bool = True) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        os.chmod(dirpath, dir_mode)
        for n in filenames:
            p = os.path.join(dirpath, n)
            if os.path.islink(p):
                continue
            mode = file_mode
            if keep_exec and os.stat(p).st_mode & 0o111:
                mode = dir_mode
            os.chmod(p, mode)
