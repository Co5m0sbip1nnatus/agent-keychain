#!/usr/bin/env python3
"""Build what a release ships for macOS, and the installer that fetches it.

    python scripts/build_bundle.py bundle  OUT_DIR
        The bundle for this Mac's processor:
        OUT_DIR/agent-keychain-<version>-macos-<arch>.tar.gz, holding
          wheelhouse/   agent-keychain and everything it needs, app window
                        included, as wheels for the pinned Python
          bin/akc-approver   the Touch ID approval signer (both processors,
                        ad hoc signed), so no compiler is needed on the Mac
        Prints the archive's SHA-256.

    python scripts/build_bundle.py installer OUT_DIR --arm64 SHA [--x86_64 SHA]
        OUT_DIR/install.sh: scripts/install.sh.in with this version, the
        pinned Python and the bundle hashes filled in. A processor without a
        hash is refused by the installer rather than installed unchecked.

Run with the same Python minor version as PYTHON["version"] below: wheels
with compiled parts are built for the interpreter that builds them.
"""
import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The Python the installer downloads: one release of python-build-standalone,
# each file pinned by its SHA-256 (from that release's published checksums).
PYTHON = {
    "version": "3.12.16",
    "build": "20261210",
    "sha256": {
        "arm64": "09bc5cc10372eb947395743c722b3521c6e9d951cacda831522029e2d9b1ace7",
        "x86_64": "0a8aa09ecadf0326222b04b9231f8817cbd83f6f0969633d0d438be22e60b4a1",
    },
}
MIN_MACOS = "12.0"
SIGNER_SOURCE = os.path.join(ROOT, "agent_keychain", "approvers", "secure_enclave.swift")


def version() -> str:
    with open(os.path.join(ROOT, "pyproject.toml")) as f:
        match = re.search(r'^version\s*=\s*"([^"]+)"', f.read(), re.M)
    if not match:
        sys.exit("no version in pyproject.toml")
    return match.group(1)


def arch() -> str:
    machine = platform.machine()
    if machine not in ("arm64", "x86_64"):
        sys.exit(f"unsupported processor: {machine}")
    return machine


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def run(cmd: list) -> None:
    print("$ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def build_signer(output: str) -> None:
    """One binary for both processors, signed ad hoc (no developer account:
    the signature only says the file is whole)."""
    with tempfile.TemporaryDirectory() as tmp:
        slices = []
        for target in ("arm64", "x86_64"):
            out = os.path.join(tmp, target)
            run(["swiftc", "-O", "-target", f"{target}-apple-macos{MIN_MACOS}", "-o", out, SIGNER_SOURCE,
                 "-framework", "CryptoKit", "-framework", "LocalAuthentication", "-framework", "Foundation"])
            slices.append(out)
        run(["lipo", "-create", "-output", output, *slices])
    run(["codesign", "--force", "--sign", "-", output])
    os.chmod(output, 0o755)


def build_bundle(out_dir: str) -> str:
    wanted = tuple(int(x) for x in PYTHON["version"].split(".")[:2])
    if sys.version_info[:2] != wanted:
        sys.exit(f"build with Python {wanted[0]}.{wanted[1]} (the installer's Python); this is "
                 f"{sys.version_info[0]}.{sys.version_info[1]}")
    if sys.platform != "darwin":
        sys.exit("the bundle is built on macOS")
    os.makedirs(out_dir, exist_ok=True)
    name = f"agent-keychain-{version()}-macos-{arch()}"
    archive = os.path.join(out_dir, name + ".tar.gz")
    with tempfile.TemporaryDirectory() as tmp:
        wheelhouse = os.path.join(tmp, "wheelhouse")
        run([sys.executable, "-m", "pip", "wheel", "--quiet", "--disable-pip-version-check",
             "--wheel-dir", wheelhouse, ROOT + "[app]"])
        stray = [n for n in os.listdir(wheelhouse) if not n.endswith(".whl")]
        if stray:
            sys.exit(f"not wheels: {stray}")
        os.makedirs(os.path.join(tmp, "bin"))
        build_signer(os.path.join(tmp, "bin", "akc-approver"))

        def plain(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
            return info
        with tarfile.open(archive, "w:gz") as tar:
            for part in ("wheelhouse", "bin"):
                tar.add(os.path.join(tmp, part), arcname=part, filter=plain)
    digest = sha256(archive)
    with open(archive + ".sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(archive)}\n")
    print(f"\n{archive}\nsha256 {digest}")
    return digest


def build_installer(out_dir: str, hashes: dict) -> str:
    with open(os.path.join(ROOT, "scripts", "install.sh.in")) as f:
        text = f.read()
    values = {
        "VERSION": version(), "PY_VERSION": PYTHON["version"], "PY_BUILD": PYTHON["build"],
        "PY_SHA_ARM64": PYTHON["sha256"]["arm64"], "PY_SHA_X86_64": PYTHON["sha256"]["x86_64"],
        "BUNDLE_SHA_ARM64": hashes.get("arm64") or "", "BUNDLE_SHA_X86_64": hashes.get("x86_64") or "",
    }
    for key, value in values.items():
        if value and not re.fullmatch(r"[0-9A-Za-z.+-]+", value):
            sys.exit(f"unexpected characters in {key}")
        text = text.replace(f"@{key}@", value)
    left = re.findall(r"@[A-Z0-9_]+@", text)
    if left:
        sys.exit(f"placeholders not filled in: {sorted(set(left))}")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "install.sh")
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o755)
    if shutil.which("sh"):
        subprocess.run(["sh", "-n", path], check=True)        # a syntax error must not ship
    print(f"{path}\nsha256 {sha256(path)}")
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="what", required=True)
    p_bundle = sub.add_parser("bundle")
    p_bundle.add_argument("out_dir")
    p_inst = sub.add_parser("installer")
    p_inst.add_argument("out_dir")
    p_inst.add_argument("--arm64", default="", help="SHA-256 of the arm64 bundle")
    p_inst.add_argument("--x86_64", default="", help="SHA-256 of the x86_64 bundle")
    args = parser.parse_args()
    if args.what == "bundle":
        build_bundle(args.out_dir)
    else:
        if not (args.arm64 or args.x86_64):
            sys.exit("give at least one bundle hash")
        build_installer(args.out_dir, {"arm64": args.arm64, "x86_64": args.x86_64})


if __name__ == "__main__":
    main()
