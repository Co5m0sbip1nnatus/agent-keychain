"""The one-command installer's pieces that can be checked without root: the
app placed in /Applications, the prebuilt signer option, and the generated
install script."""
import importlib.util
import os
import plistlib
import re
import subprocess
import sys

import pytest

from agent_keychain.helper import install as hinst

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _layout():
    return hinst.Layout("darwin", "_agentkeychain", "agentkeychain", "someone", 501,
                        "/Library/Application Support/agent-keychain",
                        "/Library/Application Support/agent-keychain/state",
                        "/Library/Application Support/agent-keychain/run",
                        "/Library/Application Support/agent-keychain/run/control.sock", 8787, "9.9.9")


def _builder():
    spec = importlib.util.spec_from_file_location("build_bundle", os.path.join(REPO, "scripts", "build_bundle.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_app_bundle_is_a_launcher_for_the_root_owned_code(tmp_path, monkeypatch):
    owned = []
    monkeypatch.setattr(hinst, "_chown_tree", lambda root, uid, gid: owned.append((root, uid, gid)))
    bundle = str(tmp_path / "Agent Keychain.app")
    os.makedirs(os.path.join(bundle, "Contents", "Resources"))
    with open(os.path.join(bundle, "Contents", "Resources", "left-over"), "w") as f:
        f.write("from an earlier install")
    lay = _layout()
    hinst.install_app_bundle(lay, bundle)
    assert owned == [(bundle, 0, 0)]
    assert os.listdir(os.path.join(bundle, "Contents", "Resources")) == ["AppIcon.icns"]   # rebuilt, not patched
    with open(os.path.join(bundle, "Contents", "Info.plist"), "rb") as f:
        info = plistlib.load(f)
    assert info["CFBundleExecutable"] == "Agent Keychain" and info["CFBundleShortVersionString"] == "9.9.9"
    icon = os.path.join(bundle, "Contents", "Resources", info["CFBundleIconFile"] + ".icns")
    with open(icon, "rb") as f:
        assert f.read(4) == b"icns"                                               # a real icon file ships with the package
    exe = os.path.join(bundle, "Contents", "MacOS", info["CFBundleExecutable"])
    assert os.stat(exe).st_mode & 0o777 == 0o755
    text = open(exe).read()
    # the fixed, root-owned interpreter through the `current` link, isolated from the user's environment
    assert text.startswith("#!/bin/sh\n")
    assert "'/Library/Application Support/agent-keychain/current/venv/bin/python' -I -c" in text
    assert subprocess.run(["sh", "-n", exe]).returncode == 0
    for dirpath, _, files in os.walk(bundle):
        for name in files:
            assert os.stat(os.path.join(dirpath, name)).st_mode & 0o022 == 0


def test_app_bundle_refuses_to_replace_something_that_is_not_an_app(tmp_path, monkeypatch):
    monkeypatch.setattr(hinst, "_chown_tree", lambda *a: None)
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = tmp_path / "Agent Keychain.app"
    link.symlink_to(target)
    with pytest.raises(PermissionError):
        hinst.install_app_bundle(_layout(), str(link))
    assert target.is_dir()


def test_prebuilt_signer_must_be_a_regular_file(tmp_path):
    real = tmp_path / "signer"
    real.write_text("x")
    link = tmp_path / "link"
    link.symlink_to(real)
    for bad in (str(link), str(tmp_path / "absent")):
        with pytest.raises(FileNotFoundError):
            hinst.install(_layout(), wheelhouse=str(tmp_path), dry_run=True, signer=bad)


def test_dry_run_with_app_and_signer_names_what_it_would_install(tmp_path):
    signer = tmp_path / "signer"
    signer.write_text("x")
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / "agent_keychain-9.9.9-py3-none-any.whl").write_text("x")
    log = hinst.install(_layout(), wheelhouse=str(wheels), dry_run=True, signer=str(signer), app=True)
    joined = "\n".join(log)
    assert "agent-keychain[app]==9.9.9" in joined and "--isolated" in joined
    assert "installed approver signer" in joined and f"app {hinst.APP_BUNDLE}" in joined


def test_generated_installer_is_complete_and_refuses_a_processor_without_a_hash(tmp_path):
    builder = _builder()
    path = builder.build_installer(str(tmp_path), {"arm64": "a" * 64, "x86_64": ""})
    text = open(path).read()
    assert re.findall(r"@[A-Z0-9_]+@", text) == []                                   # no placeholder left
    assert f'VERSION="{builder.version()}"' in text
    assert 'BUNDLE_SHA="' + "a" * 64 + '"' in text and 'BUNDLE_SHA=""' in text
    assert builder.PYTHON["sha256"]["arm64"] in text and builder.PYTHON["sha256"]["x86_64"] in text
    assert subprocess.run(["sh", "-n", path]).returncode == 0
    # as root it stops before doing anything; it asks for the password itself
    assert "run this as yourself" in text


def test_installer_rejects_values_that_could_change_the_script(tmp_path):
    builder = _builder()
    with pytest.raises(SystemExit):
        builder.build_installer(str(tmp_path), {"arm64": 'abc"; rm -rf ~; "', "x86_64": ""})


@pytest.mark.skipif(sys.platform != "darwin", reason="the installer is for macOS")
def test_installer_stops_on_unknown_options_before_downloading(tmp_path):
    builder = _builder()
    path = builder.build_installer(str(tmp_path), {"arm64": "a" * 64, "x86_64": "b" * 64})
    done = subprocess.run(["sh", path, "--surprise"], capture_output=True, text=True, timeout=30)
    assert done.returncode == 1 and "unknown option" in done.stderr


def test_a_root_owned_link_is_judged_by_its_owner_and_target_not_its_mode_bits():
    """Linux reports every symbolic link as rwxrwxrwx; that alone must not
    make /usr/bin/true (a link on some distributions) look changeable."""
    from types import SimpleNamespace as NS
    root_link = NS(st_uid=0, st_gid=0, st_mode=0o120777)
    user_link = NS(st_uid=1000, st_gid=0, st_mode=0o120777)
    root_file = NS(st_uid=0, st_gid=0, st_mode=0o100755)
    open_file = NS(st_uid=0, st_gid=0, st_mode=0o100757)
    assert not hinst._entry_exposed(root_link, root_file)
    assert hinst._entry_exposed(user_link, root_file)       # its owner can replace it
    assert hinst._entry_exposed(root_link, open_file)       # what it leads to can be changed
    assert hinst._entry_exposed(open_file, open_file)       # an ordinary file is still judged by its bits


def test_signer_from_a_place_the_user_can_change_is_refused(tmp_path, monkeypatch):
    """The signer is believed afterwards and is not hash-checked like the
    wheels, so a real install takes it only from where root alone can write."""
    signer = tmp_path / "signer"
    signer.write_text("x")
    assert hinst.path_exposure(str(signer)) is not None            # a temp folder of this account
    assert hinst.path_exposure("/usr/bin/true") is None
    monkeypatch.setattr(hinst.os, "geteuid", lambda: 0)             # get past "must run as root" to the check
    with pytest.raises(PermissionError) as refused:
        hinst.install(_layout(), wheelhouse=str(tmp_path), signer=str(signer), python="/usr/bin/true")
    assert "can be changed by an account other than root" in str(refused.value)
