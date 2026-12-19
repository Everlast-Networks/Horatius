#!/usr/bin/env python3
"""Run the installation lifecycle in a private tree with simulated services."""

import grp
import shutil
import os
from pathlib import Path
import subprocess
import tempfile

BASE = Path(__file__).resolve().parents[1]


def prepare(root):
    source = root / "source"
    scripts = source / "scripts"
    scripts.mkdir(parents=True)
    shutil.copytree(BASE / "models", source / "models")
    for name in ("bin", "packaging"):
        (source / name).symlink_to(BASE / name)
    (root / "etc/systemd/system").mkdir(parents=True)
    uid = os.getuid()
    group = grp.getgrgid(os.getgid()).gr_name
    for path in (BASE / "scripts").glob("*.sh"):
        if path.stem not in ("install", "uninstall", "common", "activate", "deactivate", "setup"):
            continue
        raw = path.read_text()
        for name in ("/etc/en-horatius", "/etc/systemd", "/usr/local", "/usr/lib/sysusers.d", "/var/lib", "/var/log"):
            raw = raw.replace(name, str(root) + name)
        raw = raw.replace("0:640:en-horatius", f"{uid}:640:{group}")
        for mode in ("750", "755", "600"):
            raw = raw.replace("0:" + mode, f"{uid}:" + mode)
        if path.stem == "common":
            raw += r"""
require_root() { :; }
lock_deployment() { :; }
check_service_paths() { :; }
systemctl() { [[ $1 != is-active ]]; }
systemd-sysusers() { :; }
nft() { [[ $1 == list && $2 == tables ]]; }
id() { printf '1001\n'; }
getent() { printf 'en-horatius:x:1001:1001::/:/usr/sbin/nologin\n'; }
chown() { :; }
runuser() { shift 3; if [[ ${!#} != init ]]; then "$@"; fi; }
install() {
 local args=()
 while (($#)); do
  case "$1" in
   -o|-g) shift 2;;
   *) args+=("$1"); shift;;
  esac
 done
 command install "${args[@]}"
}
"""
        dest = scripts / path.name
        dest.write_text(raw)
        dest.chmod(0o700)
    return scripts / "install.sh"


def main():
    if os.geteuid() == 0:
        raise SystemExit("Run the fixture as an ordinary account.")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        install = prepare(root)
        uninstall = root / "usr/local/libexec/en-horatius-admin/scripts/uninstall.sh"
        etc = root / "etc/en-horatius"
        marker = etc / "installed-by-horatius"
        conf = etc / "en-horatius.conf"
        saved = etc / "retained"
        for cycle in range(3):
            if cycle == 2:
                marker.write_text("Horatius scripted deployment v1\n")
                marker.chmod(0o600)
            subprocess.run([install, "--no-start"], check=True)
            assert marker.exists() and uninstall.exists()
            assert 'mode = "disable"' in conf.read_text()
            if cycle:
                assert saved.read_text() == "keep"
            saved.write_text("keep")
            assert subprocess.run([install, "--no-start"], capture_output=True).returncode
            subprocess.run([uninstall], check=True)
            assert conf.exists() and not marker.exists() and not uninstall.exists()
        print("PASS retained installation, duplicate refusal and stale marker recovery.")


if __name__ == "__main__":
    main()
