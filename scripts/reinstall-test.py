#!/usr/bin/env python3
"""Run the installation lifecycle in a private tree with simulated services."""

import grp
import sqlite3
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
        raw = raw.replace("0:750:en-horatius", f"{uid}:750:{group}")
        for mode in ("750", "755", "600"):
            raw = raw.replace(" 0:" + mode, f" {uid}:" + mode)
        if path.stem == "install":
            raw = raw.replace('"$CTL" firewall-verify', 'mock_verify')
            raw = raw.replace('"$NEW_CTL" -config "$tmp" approval-check --native-check', 'mock_native')
        if path.stem == "common":
            raw += r"""
require_root() { :; }
lock_deployment() { :; }
check_service_paths() { :; }
mock_verify() { echo verify >> "$TRACE"; }
mock_native() { echo native >> "$TRACE"; [[ ${REJECT:-0} == 0 ]]; }
systemctl() {
 if [[ -z ${TRACE:-} ]]; then [[ $1 != is-active ]]; return; fi
 echo "$*" >> "$TRACE"
 case "$1" in
  show) if [[ ${!#} == "$ACTIVE" ]]; then echo active; else echo inactive; fi ;;
  is-active) [[ ${!#} == "$ACTIVE" ]] ;;
  stop|start|daemon-reload) ;;
  *) exit 89 ;;
 esac
}
systemd-sysusers() { :; }
nft() { [[ $1 == list && $2 == tables ]]; }
id() { printf '1001\n'; }
getent() { printf 'en-horatius:x:1001:1001::/:/usr/sbin/nologin\n'; }
chown() { :; }
runuser() {
 shift 3
 if [[ ${!#} == config-applied ]]; then echo applied >> "$TRACE"; return; fi
 if [[ ${!#} != init || -n ${TRACE:-} ]]; then "$@"; fi
}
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


def upgrade():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        installer = prepare(root)
        subprocess.run([installer, "--no-start"], check=True)
        conf = root / "etc/en-horatius/en-horatius.conf"
        raw = conf.read_text().replace("/var/lib/", str(root) + "/var/lib/").replace("/var/log/", str(root) + "/var/log/")
        raw = raw.replace('profile = "observe"', 'profile = "default"').replace('protected = []', 'protected = ["10.0.0.1/32"]')
        raw = raw.replace('# extended_blocklist = "none"', 'extended_blocklist = "blocklist"')
        conf.write_text(raw)
        subprocess.run([BASE / "bin/en-horatiusctl", "-config", conf, "init"], check=True)
        records = [
            ("var/lib/en-horatius/en-horatius.db", "feeds", ("test", "[]", "now", "", "")),
            ("var/lib/en-horatius/en-horatius.db", "bans", ("8.8.8.8", "ssh", "2099", "test")),
            ("var/log/en-horatius/en-horatius-log.db", "events", ("123", "now", "core", "info", "test", "", "audit")),
        ]
        for path, table, row in records:
            with sqlite3.connect(root / path) as db:
                db.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in row)})", row)
            db.close()
        trace = root / "trace"
        env = dict(os.environ, TRACE=str(trace), ACTIVE="en-horatiusd.service")
        for args, reject in [(["--no-start"], "0"), ([], "1"), ([], "0")]:
            trace.write_text("")
            result = subprocess.run([installer, "--upgrade", *args], env=dict(env, REJECT=reject))
            calls = trace.read_text()
            if args or reject == "1":
                assert result.returncode and "stop " not in calls
            else:
                assert result.returncode == 0, calls
                assert calls.index("native") < calls.index("stop ") < calls.index("start en-horatiusd.service")
                assert calls.count("verify") == 2
            assert conf.read_text() == raw
        for active in ("en-horatius-lab.service", ""):
            observe = raw.replace('profile = "default"', 'profile = "observe"')
            conf.write_text(observe)
            trace.write_text("")
            subprocess.run([installer, "--upgrade"], env=dict(env, ACTIVE=active), check=True)
            assert conf.read_text() == observe
            assert ("start en-horatius-lab.service" in trace.read_text()) == bool(active)
            assert "start en-horatiusd.service" not in trace.read_text()
        for path, table, row in records:
            with sqlite3.connect(root / path) as db:
                assert db.execute(f"SELECT * FROM {table}").fetchall() == [row]
            db.close()
        print("PASS upgrade retained feeds, bans, audit history and enforcement settings.")


def main():
    if os.geteuid() == 0:
        raise SystemExit("Run the fixture as an ordinary account.")
    upgrade()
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
