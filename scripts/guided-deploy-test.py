#!/usr/bin/env python3
"""Check staged guided settings, approval, restart, cancellation and rollback.

The administrator and system services are fixtures. No host configuration,
accounts, provider requests or firewall operations are involved.
"""
import os
import json
import ipaddress
from pathlib import Path
import subprocess
import tempfile

BASE = Path(__file__).resolve().parents[1]
CTL = BASE / 'bin/en-horatiusctl'
if os.geteuid() == 0:
    raise SystemExit('Run this fixture as an ordinary account.')
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    etc = root / 'etc/en-horatius'
    scripts = root / 'scripts'
    etc.mkdir(parents=True)
    scripts.mkdir()
    conf = etc / 'en-horatius.conf'
    defaults = subprocess.check_output([CTL, 'defaults'], text=True)
    defaults = defaults.replace('profile = "default"', 'profile = "observe"')
    conf.write_text(defaults)
    cli = root / 'ctl'
    cli.write_text(r'''#!/bin/bash
set -eu
if [[ $1 == management-normalise ]]; then exec "$REAL" "$@"; fi
if [[ $1 == firewall-verify ]]; then exit 0; fi
[[ $1 == -config ]] || exit 80
f=$2; shift 2
case $1 in
 status) printf 'last_sync_attempt  2099-01-01T00:00:00Z\nai_sync  cycle complete: fixture\nfirewall_policy_prefixes  1\n';;
 approval-check|approval-ready) exit 0;;
 config-applied) [[ ${BAD_APPLY:-0} == 0 ]];;
 trust-export) grep '^approved_ranges =' "$f" > "$2";;
 config|setup-render|policy-summary)
  if grep -q '^trust_database = "/' "$f"; then
   sed 's|^trust_database = ".*"|trust_database = ""|' "$f" > "$FIXTURE/checked"
   f="$FIXTURE/checked"
  fi
  exec "$REAL" -config "$f" "$@";;
 *) exit 90;;
esac
''')
    cli.chmod(0o700)
    common = (BASE / 'scripts/common.sh').read_text()
    common += r'''
CONF="$FIXTURE/etc/en-horatius/en-horatius.conf"
CTL="$FIXTURE/ctl"
require_root() { :; }
lock_deployment() { exec 9>"$FIXTURE/lock"; }
require_install() { :; }
check_config() { "$CTL" -config "$CONF" config validate; }
stop_units() { rm -f "$FIXTURE/active"; }
remove_table() { :; }
systemctl() {
 case $1 in
 is-active) [[ ${3:-} == en-horatius-lab.service ]] || test -f "$FIXTURE/active";;
 start) touch "$FIXTURE/active";;
 enable|restart) :;;
 *) exit 83;;
 esac
}
nft() { [[ $1 == list && $2 == tables ]]; }
chown() { :; }
sleep() { SECONDS=$((SECONDS+1000)); }
install() { cp -- "${@: -2:1}" "${@: -1}"; }
runuser() {
 shift 3
 if [[ $1 == /usr/local/bin/en-horatius-tui ]];then cat "$FIXTURE/plan";else "$@";fi
}
'''
    (scripts / 'common.sh').write_text(common)
    for name in ('setup', 'activate', 'deactivate'):
        src = (BASE / f'scripts/{name}.sh').read_text()
        src = src.replace('/etc/en-horatius', str(etc)).replace('/run/horatius-setup.', str(root)+'/work.')
        src = src.replace('[[ -t 0 && -t 2 ]]', 'true').replace('</dev/tty','<"$FIXTURE/consent"')
        src = src.replace('== 0:600', f'== {os.geteuid()}:600')
        src = '\n'.join(line for line in src.splitlines() if '/usr/local/bin/en-horatius-tui' not in line or 'runuser' in line)
        script = scripts / (name + '.sh')
        script.write_text(src + '\n')
        script.chmod(0o700)

    def run(name, consent='', fail=False, bad=False, offline=False):
        """Run a deployment step with the test commands and check the expected exit code."""
        (root / 'consent').write_text(consent+'\n')
        command = [scripts / ('activate.sh' if name == 'resume' else name+'.sh')]
        if offline:
            command.append('--offline')
        if name == 'resume':
            command.append('--resume')
        result = subprocess.run(command, capture_output=True, text=True,
            env=dict(os.environ, FIXTURE=temp, REAL=str(CTL), BAD_APPLY=str(int(bad))))
        assert (result.returncode != 0) == fail, (name, result.stdout, result.stderr)
        return result

    plan = root / 'plan'
    plan.write_text('observe\nlearn\nobserve automatic on observe observe observe bundled week\n')
    run('setup')
    assert 'mode = "learn"' in conf.read_text() and 'profile = "observe"' in conf.read_text()
    initial = conf.read_bytes()
    plan.write_text('enforce\nlearn\ndirect automatic on block block enforce bundled week v2 web\n192.168.1.0/24\napproved_ranges = ["openai.gptbot=8.8.8.8/32"]\n')
    run('setup','NO',fail=True)
    assert conf.read_bytes() == initial
    run('setup','APPLY')
    live = conf.read_text()
    for setting in ('model_version = "v2"', 'outbound_policy = "web"', 'profile = "default"', 'http_source = "direct"', 'deny_claimed_ai = true', 'ssh_claims = "block"',
                    'mode = "enforce"', 'mode = "learn"', 'protected = ["192.168.1.0/24"]','approve_existing_policy = true'):
        assert setting in live, setting
    assert 'WARNING!' in run('deactivate').stderr
    paused = conf.read_text()
    assert paused == live.replace('profile = "default"','profile = "observe"')
    run('resume','NO',fail=True)
    assert conf.read_text() == paused
    run('resume','RESUME',bad=True,fail=True)
    assert conf.read_text() == paused and not (root/'active').exists()
    run('resume','RESUME')
    assert conf.read_text() == live and (root/'active').exists()
    run('deactivate')
    plan.write_text(plan.read_text().replace('v2 web', 'v2 custom#ports=8443,8080:9443'))
    result = run('setup', 'APPLY')
    assert 'outbound_tcp_ports = [8443,8080]' in conf.read_text()
    assert 'outbound_udp_ports = [9443]' in conf.read_text()
    assert 'Live packet testing is a separate check.' not in result.stdout
    assert 'Protection is active.' in result.stdout
    run('deactivate')
    data = BASE / "internal/blocklist"
    countries = json.loads((data / "blocklist_countries.json").read_text())["countries"]
    groups = json.loads((data / "blocklist_selective.json").read_text())["groups"]
    selected = [ip for g in groups if g.get("enabled", True) for ip in g["ips"]]
    combined = selected + [ip for entries in countries.values() for ip in entries]

    def prefix_count(values):
        previous = None
        count = 0
        for entry in sorted(map(ipaddress.ip_network, values),
                            key=lambda p: (p.version, int(p.network_address), p.prefixlen)):
            if previous is None or previous.version != entry.version or not entry.subnet_of(previous):
                count += 1
                previous = entry
        return count

    for policy, expected in [('blocklist_countries', prefix_count(combined)),
                             ('blocklist', prefix_count(selected)), ('none', 0)]:
        plan.write_text('enforce\ndisable\nobserve automatic on observe off observe bundled week v1 off#extended='
                        + policy + '\n10.0.0.1/32\napproved_ranges = []\n')
        saved = conf.read_bytes()
        run('setup', 'NO', fail=True, offline=True)
        assert conf.read_bytes() == saved
        result = run('setup', 'APPLY', offline=True)
        assert 'retrieving AI provider' not in result.stdout
        assert f'{expected} prefixes. Provider updates false.' in result.stdout
        assert f'extended_blocklist = "{policy}"' in conf.read_text()
        assert 'outbound_policy = "off"' in conf.read_text()
        run('deactivate')
        run('resume','RESUME')
        run('deactivate')
    print('PASS: all offline choices, cancellation and resume.')
    print('PASS: guided observation, approval, cancellation, deactivation, resume and rollback.')
