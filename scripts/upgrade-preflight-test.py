#!/usr/bin/env python3
"""Exercise the real installer up to its first service stop in a disposable fixture.

No system service, installed file, account or firewall is changed. The service
account boundary is simulated; target-system permissions still require testing.
"""
import grp
import os
from pathlib import Path
import subprocess
import tempfile

BASE = Path(__file__).resolve().parent.parent
CTL = BASE / 'bin/en-horatiusctl'
if not CTL.is_file():
    raise SystemExit('Build core first: make core')
DEFAULT = subprocess.check_output([CTL, 'defaults'], text=True)
UID = os.getuid()
GROUP = grp.getgrgid(os.getgid()).gr_name


def trial(name, config, mode=0o640, link=False, expected=None):
    """Run the installation checks against a temporary configuration and inspect the files before the first service change."""
    with tempfile.TemporaryDirectory(prefix='horatius-preflight-') as tmp:
        root = Path(tmp)
        tree = root / 'source'
        scripts = tree / 'scripts'
        scripts.mkdir(parents=True)
        (tree / 'bin').mkdir()
        (tree / "models").mkdir()
        for binary in ('en-horatiusctl', 'en-horatiusd', 'en-horatius-helper'):
            (tree / 'bin' / binary).symlink_to(BASE / 'bin' / binary)
        etc = root / 'etc/en-horatius'
        etc.mkdir(parents=True, mode=0o750)
        etc.chmod(0o750)
        libexec = root / 'usr/local/libexec'
        libexec.mkdir(parents=True)
        conf = etc / 'en-horatius.conf'
        actual = etc / 'fixture.conf' if link else conf
        actual.write_text(config)
        actual.chmod(mode)
        if link:
            conf.symlink_to(actual)
        marker = etc / 'installed-by-horatius'
        marker.write_text('Horatius scripted deployment v1\n')
        marker.chmod(0o600)
        common = (BASE / 'scripts/common.sh').read_text()
        common = common.replace('0:600', f'{UID}:600').replace('0:640:en-horatius', f'{UID}:640:{GROUP}')
        common = common.replace('/etc/en-horatius', str(etc)).replace('/usr/local/bin/en-horatiusctl', str(root / 'usr/local/bin/en-horatiusctl'))
        common += r'''
# Fixture-only replacements. Stop at the first possible service mutation.
require_root() { :; }
lock_deployment() { :; }
stop_units() { printf 'STOP\n' > "$FIXTURE/stop"; cp -- "$tmp" "$FIXTURE/staged.conf"; exit 77; }
remove_table() { printf 'Unexpected firewall operation\n' >&2; exit 88; }
systemctl() { if [[ $1 == show ]]; then echo inactive; return; fi; if [[ $1 == stop ]]; then stop_units; fi; printf 'Unexpected systemctl operation\n' >&2; exit 88; }
nft() { if [[ $* == 'list tables' ]]; then return 0; fi; printf 'Unexpected nft operation\n' >&2; exit 88; }
systemd-sysusers() { printf 'Unexpected account operation\n' >&2; exit 88; }
id() { printf '12345\n'; }
getent() { printf 'en-horatius:x:12345:12345::/:/usr/sbin/nologin\n'; }
chown() { :; }
install() {
 # Only permit staging the validator. No installed destination is permitted.
 [[ $# == 7 && $1 == -o && $3 == -g && $5 == -m750 && $7 == "$FIXTURE"/usr/local/libexec/.en-horatius-preflight.*/en-horatiusctl ]] || exit 88
 command install -m750 "$6" "$7"
}
runuser() {
 [[ $1 == -u && $2 == en-horatius && $3 == -- ]] || exit 88
 shift 3
 if [[ ${FIXTURE_DENY_SERVICE:-0} == 1 ]]; then printf "Service validation fixture denied access\n" >&2; return 1; fi
 "$@"
}
'''
        (scripts / 'common.sh').write_text(common)
        installer = (BASE / 'scripts/install.sh').read_text()
        installer = installer.replace('/etc/en-horatius', str(etc)).replace('/usr/local/libexec', str(libexec))
        for system_path in ('/var/lib/en-horatius-firewall', '/var/lib/en-horatius', '/var/log/en-horatius', '/etc/systemd/system', '/usr/local/sbin', '/usr/local/bin', '/usr/lib/sysusers.d'):
            installer = installer.replace(system_path, str(root) + system_path)
        installer = installer.replace('0:750:en-horatius', f'{UID}:750:{GROUP}').replace('0:755', f'{UID}:755')
        script = scripts / 'install.sh'
        script.write_text(installer)
        env = dict(os.environ, FIXTURE=str(root), FIXTURE_DENY_SERVICE='1' if name == 'service account validation failure' else '0')
        result = subprocess.run(['bash', script, '--upgrade', '--no-start', '--core-only'], text=True, capture_output=True, env=env)
        assert actual.read_text() == config, (name, 'original configuration modified')
        assert not list(libexec.glob('.en-horatius-preflight.*')), (name, 'staging directory left behind')
        if expected is None:
            assert result.returncode != 0 and not (root / 'stop').exists(), (name, result.returncode, result.stdout, result.stderr)
            assert not list(etc.glob('pre-upgrade.*')), (name, 'unexpected backup')
            message = {'insecure configuration permissions': 'mode 0640', 'symbolic link configuration': 'regular file', 'invalid configuration syntax': 'Configuration ', 'invalid state directory': 'Unexpected state directory', 'service account validation failure': 'Service validation fixture denied access'}[name]
            assert message in result.stderr, (name, result.stderr)
        else:
            assert result.returncode == 77 and (root / 'stop').is_file(), (name, result.returncode, result.stdout, result.stderr)
            staged = (root / 'staged.conf').read_text()
            for value in expected:
                assert value in staged, (name, value)
            assert 'mark_model =' not in staged
            backups = list(etc.glob('pre-upgrade.*'))
            assert len(backups) == 1 and backups[0].read_text() == config
            assert backups[0].stat().st_mode & 0o777 == 0o600
        print(f'PASS: {name}')


old_config = ''.join(line for line in DEFAULT.splitlines(True)
                     if not line.strip().startswith(('outbound_', 'gen2_log ', 'model_version ')))
trial('Alpha 21 migration', old_config, expected=['model_version = "v1"', 'outbound_policy = "off"', 'gen2_log = ""', 'outbound_tcp_ports = [80, 443, 8443]', 'outbound_udp_ports = [443]'])
trial('insecure configuration permissions', DEFAULT, mode=0o644)
trial('symbolic link configuration', DEFAULT, link=True)
trial('invalid configuration syntax', DEFAULT.replace('minimum_requests = 20', 'minimum_requests = invalid'))
trial('invalid state directory', DEFAULT.replace('/var/lib/en-horatius"', '/tmp/unsafe"'))
trial('service account validation failure', DEFAULT)
trial('valid configuration and preserved learning policy', DEFAULT.replace('mode = "disable"', 'mode = "learn"').replace('http_source = "observe"', 'http_source = "direct"').replace('candidate_model = ""', 'candidate_model = ""\nmark_model = ""'), expected=['profile = "default"', 'http_source = "direct"', 'mode = "learn"'])
print('PASS: upgrade preflight checks precede service shutdown and preserve the original configuration.')
