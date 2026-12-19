#!/usr/bin/env python3
"""Test the daemon with synthetic observations and a local database under a temporary directory."""

import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CTL = ROOT / 'bin/en-horatiusctl'
DAEMON = ROOT / 'bin/en-horatiusd'


def wait_for(proc, config, *values):
    """Wait for the daemon to publish all requested values before you inspect the result."""
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError('The test daemon stopped.')
        status = subprocess.run([CTL, '-config', config, 'status'], capture_output=True, text=True)
        if status.returncode == 0 and all(expected_value in status.stdout for expected_value in values):
            return status.stdout
        time.sleep(0.15)
    raise RuntimeError((values, status.stdout, status.stderr))


def write_examples(log):
    """Adjust the test times to include three current records, two offline records and three rejected records."""
    now = time.time_ns() // 1_000_000
    with log.open('a') as output:
        for path in sorted((ROOT / 'examples/gen2').glob('*.json')):
            batch = json.loads(path.read_bytes())
            for row in batch.get('requests', []) + batch.get('ports', []):
                row['millis'] += now - batch['end_ms']
            batch['end_ms'] = now
            print(json.dumps(batch), file=output)
            if path.stem == 'browser':
                print(json.dumps(batch), file=output)
                batch.update(window_id='expired', end_ms=now - 70000)
                print(json.dumps(batch), file=output)
                print('{"kind":null}', file=output)


def exercise(lab, version):
    """Start a new process for each version and confirm that no observation requests a restriction."""
    config = lab / 'en-horatius.conf'
    log = lab / 'observations.jsonl'
    log.touch(mode=0o600)
    data = config.read_text().replace('gen2_log = ""', f'gen2_log = "{log}"')
    config.write_text(re.sub(r'^model_version = "v[12]"$', f'model_version = "{version}"', data, flags=re.M))
    proc = subprocess.Popen([DAEMON, '-dry-run', '-config', config])
    try:
        common = ('inference_candidate_name  horatius-ml-gen1', 'inference_model_version  ' + version)
        if version == 'v2':
            wait_for(proc, config, *common, 'inference_gen2_health  Reader connected', '5/5 loaded')
            write_examples(log)
            wait_for(proc, config, 'Scored 3. Withheld 5. Repeated records 1.',
                     'inference_gen2_browser_agent_v2', 'inference_gen2_argus_botnet_v2',
                     'inference_gen2_argus_port_sequence_v2')
        else:
            state = wait_for(proc, config, *common, 'Gen2 evaluation is off.')
            if 'inference_gen2_summary' in state or 'inference_gen2_browser_agent_v2' in state:
                raise RuntimeError('The previous scores are still visible.')
        bans = subprocess.check_output([CTL, '-config', config, 'bans'], text=True)
        if bans.strip() != 'Requested temporary restrictions (recorded in the database).':
            raise RuntimeError(bans)
    finally:
        proc.terminate()
        if proc.wait(timeout=10):
            raise RuntimeError('The daemon did not stop cleanly.')


def check_converter():
    """Confirm that the converter removes private text and changes the path keys for each new session."""
    example = json.loads((ROOT / 'examples/gen2/browser.json').read_bytes())
    del example['kind']
    for request_index, row in enumerate(example['requests']):
        del row['path_key']
        row['escaped_path'] = '/Hidden%2Fpath?value=' + str(request_index)
    command = [sys.executable, ROOT / 'scripts/gen2-browser.py']
    raw = json.dumps(example).encode()
    first, second = (subprocess.check_output(command, input=raw) for _ in range(2))
    keys = {request['path_key'] for request in json.loads(first)['requests']}
    if len(keys) != 1 or first == second or b'Hidden' in first or b'value=' in first:
        raise RuntimeError('Check how the converter handles private text.')
    result = json.loads(subprocess.check_output([CTL, 'gen2-score'], input=first))
    if 'score_uncalibrated' not in result:
        raise RuntimeError(result)
    example['complete'] = False
    bad = subprocess.run(command, input=json.dumps(example).encode(), capture_output=True)
    if bad.returncode == 0 or bad.stdout or b'Hidden' in bad.stderr:
        raise RuntimeError('The converter accepted an incomplete session or disclosed its input.')


def main():
    """Use a separate directory so that the test cannot change the installed configuration."""
    if os.geteuid() == 0:
        raise SystemExit('Run the test with an ordinary account.')
    check_converter()
    with tempfile.TemporaryDirectory() as tmp:
        lab = Path(tmp) / 'lab'
        subprocess.run([CTL, 'init', '--local', lab], check=True)
        cfg = lab / 'en-horatius.conf'
        before, settings = cfg.read_text().split('[detection.inference]', 1)
        cfg.write_text(before + '[detection.inference]' + settings.replace('enabled = false', 'enabled = true', 1).replace('mode = "disable"', 'mode = "default"', 1))
        for version in ('v2', 'v1'):
            exercise(lab, version)
    print('PASS Gen2 input, withheld records, Gen1 selection and shutdown.')


if __name__ == '__main__':
    main()
