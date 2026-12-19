#!/usr/bin/env python3
"""Measure the delay from a local file append to the publication of the last score in each group."""

import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location('fixture', Path(__file__).with_name('gen2-test.py'))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def measure(proc, config, log):
    """Send 100 groups of eight sessions and measure when the command first reports each complete group."""
    fixture.wait_for(proc, config, 'inference_gen2_health  Reader connected')
    sample = json.loads((fixture.ROOT / 'examples/gen2/browser.json').read_bytes())
    latencies = []
    for group in range(100):
        rows = []
        now = time.time_ns() // 1_000_000
        for event in sample['requests']:
            event['millis'] += now - sample['end_ms']
        sample['end_ms'] = now
        for offset in range(8):
            index = group * 8 + offset
            sample['window_id'] = f'test-{index}'
            sample['scope']['actor'] = f'actor-{index}'
            rows.append(json.dumps(sample, separators=(',', ':')))
        start = time.monotonic()
        with log.open('a') as log_file:
            print(*rows, sep='\n', file=log_file)
        fixture.wait_for(proc, config, f'Scored {(group + 1) * 8}. Withheld 0.')
        latencies.append(time.monotonic() - start)
    latencies.sort()
    try:
        memory = Path(f'/proc/{proc.pid}/status').read_text()
    except OSError:
        memory = ''
    peak = re.search(r'VmHWM:\s+(\d+)', memory)
    print('Peak daemon memory in KiB', peak.group(1) if peak else 'unavailable')
    for percent in (50, 95, 99):
        print('p%d in seconds %.3f' % (percent, latencies[math.ceil(percent * len(latencies) / 100) - 1]))


def main():
    """Run the test daemon in a temporary directory with a separate file for the synthetic records."""
    if os.geteuid() == 0:
        raise SystemExit('Run the test with an ordinary account.')
    with tempfile.TemporaryDirectory() as temp:
        lab = Path(temp) / 'lab'
        subprocess.run([fixture.CTL, 'init', '--local', lab], check=True)
        cfg = lab / 'en-horatius.conf'
        before, settings = cfg.read_text().split('[detection.inference]', 1)
        cfg.write_text(before + '[detection.inference]' + settings.replace('enabled = false', 'enabled = true', 1).replace('mode = "disable"', 'mode = "default"', 1))
        config = lab / 'en-horatius.conf'
        log = lab / 'observations.jsonl'
        log.touch(mode=0o600)
        config.write_text(config.read_text().replace('model_version = "v1"', 'model_version = "v2"').replace('gen2_log = ""', f'gen2_log = "{log}"'))
        proc = subprocess.Popen([fixture.DAEMON, '-dry-run', '-config', config])
        try:
            measure(proc, config, log)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == '__main__':
    main()
