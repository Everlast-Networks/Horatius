#!/usr/bin/env python3
"""Compare the original workstation files with the models and scores in this release."""

import hashlib
import json
import math
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RESEARCH = ROOT / 'research/gen2-r3'
KINDS = {
    'browser-full': 'browser-agent-v2', 'flow': 'iot-scan-v2',
    'botnet': 'argus-botnet-v2', 'port-sequence': 'argus-port-sequence-v2',
    'historical': 'historical-robot-v2',
}


def require(condition, message):
    """Stop the check if a file or a calculated result differs from the release record."""
    if not condition:
        raise SystemExit(message)


def check(directory, kind, expected):
    """Check the model and its training record before you compare the reference scores."""
    base = RESEARCH / directory
    raw = (base / 'candidate.json').read_bytes()
    model = json.loads(raw)
    require(hashlib.sha256(raw).hexdigest() == expected, directory + ' digest mismatch')
    require(raw == (ROOT / 'internal/gen2/embedded' / (kind + '.json')).read_bytes(), kind)
    require((model['kind'], model['schema'], model['mode']) == (kind, 2, 'research'), kind)
    manifest = json.loads((base / 'manifest.json').read_bytes())
    compact = json.dumps(manifest, allow_nan=False, sort_keys=True, separators=(',', ':')).encode()
    require(hashlib.sha256(compact).hexdigest() == model['manifest_sha256'], directory + ' manifest mismatch')
    vectors = json.loads((base / 'vectors.json').read_bytes())
    require(vectors, 'Missing reference scores for ' + kind)
    for row in vectors:
        logit = model['intercept']
        for weight, value in zip(model['weights'], row['x'], strict=True):
            logit += weight * value
        exponential = math.exp(-abs(logit))
        score = (exponential if logit < 0 else 1) / (1 + exponential)
        require(abs(row['score'] - score) <= 1e-12, kind + ' score mismatch')
    fixture = 'browser' if directory == 'browser-full' else directory
    raw = (ROOT / 'examples/gen2' / (fixture + '.json')).read_bytes()
    result = json.loads(subprocess.check_output([ROOT / 'bin/en-horatiusctl', 'gen2-score'], input=raw))
    require(result['kind'] == kind and 0 <= result['score_uncalibrated'] <= 1, kind)
    print(f'PASS {kind} with {len(vectors)} reference scores and one offline example.')


def main():
    """Check each model against its own entry in the workstation export."""
    entries = (RESEARCH / 'MODEL-SHA256SUMS.txt').read_text().splitlines()
    expected = {path: digest for digest, path in (line.split() for line in entries)}
    require(len(entries) == len(KINDS), 'Check the number of model files.')
    for directory, kind in KINDS.items():
        check(directory, kind, expected[directory + '/candidate.json'])


if __name__ == '__main__':
    main()
