#!/usr/bin/env python3
import csv
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.request import urlopen


def main():
    """Retrieve the published files and check their identity before use."""
    if len(sys.argv) != 2 or os.geteuid() == 0:
        raise SystemExit('Use an ordinary account: acquire-zenodo.py NEW_DIRECTORY')
    os.umask(0o077)
    root = Path(sys.argv[1]).resolve()
    root.mkdir(mode=0o700, exist_ok=False)
    endpoint = 'https://zenodo.org/api/records/3477932'
    with urlopen(endpoint, timeout=30) as response:
        metadata = response.read(2_000_001)
    if len(metadata) > 2_000_000:
        raise ValueError('Metadata exceeds limit')
    record = json.loads(metadata)
    licence = record.get('metadata', {}).get('license', {})
    if licence.get('id', '').lower() not in ('cc-by-4.0', 'cc0-1.0'):
        raise ValueError(f'Licence requires independent review: {licence}')
    expected = 'md5:08c9b2efeddd5c15e1e4f66d127408f8'
    entry = next((entry_info for entry_info in record['files'] if entry_info['key'] == 'simple_features.csv'), None)
    if not entry or entry.get('checksum') != expected:
        raise ValueError('File identity differs from the reviewed listing')
    target = root / 'simple_features.csv'
    temporary = root / 'simple_features.partial'
    md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    count = 0
    with urlopen('https://zenodo.org/records/3477932/files/simple_features.csv?download=1', timeout=60) as response, temporary.open('xb') as out:
        while block := response.read(65536):
            count += len(block)
            if count > 32 * 1024 * 1024:
                raise ValueError('Download exceeds expected size')
            md5.update(block)
            sha.update(block)
            out.write(block)
    if 'md5:' + md5.hexdigest() != expected:
        raise ValueError('Checksum mismatch')
    temporary.rename(target)
    (root / 'metadata.json').write_bytes(metadata)
    (root / 'sha256.txt').write_text(f'{sha.hexdigest()}  {target.name}\n')
    with target.open(newline='', encoding='utf-8-sig') as stream:
        header = next(csv.reader(stream))
    (root / 'columns.json').write_text(json.dumps(header, indent=2) + '\n')
    print('Acquired the reviewed CSV. Check columns and label definitions before training. No model has been fitted.')


if __name__ == '__main__':
    main()
