#!/usr/bin/env python3
"""Convert one verified browser session to an observation without saving its paths."""

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import sys


def unique_fields(pairs):
    """Reject repeated field names before the reader can replace a previous value."""
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError
    return result


def encode(batch):
    """Use a fresh secret for the completed session and retain only the fields that the model needs."""
    if set(batch) != {'scope', 'source_ip', 'window_id', 'end_ms', 'requests', 'complete'}:
        raise ValueError
    if batch['complete'] is not True or type(batch['end_ms']) is not int or batch['end_ms'] <= 0:
        raise ValueError
    scope = batch['scope']
    if set(scope) != {'tenant', 'service', 'actor', 'origin'}:
        raise ValueError
    for item in [batch['window_id'], *scope.values()]:
        if not isinstance(item, str) or not item.strip() or len(item.encode()) > 128 or not item.isprintable():
            raise ValueError
    if not isinstance(batch['source_ip'], str) or '%' in batch['source_ip']:
        raise ValueError
    ipaddress.ip_address(batch['source_ip'])
    if not 20 <= len(batch['requests']) <= 128:
        raise ValueError
    key = secrets.token_bytes(32)
    previous = None
    rows = []
    for event in batch['requests']:
        if set(event) != {'method', 'millis', 'escaped_path'}:
            raise ValueError
        ms, method = event['millis'], event['method']
        if type(ms) is not int or not 0 < ms <= batch['end_ms'] or not re.fullmatch('[A-Z]{1,32}', method):
            raise ValueError
        if previous is not None and not 0 <= ms - previous <= 1800000:
            raise ValueError
        previous = ms
        path = re.split('[?#]', event['escaped_path'], maxsplit=1)[0] or '/'
        if not path.startswith('/') or len(path) > 4096 or not path.isprintable() or ' ' in path:
            raise ValueError
        digest = hmac.new(key, path.encode('ascii'), hashlib.sha256).hexdigest()[:32]
        rows.append(dict(millis=ms, method=method, path_key=digest))
    if batch['end_ms'] - previous > 1800000:
        raise ValueError
    return dict(batch, requests=rows, kind='browser-agent-v2')


def main():
    """Read one session from a trusted process and write one bounded record to standard output."""
    try:
        raw = sys.stdin.buffer.read(1048577)
        if len(raw) > 1048576:
            raise ValueError
        data = encode(json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields))
        line = json.dumps(data, separators=(',', ':'))
        if len(line) > 65535:
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise SystemExit('Check the fields in the completed session.') from None
    print(line)


if __name__ == '__main__':
    main()
