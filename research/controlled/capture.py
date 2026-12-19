#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import threading
import time
import urllib.request


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        """Serve the requested test resource and record the fields that the local experiment needs."""
        path = self.path.split('?', 1)[0]
        if path == '/style.css':
            body, kind, status = b'body{font-family:sans-serif}', 'text/css', 200
        elif path == '/' or path in {f'/page/{page_number}' for page_number in range(1, 13)}:
            links = ''.join(f'<li><a href="/page/{page_number}">Page {page_number}</a></li>' for page_number in range(1, 13))
            body = ('<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/style.css"><title>Horatius lab</title><h1>Horatius research lab</h1><p>Read the documents and compare their page numbers.</p><ul>' + links + '</ul>').encode()
            kind, status = 'text/html', 200
        else:
            body, kind, status = b'Not found', 'text/plain', 404
        record = {'ip': '192.0.2.1', 'time': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'method': 'GET', 'path': path if path.startswith('/') and len(path) <= 512 else '/other',
                  'status': status, 'user_agent': self.headers.get('User-Agent', '')[:1024],
                  'accept': self.headers.get('Accept', '')[:256], 'accept_encoding': self.headers.get('Accept-Encoding', '')[:256],
                  'accept_language': self.headers.get('Accept-Language', '')[:128], 'sec_ch_ua': self.headers.get('Sec-CH-UA', '')[:256],
                  'sec_fetch_mode': self.headers.get('Sec-Fetch-Mode', '')[:32], 'sec_fetch_dest': self.headers.get('Sec-Fetch-Dest', '')[:32],
                  'content_type': kind, 'protocol': self.request_version}
        with self.server.capture_lock:
            if len(self.server.records) < 129:
                self.server.records.append('HORATIUS/3 ' + json.dumps(record, separators=(',', ':')))
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        """Suppress the standard access message so that the test retains only the selected measurements."""
        pass


def run_session(root, name, family, split, label, auto=False, seed=0):
    """Start a local test server and collect the observations for one controlled session."""
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.records, server.capture_lock = [], threading.Lock()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{server.server_port}'
    try:
        if auto:
            rng = random.Random(seed)
            paths = ['/'] + [f'/page/{page_number}' for page_number in range(1, 13)]
            rng.shuffle(paths)
            for path in paths:
                if family == 'urllib':
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url + path, timeout=5) as response:
                        response.read()
                elif family == 'http-client':
                    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
                    connection.request('GET', path)
                    connection.getresponse().read()
                    connection.close()
                elif family == 'curl':
                    subprocess.run(['curl', '-q', '--noproxy', '*', '--max-time', '5', '-fsS', url + path], stdout=subprocess.DEVNULL, check=True)
                elif family == 'wget':
                    subprocess.run(['wget', '--no-config', '--no-proxy', '-q', '-T', '5', '-O', os.devnull, url + path], check=True)
                time.sleep(0.015 + rng.random() * 0.015)
        else:
            print(f'Open {url} on this workstation. Use only the independently labelled client. Collect 10 to 128 requests within 15 minutes.', flush=True)
            input('Press Enter to finish this session: ')
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
    if not 10 <= len(server.records) <= 128:
        raise ValueError(f'{name}: expected 10 to 128 requests, got {len(server.records)}')
    data = ('\n'.join(server.records) + '\n').encode()
    filename = name + '.log'
    with (root / filename).open('xb') as out:
        out.write(data)
    return dict(id=name, group=family, split=split, label=label, file=filename, sha256=hashlib.sha256(data).hexdigest())


def main():
    """Prepare the controlled sessions and write their records to the selected directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--generate-bots', action='store_true')
    parser.add_argument('--label', choices=['human', 'conventional_bot', 'ai_agent'])
    parser.add_argument('--group')
    parser.add_argument('--split', choices=['train', 'test'])
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700, exist_ok=False)
    if args.generate_bots:
        if not shutil.which('curl') or not shutil.which('wget'):
            raise SystemExit('Install curl and wget on the research workstation.')
        sessions = []
        for family, split, count in [('urllib', 'train', 5), ('curl', 'train', 5), ('http-client', 'test', 3), ('wget', 'test', 2)]:
            for trial_index in range(count):
                sessions.append(run_session(args.output, f'{family}-{trial_index+1}', family, split, 'conventional_bot', True, trial_index))
    else:
        if not all([args.label, args.group, args.split]):
            parser.error('Specify an independently established label, group and split.')
        sessions = [run_session(args.output, 'trial-1', args.group, args.split, args.label)]
    manifest = dict(schema=1, source='local-controlled-experiments', paper='independently-labelled HTTP experiments',
                    revision=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    permission_evidence='Own controlled experiment; operator confirms authorisation and labels.', sessions=sessions)
    (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(f'Captured {len(sessions)} independently labelled session(s). No classifier has been fitted.')


if __name__ == '__main__':
    main()
