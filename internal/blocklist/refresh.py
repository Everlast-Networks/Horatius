"""Replace the country entries from a locally reviewed ipverse checkout."""
from pathlib import Path
import argparse
import ipaddress
import json
import re

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('revision', help='Reviewed ipverse/country-ip-blocks commit')
    args = parser.parse_args()
    if not re.fullmatch('[0-9a-f]{40}', args.revision):
        parser.error('Supply a full revision.')
    path = Path(__file__).with_name('blocklist_countries.json')
    data = json.loads(path.read_text())
    countries = {}
    for code in ['CN', 'RU', 'IR']:
        source = args.checkout / 'country' / code.lower() / 'aggregated.json'
        content = json.loads(source.read_text())
        if content['countryCode'] != code or content['exportMode'] != 'aggregated':
            raise ValueError(source)
        countries[code] = []
        for version in (4, 6):
            values = content['prefixes'][f'ipv{version}']
            if not values:
                raise ValueError(source)
            for value in values:
                prefix = ipaddress.ip_network(value)
                if prefix.version != version or not prefix.is_global:
                    raise ValueError(value)
                countries[code].append(str(prefix))
            print(code, f'IPv{version}', len(values))
    data['country_revision'] = args.revision
    data['countries'] = countries
    output = path.with_suffix('.tmp')
    with output.open('x') as target:
        json.dump(data, target, indent=2)
        target.write('\n')
    output.replace(path)

if __name__ == '__main__':
    main()
