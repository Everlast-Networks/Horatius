# Horatius | Maintaining IP block lists

## IP Storage location

There are two JSON files under [internal/blocklist](../internal/blocklist/). Start with the file that relates to your change.

| File | When to change it |
| --- | --- |
| [blocklist_countries.json](../internal/blocklist/blocklist_countries.json) | You're updating the IPv4 and IPv6 ranges allocated to China, Russia and Iran. |
| [blocklist_selective.json](../internal/blocklist/blocklist_selective.json) | You're adding, amending or withdrawing addresses associated with a group or advisory. |

Both files use version `1`. The version identifies the JSON format. Leave it at `1` when updating the IPs.

Then, [list.go](../internal/blocklist/list.go) embeds both files at compile time. Changes take effect once you've rebuilt, installed and activated the updated software.

## 1. Add a group or advisory

Open `blocklist_selective.json`. The following is an abbreviated example copy of the a malicious actor entry:

```json
{
  "version": 1,
  "groups": [
    {
      "shortname": "ARTEX",
      "enabled": true,
      "sources": [
        {
          "publisher": "FBI",
          "reference": "https://www.ic3.gov/CSA/2026/261113.pdf"
        },
        {
          "publisher": "Sophos",
          "reference": "https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign"
        }
      ],
      "ips": ["91.92.240.238"]
    }
  ]
}
```

To add another group, append a new object inside `groups`. Separate the two objects with a comma, and keep a single top-level `version` and `groups` entry.

| Field | What to enter |
| --- | --- |
| `shortname` | A unique name for the group, campaign or advisory. Horatius ignores capitalisation and surrounding spaces when checking for duplicates. |
| `enabled` | Use `true` to include the group or `false` to retain its record without applying it. Omitting this field enables the group. Set it explicitly. |
| `sources` | One or more evidence records. Each record needs a publisher, and a reference. |
| `publisher` | The organisation that published the information, e.g. ASD, FBI or NSA. |
| `reference` | A link to the original advisory, document number or identifiable publication. |
| `ips` | Between 1 and 4,096 individual IP addresses or CIDR ranges per group. |

**How do we associate an IP with its evidence?**

Sources apply to the entire group. There is no automatic link between the first address and the first source. If two advisories cover different sets of IPs and you need to retain that distinction, give each advisory its own record and unique short name. An address may appear in both records.

Check the publication date, and the role attributed to each address. A report may also list affected customers, shared hosting services or research infrastructure. Include only the addresses you intend to block.

Disabled entries still have to pass validation. At least one group must remain enabled. To switch off both local lists on a particular server, choose **None** during setup.

## 2. Update the national ranges

The following extract shows one IPv4 and one IPv6 network for each country. The release file contains the complete set. Don't replace it with this example.

```json
{
  "version": 1,
  "country_source": "https://github.com/ipverse/country-ip-blocks",
  "country_revision": "ecdf04c3531e45c60526e4ce217dbd2c5f298071",
  "countries": {
    "CN": ["1.0.1.0/24", "2001:250::/30"],
    "RU": ["2.56.24.0/22", "2001:640::/32"],
    "IR": ["2.57.3.0/24", "2001:678:b0::/46"]
  }
}
```

`country_source` records where the ranges came from. `country_revision` records the full 40-character Git commit used for the release. The [current source revision](https://github.com/ipverse/country-ip-blocks/tree/ecdf04c3531e45c60526e4ce217dbd2c5f298071) is recorded in the JSON.

We currently require exactly `CN` (China), `RU` (Russia) and `IR` (Iran). Each country must have both address families and no more than 50,000 entries in total. Adding a fourth country requires changes to the parser, refresh script, setup wording and tests.

### Refresh from a reviewed local copy

From the Horatius repository, check the adjacent `country-ip-blocks` checkout. Confirm the revision is the one you've reviewed and that the working tree is clean. The refresh script reads local files and records the revision you supply.

```bash
git -C ../country-ip-blocks status --short
git -C ../country-ip-blocks rev-parse HEAD
```

Once confirmed, run the following.

```bash
python3 internal/blocklist/refresh.py ../country-ip-blocks "$(git -C ../country-ip-blocks rev-parse HEAD)"
git diff -- internal/blocklist/blocklist_countries.json
```

Review additions and withdrawals. The refresh script only updates the country file. End users don't need a copy of the upstream repository.

## 3. Check your IPs

| Entry | IPv4 | IPv6 |
| --- | --- | --- |
| National range | /10 to /32 | /18 to /128 |
| Selective range | /24 to /32 | /48 to /128 |
| Individual IP in `ips` | Converted to /32 | Converted to /128 |

Use the network address when specifying a CIDR. For example, if an advisory identifies a single host, enter that IP on its own. Don't expand it to the surrounding /24.

The parser rejects unknown fields, invalid networks, private addresses, IPv4-mapped IPv6 addresses and ranges overlapping its reserved list. IPv6 entries must fall within `2000::/3`. Refer to `validate()` in [list.go](../internal/blocklist/list.go) for the complete checks.

**What if two ranges overlap?** Horatius chooses the applicable records first, then removes duplicates and any smaller networks already covered. If one group lists a /24 and another lists a /32 inside it, the /24 covers both. Disable the first group and the /32 remains, provided the second group is enabled. Neither source record is deleted.

## 4. Test and release

Run these checks from the repository root as an ordinary user.

```bash
go test ./internal/blocklist ./internal/config ./internal/firewall ./internal/helper
make clean
make beta-check
./bin/en-horatiusctl version
bash scripts/native-test.sh
```

The build uses standard Go modules. Go may download missing dependencies. These downloads are separate from the IP lists. The last command uses sudo for isolated nftables tests on Linux.

Both JSON files contribute to the blocklist fingerprint, including changes to references and formatting. Review the Git diff and distribute the binaries from the same build. Follow the [Debian guide](RELEASE-beta1.md) to upgrade, reactivate and [verify the installed policy](blocklists.md).

There is no automatic expiry. If an address changes hands, remove it from the applicable records and check whether another group or national range still covers it.
