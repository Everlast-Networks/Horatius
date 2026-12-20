# Horatius | About IP blocking

## How does it work?

If you run a webserver in Australia, you may have no reason to accept incoming connections from China, Russia or Iran. You may, however, have staff travelling through those countries who still need access to your server.

Horatius lets you block the IP ranges allocated to those countries, and nominate trusted management addresses (hotels, offices, or facilities). You can also block individual IPs and smaller networks associated with a particular attacker, group, or hostile network.

We include both lists standalone in our Horatius releases. Your server doesn't need to contact a geolocation website, or subscribe to an intelligence service to use them.

## 1. Choose what to block

Following the [Debian installation guide](RELEASE-beta1.md), run `sudo en-horatiusctl setup` to use the AI provider feeds as well as the local lists. If you only want to use local rules, run `sudo en-horatiusctl setup --offline`. This will however switch off provider updates and provider-based outbound restrictions.

When you select active protection, the **Extended inbound blocklist** screen gives you three options.

| Option | What Horatius blocks | Configuration value |
| --- | --- | --- |
| **1. Selected groups + CN, RU, IR** (recommended) | All enabled groups, plus the IPv4 and IPv6 ranges allocated to China, Russia and Iran | `blocklist_countries` |
| **2. Selected groups only** | IPs and networks listed against enabled groups, including attack groups, in this release | `blocklist` |
| **3. None** | No additional addresses from either local list | `none` |

For example, if you have customers or users in listed nations, and still want to block the individual IPs listed against hostile groups, select **2**. An IP listed against attack groups will still be blocked even if it falls within a geographic IP range.

**None** leaves your other firewall settings in place. Setting it to **Monitor only** applies no Horatius firewall restrictions on nations or attack groups [not recommended].

Setup saves your selection in `/etc/en-horatius/en-horatius.conf`. If you're checking an existing installation, look under `[firewall]`.

```toml
[firewall]
extended_blocklist = "blocklist_countries"
```

The first option is preselected on a new setup. If an older configuration has no entry for `extended_blocklist`, the additional lists remain inactive until you select a policy.


## 2. What happens when Horatius updates?

**AI provider updates.** When Horatius rebuilds the firewall with updated provider addresses, it includes your selected local ranges again. Provider addresses are held in `ai4` and `ai6`. The additional addresses are held separately in `extended4` and `extended6`.

**Software updates.** We can ship revised country ranges and group entries with a new release. The upgrade script stops protection, removes the Horatius table and puts the saved configuration into observation mode. Allow for this interruption. Follow the [upgrade instructions](RELEASE-beta1.md) and check your saved policy before resuming protection.

If you previously approved protection and want to retain those settings, run `sudo en-horatiusctl resume`. Enter `RESUME` to restore protection and start it at boot. Run setup instead if you're changing your selection or need to approve the policy again.

As an example, older `artex` and `artex_countries` settings remain specific to it. Run setup and select **1** or **2** if you want future groups included as well.

## 3. Verify the firewall

After activation, run the following commands.

```bash
sudo en-horatiusctl policy-summary
sudo en-horatiusctl firewall-verify
sudo nft list set inet en_horatius extended4
sudo nft list set inet en_horatius extended6
```

The first command shows your configured selection and prefix count. The second checks the active rules and management exceptions. The last two display the IPv4 and IPv6 sets. nftables may combine neighbouring ranges, so the number of displayed entries can differ from the summary.

To check a specific address from this release, use its full host prefix.

```bash
sudo en-horatiusctl firewall-contains 91.92.240.238/32
```

This checks coverage across the provider and additional sets. It doesn't establish which group listed the address or test a live connection.

## Limitations

Country allocations are an indication of where an IP range is registered. They can't establish who is using it. An AI service operating from Australia, the United States or Europe can still reach you unless another rule covers its address. A listed IP may also change hands.

For your own site-specific rules, use a separate nftables table. Horatius replaces its managed table when it reapplies a policy.

Developers can refer to [Maintaining the IP lists](blocklist-json.md) for the JSON format, evidence records, and release checks.
