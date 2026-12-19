![Horatius Banner Image](resources/images/banner.png)

# Horatius
Automated server infrastructure and firewall security against AI threats.

## Executive Summary
Horatius is an experimental Linux firewall software by Everlast Networks. It routinely checks AI provider networks and IP addresses, applies address rules for these IPs through nftables, and then monitors local logs for abuse correlating with bots, scripts, and AI scraping.

**This is a public beta and pre-release for evaluation.** Use this in a sandbox environment only. No warranty or guarantee is provided or implied, however, commercial support is available on request.

## Quick-start
Start by reviewing the [Debian guide](docs/RELEASE-beta1.md) for requirements, build steps, and software installation.

Once completed, run the installer:

1. Start by selecting how Horatius will protect your server. Select **Block incoming AI traffic** to add all live AI providers to the firewall, or **Monitor only** to log AI engagement. 
2) Choose how we handle outgoing traffic, including web and APIs. This will restrict outbound connections and adds further protection to jump servers, API servers, routers, and gateways. Choose **off** to disable this, **http & https (recommended)** to block ports 80 and 443, or **https only** if your server only runs on TLS. If your server runs other ports, such as 500/4500 for a VPN server, select option 4 **Custom Ports**
3) Enter a trusted management IP or network range/s, seperated by a comma. This step ensures a trusted management IP, machine, internet network, upstream router/proxy/cdn, or device doesn't get mistakenly blocked. Examples: `192.168.0.1/24, 10.0.0.24`
4) Review the providers (Anthropic, OpenAI, etc.) and their IP ranges. If this list is empty, we could not retrieve any providers. Strike 'y' to approve.
5) Select how we review logs. Horatius reviews installed webserver logs automatically for 404s and scraping attempts. Select **1** (default) to install recommended limits, **2** to enter your own limits on the next screen, or **3** to disable this altogether.
6) Review log and firewall settings - if your server is behind a proxy, router, or CDN, set **HTTP source** to **Observe** so we don't accidentally block the upstream server. If your server responds directly to the internet, select **direct**. Choose how identity checks are performed, http claims, and how we respond to SSH and SFTP probes.
7) Optionally, Horatius has a Machine Learning element embedded. **This system is for evaluation only at this time, and may falsely tag and block real human traffic.** Select how you would like to proceed - Option 1 (recommended) disables it entirely, Option 2 presents you a few evaluation pretrained inferrence models [todo: repo link], and Option 3 enables training off your logs to get a baseline of nominal traffic and trains an inferrence model based on your real 'normal' data.

Then enter `APPLY` to install rules, and bring Horatius online. You can review its operations and settings with `sudo -u en-horatius en-horatiusctl tui`.

# Advanced
## Validate a source release

Run `make beta-check` as an ordinary user (non sudo) with build dependencies installed. It runs local checks without activating any firewall. Use `./scripts/native-test.sh` for the separate isolated packet tests. See the [beta notes](docs/RELEASE-beta1.md) for current coverage and limitations.

## Verify commands

```bash
en-horatiusctl version
sudo en-horatiusctl firewall-verify
sudo -u en-horatius en-horatiusctl approval-ready
sudo -u en-horatius en-horatiusctl status
./scripts/verify-provider.sh openai.gptbot
```

Checklist:
- Run and check firewall checks after activation.
- Confirm that the HTTP, SSH and network readers are connected.
- Port monitoring requires firewall logs, and currently produces alerts only.

## Operational diagram
![Horatius Flowchart](resources/images/Horatius.drawio.png)


## Uninstall

Run `sudo en-horatiusctl uninstall` to remove the application and retain configuration, data and logs. Use `--purge` **only when you intend to delete all application directories**. See the [release checks and limitations](docs/RELEASE-beta1.md).

## Get Involved

Contributions come in a few forms:

- **Code & docs:** Report bugs, propose changes, or submit pull requests.
- **Sponsorships:** [Back the project on GitHub Sponsors](https://github.com/sponsors/Everlast-Networks) with a custom amount to support active maintenance and reliability.
- **Enterprise backing:** Reach out or contribute via GitHub Sponsors if your team relies on this project in production.

## Licence and credits

Everlast Networks publishes its original code under the [MIT licence](LICENSE). Prior Apache material retains [Apache 2.0 licence](LICENSE-Apache-2.0). Third-party components, models, and research data retain their own respective terms.