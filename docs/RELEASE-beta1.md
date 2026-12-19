# Install Horatius [Beta 1] on Debian 13

## 1. Install build tools:

```bash
sudo apt-get update
sudo apt-get install build-essential pkg-config libsqlite3-dev python3 ca-certificates curl \
    nftables iproute2 iputils-ping util-linux unzip sudo
```

Note that this software **requires** Go 1.27.5 or later. Follow Golang's setup guide here: https://go.dev/doc/install

## 2) Clean, compile, and test:

From the repo directory:
```bash
(
  set -e
  chmod +x ./scripts/*.sh
  chmod +x ./scripts/*.py
  make clean
  make beta-check
  ./bin/en-horatiusctl version
  ./scripts/native-test.sh
)
```

## 3) Install & generate a baseline config:
```bash
(
  set -e
  sudo ./scripts/install.sh --no-start
  sudo en-horatiusctl config validate
  sudo -u en-horatius en-horatiusctl config validate
  sudo en-horatiusctl policy-summary
)
```

This puts a configuration file under '/etc/en-horatius/en-horatius.conf'. Here, more advanced users may wish to modify it ahead of activation. Edit it using `sudoedit /etc/en-horatius/en-horatius.conf`

## 4) Run the guided setup:

For a new setup, run `sudo en-horatiusctl setup` and follow the installation wizard.

For an existing installation, run the upgrade command. Then save off the dir of the original config file that the installer prints.

```bash
sudo ./scripts/install.sh --upgrade --no-start
```

Validate the configs with:
```bash
(
  set -e
  sudo en-horatiusctl config validate
  sudo -u en-horatius en-horatiusctl config-applied
  sudo -u en-horatius en-horatiusctl status
)
```

**for general users, you may now return back to the main readme and follow the wizard setup guide.**

## 5. Select traffic rules

Use `sudoedit /etc/en-horatius/en-horatius.conf` before setup if you need a trusted Gen2 file or custom service settings. Edit the existing keys in their sections. Keep the other settings.

```toml
[firewall]
outbound_policy = "off"
outbound_tcp_ports = [80, 443, 8443]
outbound_udp_ports = [443]

[detection.inference]
model_version = "v1"
gen2_log = ""
```

```bash
sudo en-horatiusctl setup
```

## 6. Check the running service

```bash
sudo -u en-horatius en-horatiusctl config-applied
sudo -u en-horatius en-horatiusctl status |
  grep -E '^(heartbeat|http_health|ssh_health|network_health|detector_network_policy|ai_sync|last_sync_attempt|firewall|http_source|inference_model_version|inference_gen2_|inference_automation_model|inference_learning)'
sudo -u en-horatius en-horatiusctl tui
```

If you enabled protection, check the active policy. Run the last command here only if you selected outbound restrictions:

```bash
sudo systemctl status en-horatiusd.service en-horatius-helper.socket --no-pager
sudo en-horatiusctl firewall-verify
sudo -u en-horatius en-horatiusctl approval-ready
sudo nft list chain inet en_horatius output
```

Further verify if firewall protection is enabled:
```bash
sudo en-horatiusctl firewall-verify
sudo -u en-horatius en-horatiusctl approval-ready
sudo systemctl status en-horatiusd.service --no-pager
sudo nft list table inet en_horatius
```

Or if running in observation mode, run this and check `last_sync_attempt` and `ai_sync` again after the next scheduled IP address update:
```bash
sudo systemctl status en-horatius-lab.service --no-pager
```



## 7. Return to the previous settings

Run this to stop protection if a rule interrupts access:

```bash
sudo en-horatiusctl deactivate
```

This stops the service and removes the Horatius table from the firewall.

## 8. Remove and reinstall

Use `sudo en-horatiusctl uninstall` or `sudo ./scripts/uninstall.sh` from this repo directory.