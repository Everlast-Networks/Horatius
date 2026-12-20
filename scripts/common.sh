#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
CONF=/etc/en-horatius/en-horatius.conf
CTL=/usr/local/bin/en-horatiusctl
MARK=/etc/en-horatius/installed-by-horatius
UNITS=(en-horatiusd.service en-horatius-lab.service en-horatius-helper.socket en-horatius-helper.service)
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
require_root() {
 [[ $EUID == 0 ]] || fail 'Run this script with sudo.'
 [[ $(ps -p 1 -o comm=) == systemd ]] || fail 'Horatius requires a system that uses systemd to manage services.'
 command -v nft >/dev/null || fail 'Install nftables first.'
 command -v systemctl >/dev/null || fail 'systemctl unavailable.'
}
lock_deployment() {
 exec 9>/run/lock/en-horatius-deployment.lock
 flock -n 9 || fail 'Another Horatius deployment operation is running.'
}
require_install() {
 [[ -f $MARK && ! -L $MARK && $(stat -c '%u:%a' "$MARK") == 0:600 ]] || fail 'Horatius could not find a recognised installation.'
}
stop_units() {
 local serviceUnit
 for serviceUnit in "${UNITS[@]}"; do
  if [[ -e /etc/systemd/system/$serviceUnit ]]; then
   systemctl stop "$serviceUnit"
   if [[ $serviceUnit != en-horatius-helper.service ]]; then systemctl disable "$serviceUnit"; fi
  fi
 done
 for serviceUnit in "${UNITS[@]}"; do
  if systemctl is-active --quiet "$serviceUnit"; then fail "Unit still active: $serviceUnit"; fi
 done
}
remove_table() {
 local tables
 tables=$(nft list tables) || fail 'Cannot inspect the firewall. Removal was refused.'
 if grep -Fxq 'table inet en_horatius' <<<"$tables"; then
  [[ -x $CTL ]] || fail 'Owned-table removal requires the installed CLI. Investigate manually.'
  "$CTL" emergency-remove --confirm
 fi
 tables=$(nft list tables) || fail 'Cannot verify firewall removal.'
 if grep -Fxq 'table inet en_horatius' <<<"$tables"; then fail 'The Horatius table remains. The operation was stopped.'; fi
}
check_config_metadata() {
 [[ -f $CONF && ! -L $CONF ]] || fail "Configuration must be a regular file, not a symbolic link: $CONF"
 local attributes
 attributes=$(stat -c '%u:%a:%G' "$CONF") || fail "Cannot read configuration attributes: $CONF"
 [[ $attributes == 0:640:en-horatius ]] || fail "Configuration must belong to root:en-horatius with mode 0640. Found UID:mode:group $attributes. Review the file before correcting its ownership and permissions."
}
check_service_paths() {
 grep -Fxq 'state_directory = "/var/lib/en-horatius"' "$CONF" || fail 'Unexpected state directory.'
 grep -Fxq 'log_directory = "/var/log/en-horatius"' "$CONF" || fail 'Unexpected log directory.'
}
check_config() {
 check_config_metadata
 check_service_paths
 "$CTL" -config "$CONF" config validate
}

rewrite_inferrence() {
 local source=$1 mode=$2 destination=$3 enabled=true
 case "$mode" in default|learn) ;; disable) enabled=false;; *) fail 'Choose a supported inference mode.';; esac
 awk -v mode="$mode" -v enabled="$enabled" '
 /^\[detection\.inference\]$/ {inSection=1; print; print "mode = \"" mode "\""; print "enabled = " enabled; matchCount++; next}
 /^\[/ {inSection=0}
 inSection && /^[[:space:]]*(mode|enabled)[[:space:]]*=/ {next}
 {print} END {if(matchCount!=1)exit 1}' "$source" > "$destination"
}

wait_for_config() {
 local iteration
 for ((iteration=0;iteration<40;iteration++)); do
  if runuser -u en-horatius -- "$CTL" -config "$CONF" config-applied 2>/dev/null; then return 0; fi
  sleep .5
 done
 return 1
}

# Read the installed profile without contacting a provider.
providers_disabled() {
 awk '/^[[:space:]]*\[ai\][[:space:]]*$/ {ai=1; next}
      /^[[:space:]]*\[/ {ai=0}
      ai && /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*(false|False|FALSE|0|f|F)[[:space:]]*$/ {off=1}
      END {exit !off}' "$1"
}

offline_config() {
 awk '/^[[:space:]]*\[/ {ai=($1=="[ai]"); fw=($1=="[firewall]")}
      ai && /^[[:space:]]*enabled[[:space:]]*=/ {print "enabled = false"; found++; next}
      fw && /^[[:space:]]*outbound_policy[[:space:]]*=/ {print "outbound_policy = \"off\""; next}
      {print}
      END {if (found!=1) exit 1}' "$1" > "$2" || fail 'Cannot prepare the offline configuration.'
}
