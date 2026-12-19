#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$BASE/scripts/common.sh"
require_root; lock_deployment; require_install; check_config
if awk '/^\[detection\.inference\]$/ {inSection=1;next} /^\[/ {inSection=0} inSection && /^mode[[:space:]]*=[[:space:]]*"learn"/ {ok=1} inSection && /^enabled[[:space:]]*=[[:space:]]*false/ {off=1} END {exit !(ok && !off)}' "$CONF"; then
 printf 'WARNING! Stopping Horatius pauses local learning. Samples and saved profiles are retained. No new traffic will be collected.\n' >&2
fi
stop_units
remove_table
tmp=$(mktemp /etc/en-horatius/.observe.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
awk '/^profile[[:space:]]*=/ {print "profile = \"observe\""; matchCount++; next} {print} END {if(matchCount!=1) exit 1}' "$CONF" > "$tmp"
"$CTL" -config "$tmp" config validate
chown root:en-horatius "$tmp"; chmod 640 "$tmp"; mv -T "$tmp" "$CONF"
printf 'Horatius is stopped. Its firewall table has been removed. Your other firewall tables are unchanged.\n'
