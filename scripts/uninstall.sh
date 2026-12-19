#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$BASE/scripts/common.sh"
require_root; lock_deployment; require_install
purge=0
case $# in 0) ;; 1) [[ $1 == --purge ]] || fail 'Usage: uninstall.sh [--purge]'; purge=1;; *) fail 'Usage: uninstall.sh [--purge]';; esac
[[ ! -L /etc/en-horatius && ! -L /usr/local/libexec/en-horatius-admin && ! -L /usr/local/libexec/en-horatius-admin/scripts ]] || fail 'Unsafe administration path.'
stop_units
remove_table
if ((!purge)); then
 if [[ -f $CONF && ! -L $CONF ]]; then
  tmp=$(mktemp /etc/en-horatius/.uninstall.XXXXXX)
  trap 'rm -f -- "$tmp"' EXIT
  awk '/^profile[[:space:]]*=/ {print "profile = \"observe\""; matchCount++; next} {print} END {if(matchCount!=1) exit 1}' "$CONF" > "$tmp"
  chown root:en-horatius "$tmp"; chmod 640 "$tmp"; mv -T "$tmp" "$CONF"
 fi
fi
for serviceUnit in "${UNITS[@]}"; do rm -f -- "/etc/systemd/system/$serviceUnit"; done
systemctl daemon-reload
rm -f -- /usr/local/sbin/en-horatiusd /usr/local/bin/en-horatiusctl /usr/local/bin/en-horatius-tui /usr/local/libexec/en-horatius-helper /usr/lib/sysusers.d/en-horatius.conf
for serviceUnit in "${UNITS[@]}"; do
 [[ ! -e /etc/systemd/system/$serviceUnit ]] || fail "Unit remains installed: $serviceUnit"
done

if ((purge)); then
 for purgePath in /etc/en-horatius /var/lib/en-horatius /var/log/en-horatius /var/lib/en-horatius-firewall; do
  [[ ! -L $purgePath ]] || fail "Refusing to purge symlink: $purgePath"
  rm -rf --one-file-system -- "$purgePath"
 done
else
 rm -f -- "$MARK"
 printf 'Your configuration, data, archived logs and firewall backup have been kept.\n'
fi
[[ ! -e $MARK && ! -L $MARK ]] || fail 'Installation marker remains. Removal is incomplete.'
for script in common activate deactivate setup uninstall; do rm -f -- "/usr/local/libexec/en-horatius-admin/scripts/$script.sh"; done
rmdir /usr/local/libexec/en-horatius-admin/scripts /usr/local/libexec/en-horatius-admin 2>/dev/null || { [[ ! -e /usr/local/libexec/en-horatius-admin ]] || fail "Unexpected administration files remain. Review /usr/local/libexec/en-horatius-admin."; }
printf 'Horatius has been removed. Your other firewall tables are unchanged. The Horatius service account has been kept to protect retained files.\n'
