#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$BASE/scripts/common.sh"
require_root; lock_deployment; require_install; check_config
offline=0; approval=''; protected=''; ack=0; enable=0; preview=0; wait_seconds=600; require_all=0; all_providers=0; inference_mode=''; policy=''; expected=''; resume=0
if [[ $# == 1 && $1 == --resume ]]; then
 resume=1; enable=1; require_all=1; shift
fi
while (($#)); do
 case "$1" in
  --expected-config) (($#>=2)) || fail 'Missing settings digest'; expected=$2; shift 2;;
  --setup-policy) (($#>=2)) || fail 'Missing traffic rules'; policy=$2; shift 2;;
  --approvals) (($#>=2)) || fail 'Missing approvals file'; approval=$2; shift 2;;
  --protected) (($#>=2)) || fail 'Missing management CIDRs'; protected=$2; shift 2;;
  --ack-existing) ack=1; shift;;
  --enable-on-boot) enable=1; shift;;
  --offline) offline=1; shift;;
  --all-providers) all_providers=1; require_all=1; shift;;
  --require-all) require_all=1; shift;;
  --preview) preview=1; shift;;
  --inference-mode) (($#>=2)) || fail 'Missing inference mode'; case "$2" in default|learn|disable) inference_mode=$2;; *) fail 'Choose a supported inference mode.';; esac; shift 2;;
  --wait-seconds) (($#>=2)) || fail 'Missing wait duration'; wait_seconds=$2; shift 2;;
  *) fail 'Usage: activate.sh --approvals ROOT_REVIEWED_FILE --protected CIDR[,CIDR] --ack-existing [--enable-on-boot] [--preview] [--inference-mode default|learn|disable] [--offline] [--require-all] [--all-providers] [--wait-seconds 1..600]';;
 esac
done
[[ $wait_seconds =~ ^[1-9][0-9]{0,2}$ ]] && ((wait_seconds<=600)) || fail 'Invalid wait duration (1..600 seconds).'
tmp=$(mktemp /etc/en-horatius/.activate.XXXXXX)
trap 'rm -f -- "$tmp" "$tmp.inference" "$tmp.split"' EXIT
if [[ -n $expected ]]; then
 [[ $expected =~ ^[a-f0-9]{64}$ && $(sha256sum "$CONF" | cut -d ' ' -f1) == "$expected" ]] || fail 'Settings changed during setup. Review them again.'
fi
if ((offline && (all_providers || require_all))); then fail 'Offline activation cannot require provider feeds.'; fi
if ((resume)); then
 if providers_disabled "$CONF"; then offline=1; require_all=0; fi
 [[ -t 0 && -t 2 ]] || fail 'Resume needs an interactive terminal.'
 grep -Fxq 'profile = "observe"' "$CONF" || fail 'Resume requires a stopped or monitoring profile.'
 grep -Fxq 'approve_existing_policy = true' "$CONF" || fail 'Use setup to review the existing firewall policy.'
 grep -Eq '^trust_database = "/etc/en-horatius/en-horatius-trust\.[A-Za-z0-9]+\.db"$' "$CONF" || fail 'Run setup to approve provider ranges first.'
 if ((!offline)); then awk '/^\[ai\]$/ {inSection=1;next} /^\[/ {inSection=0} inSection && /^enabled = true$/ {ok=1} END {exit !ok}' "$CONF" || fail 'Provider updates are off.'; fi
 if systemctl is-active --quiet en-horatiusd.service; then fail 'Protection is already running.'; fi
 tables=$(nft list tables) || fail 'Cannot inspect the firewall.'
 if grep -Fxq 'table inet en_horatius' <<<"$tables"; then fail 'Review the existing Horatius firewall table before resuming.'; fi
 sed 's/^profile = "observe"$/profile = "default"/' "$CONF" > "$tmp"
else
 [[ -n $approval && -n $protected ]] || fail 'Explicit approvals and management CIDRs required.'
 [[ $ack == 1 ]] || fail 'Review existing firewall policy and acknowledge with --ack-existing.'
 [[ -f $approval && ! -L $approval && $(stat -c '%u:%a' "$approval") == 0:600 ]] || fail 'Approval file must be root-owned mode 0600 (copy, then review as root).'
 [[ $(stat -c %s "$approval") -le 500000 ]] || fail 'Approval file too large.'
 [[ $(wc -l < "$approval") == 1 ]] || fail 'Expected exactly one approved_ranges assignment.'
 IFS= read -r line < "$approval"
 [[ $line =~ ^approved_ranges\ =\ \[.*\]$ ]] || fail 'Invalid approvals format.'
 if ((offline)) && [[ $line != 'approved_ranges = []' ]]; then fail 'Offline mode cannot include provider approvals.'; fi
 protected=$("$CTL" management-normalise "$protected") || fail 'Invalid management addresses.'
 protected_line='protected = ["'${protected//,/\",\"}'"]'
 HOR_APPROVAL_FILE=$approval HOR_PROTECTED=$protected_line awk '
  BEGIN { if ((getline approvals < ENVIRON["HOR_APPROVAL_FILE"]) != 1) exit 1; close(ENVIRON["HOR_APPROVAL_FILE"]) }
  /^profile[[:space:]]*=/ { print "profile = \"default\""; profileCount++; next }
  /^(approved_ranges|trust_database)[[:space:]]*=/ { print approvals; approvalCount++; next }
  /^protected[[:space:]]*=/ { print ENVIRON["HOR_PROTECTED"]; protectedCount++; next }
  /^approve_existing_policy[[:space:]]*=/ { print "approve_existing_policy = true"; policyCount++; next }
  /^\[ai\]$/ { ai=1; print; next }
  /^\[/ { ai=0 }
  ai && /^enabled[[:space:]]*=/ { print "enabled = true"; enabledCount++; next }
  { print }
  END { if(profileCount!=1 || approvalCount!=1 || protectedCount!=1 || policyCount!=1 || enabledCount!=1) exit 1 }
 ' "$CONF" > "$tmp"
 if ((offline)); then
  offline_config "$tmp" "$tmp.inference"
  mv -T "$tmp.inference" "$tmp"
 fi
 if [[ -n $policy ]]; then
  "$CTL" -config "$tmp" setup-render "$inference_mode" "$policy" > "$tmp.inference"
  mv -T "$tmp.inference" "$tmp"
 elif [[ -n $inference_mode ]]; then
  rewrite_inferrence "$tmp" "$inference_mode" "$tmp.inference"
  mv -T "$tmp.inference" "$tmp"
 fi
fi
"$CTL" -config "$tmp" config validate
"$CTL" -config "$tmp" policy-summary
if ((all_providers)); then
 "$CTL" -config "$tmp" approval-check --all-native-check
else
 "$CTL" -config "$tmp" approval-check --native-check
fi
if ((preview)); then printf 'Preview complete. No configuration or firewall changes.\n'; exit 0; fi
if ((resume)); then
 printf 'Resume the saved approvals and temporary restrictions that are still current. Keep console access available.\n'
 read -r -p 'Type RESUME to restore protection and start it at boot: ' consent </dev/tty
 [[ $consent == RESUME ]] || fail 'Resume cancelled. The saved configuration is unchanged.'
else
 trust=$(mktemp /etc/en-horatius/en-horatius-trust.XXXXXX.db)
 rm -- "$trust"
 "$CTL" -config "$tmp" trust-export "$trust"
 chown root:en-horatius "$trust"; chmod 640 "$trust"
 TRUST_PATH=$trust awk '/^approved_ranges[[:space:]]*=/ {print "trust_database = \"" ENVIRON["TRUST_PATH"] "\""; next} {print}' "$tmp" > "$tmp.split"
 mv -T "$tmp.split" "$tmp"
 "$CTL" -config "$tmp" config validate
fi
chown root:en-horatius "$tmp"; chmod 640 "$tmp"
runuser -u en-horatius -- "$CTL" -config "$tmp" config validate
stop_units
remove_table
backup=$(mktemp /etc/en-horatius/pre-live.XXXXXX)
cp -- "$CONF" "$backup"; chmod 600 "$backup"
mv -T "$tmp" "$CONF"
rollback() {
 trap '' INT TERM HUP
 stop_units
 remove_table
 install -o root -g en-horatius -m640 "$backup" "$CONF"
 fail 'The protection check failed. Your previous configuration was restored and Horatius was stopped. Check the service log before trying again.'
}
trap rollback INT TERM HUP
if ! systemctl start en-horatius-helper.socket || ! systemctl start en-horatiusd.service; then rollback; fi
printf 'Horatius is checking the installed firewall rules. (This may take up to %s seconds, but generally installs much quicker)\n' "$wait_seconds"
deadline=$((SECONDS+wait_seconds)); ready=0
while ((SECONDS<deadline)); do
 if ! systemctl is-active --quiet en-horatiusd.service; then rollback; fi
 count=$(runuser -u en-horatius -- "$CTL" -config "$CONF" status | awk '$1=="firewall_policy_prefixes" && NF==2 {print $2}') || count=''
 if [[ $count =~ ^[1-9][0-9]*$ || ( $offline == 1 && $count == 0 ) ]]; then
  if ((require_all)) && ! runuser -u en-horatius -- "$CTL" -config "$CONF" approval-ready >/dev/null 2>&1; then sleep 2; continue; fi
  if runuser -u en-horatius -- "$CTL" -config "$CONF" config-applied && "$CTL" firewall-verify; then ready=1; break; fi
 fi
 sleep 2
done
((ready)) || rollback
if ((enable)); then systemctl enable en-horatius-helper.socket en-horatiusd.service || rollback; fi
trap - INT TERM HUP
printf 'Protection is active. Horatius submitted %s permanent inbound prefixes and verified the firewall structure and permanent address sets when applied.\n' "$count"
printf 'Backup: %s\n' "$backup"
printf 'To stop protection: sudo %s/scripts/deactivate.sh\n' "$BASE"
