#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$BASE/scripts/common.sh"
require_root; lock_deployment; require_install; check_config
[[ -t 0 && -t 2 ]] || fail 'Interactive setup requires a terminal. Use activate.sh for unattended deployment.'
[[ -x /usr/local/bin/en-horatius-tui ]] || fail 'Install the Horatius terminal interface before running setup.'
[[ $(stat -c '%u' /usr/local/bin/en-horatius-tui) == 0 ]] || fail 'The installed TUI must belong to root.'
grep -Fxq 'profile = "observe"' "$CONF" || fail 'Deactivate the current policy before setup. Use deactivate.sh.'
offline=0
[[ $# == 0 || ( $# == 1 && $1 == --offline ) ]] || fail 'Usage: en-horatiusctl setup [--offline]'
if [[ ${1:-} == --offline ]] || providers_disabled "$CONF"; then offline=1; fi
original=$(sha256sum "$CONF" | cut -d ' ' -f1)
if systemctl is-active --quiet en-horatiusd.service; then fail 'Protection is active. Stop protection before changing setup.'; fi
tables=$(nft list tables) || fail 'Cannot inspect the firewall.'
if grep -Fxq 'table inet en_horatius' <<<"$tables"; then fail 'Horatius has existing firewall rules. Stop protection before changing setup.'; fi
if ((!offline)); then
 started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
 systemctl restart en-horatius-lab.service
 printf 'Horatius is retrieving AI provider addresses.\n'
 deadline=$((SECONDS+900)); ready=0
 while ((SECONDS<deadline)); do
  systemctl is-active --quiet en-horatius-lab.service || fail 'Horatius could not start monitoring. Check the service log.'
  status=$(runuser -u en-horatius -- "$CTL" -config "$CONF" status) || status=''
  last=$(awk '$1=="last_sync_attempt" {print $2}' <<<"$status")
  if [[ -n $last && ( $last > $started || $last == "$started" ) ]] && grep -q '^ai_sync  cycle complete:' <<<"$status"; then ready=1; break; fi
  sleep 2
 done
 ((ready)) || fail 'Horatius could not finish retrieving the addresses. No firewall rules were installed.'
fi
work=$(mktemp -d /run/horatius-setup.XXXXXX)
draft=$CONF
offline_tmp=''
inference_tmp=''
cleanup() {
 rm -rf -- "$work"
 if [[ -n $offline_tmp ]]; then rm -f -- "$offline_tmp"; fi
 if [[ -n $inference_tmp ]]; then rm -f -- "$inference_tmp"; fi
}
trap cleanup EXIT
selection=--all-providers
if ((offline)); then
 offline_tmp=$(mktemp /etc/en-horatius/.offline.XXXXXX)
 offline_config "$CONF" "$offline_tmp"
 chown root:en-horatius "$offline_tmp"; chmod 640 "$offline_tmp"
 draft=$offline_tmp
 selection=--offline
 printf 'Offline setup uses the bundled list and local logs. Provider updates will be disabled.\n'
fi
runuser -u en-horatius -- /usr/local/bin/en-horatius-tui --setup "$draft" > "$work/plan" </dev/tty || fail 'Setup was cancelled or failed. No new firewall rules were installed.'
[[ $(stat -c %s "$work/plan") -le 520000 ]] || fail 'The proposed configuration is too large. No firewall rules were changed.'
mapfile -t plan < "$work/plan"
[[ ${#plan[@]} -ge 3 ]] || fail 'Setup plan is incomplete.'
case "${plan[1]}" in
 default|learn|disable) ;;
 *) fail 'Choose a supported inference mode.' ;;
esac
inference_mode=${plan[1]}
policy=${plan[2]}
[[ -n $policy && ${#policy} -le 1024 ]] || fail 'Invalid traffic rules.'
[[ $(sha256sum "$CONF" | cut -d ' ' -f1) == "$original" ]] || fail 'Settings changed during setup.'
if [[ ${#plan[@]} == 3 && ${plan[0]} == observe ]]; then
 inference_tmp=$(mktemp /etc/en-horatius/.inference.XXXXXX)
 "$CTL" -config "$draft" setup-render "$inference_mode" "$policy" > "$inference_tmp"
 "$CTL" -config "$inference_tmp" config validate
 chown root:en-horatius "$inference_tmp"; chmod 640 "$inference_tmp"
 runuser -u en-horatius -- "$CTL" -config "$inference_tmp" config validate
 "$CTL" -config "$inference_tmp" policy-summary
 cp -p -- "$CONF" "$work/previous"
 mv -T "$inference_tmp" "$CONF"
 if ! systemctl restart en-horatius-lab.service || ! wait_for_config || ! systemctl enable en-horatius-lab.service; then
  install -o root -g en-horatius -m640 "$work/previous" "$CONF"
  systemctl restart en-horatius-lab.service || true
  fail 'Monitoring could not confirm the new settings. The previous configuration was restored.'
 fi
 printf 'Observation mode is active. No live firewall rules were installed. Inference: %s.\n' "$inference_mode"
 exit 0
fi
[[ ${#plan[@]} == 5 && ${plan[0]} == enforce ]] || fail 'Setup plan is incomplete or unsupported.'
protected=$("$CTL" management-normalise "${plan[3]}") || fail 'Check management addresses.'
printf '%s\n' "${plan[4]}" > "$work/approvals"
chmod 600 "$work/approvals"
exec 9>&-
"$BASE/scripts/activate.sh" --approvals "$work/approvals" --protected "$protected" --ack-existing "$selection" --inference-mode "$inference_mode" --setup-policy "$policy" --expected-config "$original" --preview
if ((!offline)); then
 printf '\nReview the exact provider approval file and the current firewall policy.\n'
 printf 'Approval file: %s\nManagement exceptions: %s\nInference mode: %s\n' "$work/approvals" "$protected" "$inference_mode"
 printf 'Approval SHA-256: '; sha256sum "$work/approvals"
 printf 'Exact provider ranges for review:\n'
 tr ',' '\n' < "$work/approvals"
fi
if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR:-} ]]; then
 printf '\033[1;30;107m  WARNING!  \033[0m\n'
else
 printf 'WARNING!\n'
fi
printf 'Listed hosts may be reassigned. AI attacks from other regions or through proxies can still reach you. Use a trusted VPN or jump server when travelling.\n'
printf 'The above addresses are about to be added to your firewall. Ensure you have another way to access this system before continuing. Your network connection may be interrupted, as Horatius may block connections your existing firewall rules allow.\n'
read -r -p 'Type APPLY to approve these addresses, enable protection and start Horatius automatically: ' consent </dev/tty
[[ $consent == APPLY ]] || fail 'Activation cancelled. No new firewall rules were installed.'
"$BASE/scripts/activate.sh" --approvals "$work/approvals" --protected "$protected" --ack-existing "$selection" --inference-mode "$inference_mode" --setup-policy "$policy" --expected-config "$original" --enable-on-boot
printf 'Setup is complete. Open Horatius with sudo -u en-horatius en-horatiusctl tui.\n'
