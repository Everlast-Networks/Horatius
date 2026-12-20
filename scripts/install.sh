#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$BASE/scripts/common.sh"
require_root
lock_deployment
core=0; start=1; upgrade=0; restore_unit=; selection=
for arg in "$@"; do
 case "$arg" in
  --model=*) selection=${arg#*=}; [[ -n $selection ]] || fail 'Supply a model selection.' ;;
  --core-only) core=1 ;;
  --no-start) start=0 ;;
  --upgrade) upgrade=1 ;;
  *) fail 'Usage: install.sh [--core-only] [--no-start] [--upgrade] [--model=v1|v2|FILENAME]' ;;
 esac
done
for tool in en-horatiusd en-horatiusctl en-horatius-helper; do [[ -f $BASE/bin/$tool && -x $BASE/bin/$tool ]] || fail "Build missing: $tool (run make core as ordinary user)."; done
if (( !core )); then [[ -f $BASE/bin/en-horatius-tui && -x $BASE/bin/en-horatius-tui ]] || fail 'Build TUI first or pass --core-only.'; fi
[[ $("$BASE/bin/en-horatiusctl" version) == 'Horatius 0.1.0-beta.1' ]] || fail 'Unexpected binary version.'
printf '%s\n' 'Welcome to Horatius by Everlast Networks. This experimental open-source service is supplied under the MIT licence without warranty or guarantee. Separate licences apply to third-party material, and commercial support is available on request.'
[[ ! -L /etc/en-horatius && ! -L $MARK ]] || fail 'Unsafe installation marker path.'
if ((upgrade)); then
 require_install
else
 stale=0
 if [[ -e $MARK ]]; then
  require_install
  grep -Fxq 'Horatius scripted deployment v1' "$MARK" || fail 'Unknown installation marker.'
  stale=1
  for serviceUnit in "${UNITS[@]}"; do
   if systemctl is-active --quiet "$serviceUnit"; then fail 'Active Horatius installation. Use --upgrade or uninstall first.'; fi
  done
 fi
 [[ ! -e /usr/local/libexec/en-horatius-admin && ! -L /usr/local/libexec/en-horatius-admin ]] || fail 'Existing Horatius administration directory. Use --upgrade or finish uninstalling first.'
 for dst in /usr/local/sbin/en-horatiusd /usr/local/bin/en-horatiusctl /usr/local/bin/en-horatius-tui /usr/local/libexec/en-horatius-helper /usr/lib/sysusers.d/en-horatius.conf; do
  [[ ! -e $dst && ! -L $dst ]] || fail "Existing unmanaged path: $dst"
 done
 for serviceUnit in "${UNITS[@]}"; do [[ ! -e /etc/systemd/system/$serviceUnit && ! -L /etc/systemd/system/$serviceUnit ]] || fail "Existing unmanaged unit: $serviceUnit"; done
 tables=$(nft list tables) || fail 'Cannot inspect firewall.'
 if grep -Fxq 'table inet en_horatius' <<<"$tables"; then fail 'A firewall table named en_horatius already exists. Horatius will not replace a table it cannot identify as its own.'; fi
 if ((stale)); then
  printf 'Only a retained installation marker remains. No installed units, binaries or firewall table were found.\n'
 fi
fi
for dst in /etc/en-horatius /var/lib/en-horatius /var/log/en-horatius /var/lib/en-horatius-firewall; do
 [[ ! -L $dst && ( ! -e $dst || -d $dst ) ]] || fail "Unsafe directory: $dst"
done
admin=/usr/local/libexec/en-horatius-admin
for directory in "$admin" "$admin/scripts"; do
 [[ ! -L $directory ]] || fail 'Unsafe administration script path.'
 if [[ -e $directory ]]; then
  [[ -d $directory && $(stat -c '%u:%a' "$directory") == 0:755 ]] || fail 'Unexpected administration directory ownership or permissions.'
 fi
done
for script in common activate deactivate uninstall setup; do [[ ! -L $admin/scripts/$script.sh ]] || fail 'Unsafe administration script path.'; done
catalogue=/etc/en-horatius/models
[[ ! -L $catalogue && ( ! -e $catalogue || -d $catalogue ) ]] || fail 'Unsafe model directory.'
if [[ -d $catalogue ]]; then
 [[ $(stat -c '%u:%a' "$catalogue") == 0:750 ]] || fail 'Check model directory ownership and mode.'
fi
[[ ! -L $BASE/models ]] || fail 'Unsafe source model directory.'
if [[ -n $selection && ( $upgrade == 1 || -e $CONF ) ]]; then fail 'Use guided setup to change a retained selection.'; fi
choices=$'v1\nv2'
if [[ -d $BASE/models ]]; then
 choices=$("$BASE/bin/en-horatiusctl" models "$BASE/models") || {
  [[ $choices == $'v1\nv2'* ]] || fail 'Cannot read the model catalogue.'
  printf 'Excluded invalid models from the catalogue.\n' >&2
 }
fi
selected=
while IFS= read -r entry; do
 name=${entry%@*}
 if [[ $selection == "$name" ]]; then selected=$entry; fi
 if [[ $entry == *@* && ( -L $catalogue/$name || -e $catalogue/$name ) ]]; then
  [[ ! -L $catalogue/$name && -f $catalogue/$name && $(stat -c '%u:%a:%G' "$catalogue/$name") == 0:640:en-horatius ]] || fail 'Unsafe installed model.'
  cmp -s "$BASE/models/$name" "$catalogue/$name" || fail "Use a new filename for the changed model $name."
 fi
done <<< "$choices"
[[ -z $selection || -n $selected ]] || fail 'Select v1, v2 or an available model filename.'
# All configuration checks and migration happen before stopping services.
NEW_CTL="$BASE/bin/en-horatiusctl"
if (( upgrade )); then
 [[ -d /etc/en-horatius && ! -L /etc/en-horatius && $(stat -c '%u:%a:%G' /etc/en-horatius) == 0:750:en-horatius ]] || fail 'Configuration directory must be owned by root:en-horatius with mode 0750. No services were stopped.'
 check_config_metadata
 check_service_paths
 [[ $(id -u en-horatius) != 0 ]] || fail 'Invalid service UID.'
 [[ $(getent passwd en-horatius | cut -d: -f7) == /usr/sbin/nologin ]] || fail 'Unexpected service account shell.'
fi
if (( upgrade )); then
 preflight_dir=$(mktemp -d /usr/local/libexec/.en-horatius-preflight.XXXXXX)
 tmp=''; trust=''; published=0; interrupted=0; backup=''
 cleanup_upgrade() {
  local rc=$?
  if [[ -n $tmp ]]; then rm -f -- "$tmp" "$tmp.split"; fi
  if [[ -n $trust && $published == 0 ]]; then rm -f -- "$trust"; fi
  rm -rf -- "$preflight_dir"
  if ((rc && interrupted)); then
   printf 'ERROR: Upgrade interrupted after preflight. Check Horatius service state and firewall rules. Original configuration: %s\n' "$backup" >&2
  fi
 }
 trap cleanup_upgrade EXIT
 chown root:en-horatius "$preflight_dir"; chmod 750 "$preflight_dir"
 install -o root -g en-horatius -m750 "$NEW_CTL" "$preflight_dir/en-horatiusctl"
 NEW_CTL="$preflight_dir/en-horatiusctl"
 tmp=$(mktemp /etc/en-horatius/.upgrade.XXXXXX)
 cat -- "$CONF" > "$tmp"
 if ! grep -Fxq '[detection]' "$tmp"; then
  "$NEW_CTL" defaults | sed -n '/^\[detection\]$/,$p' >> "$tmp"
 fi
 if ! grep -Fxq '[detection.ai_identity]' "$tmp"; then
  "$NEW_CTL" defaults | sed -n '/^\[detection.ai_identity\]$/,$p' >> "$tmp"
 fi
 if ! grep -Fxq '[detection.inference]' "$tmp"; then
  "$NEW_CTL" defaults | sed -n '/^\[detection.inference\]$/,$p' >> "$tmp"
 fi
 if ! grep -Fxq '[detection.inference.probing]' "$tmp"; then
  "$NEW_CTL" defaults | sed -n '/^\[detection.inference.probing\]$/,$p' >> "$tmp"
 fi
 if ! grep -Eq '^[[:space:]]*ssh_claims[[:space:]]*=' "$tmp"; then
  sed -i '/^\[detection\.ai_identity\]$/a ssh_claims = "off"' "$tmp"
 fi
 if ! grep -Eq '^[[:space:]]*additional_ai_products[[:space:]]*=' "$tmp"; then
  sed -i '/^\[detection\.ai_identity\]$/a additional_ai_products = []' "$tmp"
 fi
 for item in 'firewall outbound_policy "off"' 'firewall outbound_tcp_ports [80, 443, 8443]' 'firewall outbound_udp_ports [443]' 'detection.inference model_version "v1"' 'detection.inference gen2_log ""'; do
  read -r section field default_value <<< "$item"
  if ! grep -Eq "^[[:space:]]*${field}[[:space:]]*=" "$tmp"; then
   sed -i "/^\[${section}\]$/a ${field} = ${default_value}" "$tmp"
  fi
 done
 sed -i '/^[[:space:]]*mark_model[[:space:]]*=/d' "$tmp"
 for setting in asn_database candidate_model expect_local_assets learning_generation finish_learning; do
  if ! grep -Eq "^${setting}[[:space:]]*=" "$tmp"; then
   case "$setting" in
    asn_database|candidate_model) value='""' ;;
    learning_generation) value=1 ;;
    finish_learning|expect_local_assets) value=false ;;
   esac
   sed -i "/^\[detection\.inference\]$/a $setting = $value" "$tmp"
  fi
 done
 if ! awk '/^\[detection.inference\]$/ {inSection=1;next} /^\[/ {inSection=0} inSection && /^mode[[:space:]]*=/ {ok=1} END {exit !ok}' "$tmp"; then
  sed -i '/^\[detection\.inference\]$/a mode = "default"' "$tmp"
 fi
 if ! grep -q '^allowed_ips[[:space:]]*=' "$tmp"; then
  sed -i '/^http_source[[:space:]]*=/a allowed_ips = []\nnetwork_log = ""\nssh_ports = [22]\nhttp_ports = [80, 443]\nhttp_udp_ports = [443]' "$tmp"
 fi
 if grep -q '^approved_ranges[[:space:]]*=' "$tmp"; then
  trust=$(mktemp /etc/en-horatius/en-horatius-trust.XXXXXX.db)
  rm -- "$trust"
  "$NEW_CTL" -config "$tmp" trust-export "$trust"
  chown root:en-horatius "$trust"; chmod 640 "$trust"
  TRUST_PATH=$trust awk '/^approved_ranges[[:space:]]*=/ {print "trust_database = \"" ENVIRON["TRUST_PATH"] "\""; next} {print}' "$tmp" > "$tmp.split"
  mv -T "$tmp.split" "$tmp"
 fi
 "$NEW_CTL" -config "$tmp" config validate
 chown root:en-horatius "$tmp"; chmod 640 "$tmp"
 runuser -u en-horatius -- "$NEW_CTL" -config "$tmp" config validate
 # Preserve boot enablement and leave the kernel rules in place while
 # replacing the executables. Never start a previously stopped daemon.
 for unit in en-horatiusd.service en-horatius-lab.service; do
  state=$(systemctl show --property=ActiveState --value "$unit")
  case "$state" in
   active)
    [[ -z $restore_unit ]] || fail 'Both Horatius services are running. Review service state before upgrading.'
    restore_unit=$unit ;;
   inactive) ;;
   *) fail "Cannot upgrade while $unit is $state." ;;
  esac
 done
 if [[ $restore_unit == en-horatiusd.service ]]; then
  ((start)) || fail 'Protection is active. Use --upgrade without --no-start, or deactivate first.'
  grep -Fxq 'profile = "default"' "$tmp" || fail 'The active service requires the enforcement profile.'
  runuser -u en-horatius -- "$CTL" -config "$CONF" config-applied
  "$CTL" firewall-verify
  "$NEW_CTL" -config "$tmp" approval-check --native-check
 else
  tables=$(nft list tables)
  if grep -Fxq 'table inet en_horatius' <<< "$tables"; then fail 'Unexpected Horatius table. Review the stopped service before upgrading.'; fi
  if [[ -n $restore_unit ]]; then
   grep -Fxq 'profile = "observe"' "$tmp" || fail 'Monitoring requires the observation profile.'
  fi
 fi
 backup=$(mktemp /etc/en-horatius/pre-upgrade.XXXXXX)
 cp -- "$CONF" "$backup"; chmod 600 "$backup"
 printf 'Original configuration saved: %s\n' "$backup"
 printf 'Preflight passed. Stopping Horatius for the upgrade.\n'
 interrupted=1
 systemctl stop "${UNITS[@]}"
fi
if (( !upgrade )) && [[ -e $CONF || -L $CONF ]]; then
 check_config_metadata
 check_service_paths
 "$NEW_CTL" -config "$CONF" config validate
 grep -Fxq 'profile = "observe"' "$CONF" || fail 'Retained configuration enables protection. Review it before installation.'
fi
install -Dm644 "$BASE/packaging/sysusers/en-horatius.conf" /usr/lib/sysusers.d/en-horatius.conf
systemd-sysusers /usr/lib/sysusers.d/en-horatius.conf
[[ $(id -u en-horatius) != 0 ]] || fail 'Invalid service UID.'
[[ $(getent passwd en-horatius | cut -d: -f7) == /usr/sbin/nologin ]] || fail 'Unexpected service account shell.'
install -d -o root -g en-horatius -m750 /etc/en-horatius "$catalogue"
while IFS= read -r entry; do
 [[ $entry == *@* ]] || continue
 name=${entry%@*}
 if [[ ! -e $catalogue/$name ]]; then
  install -o root -g en-horatius -m640 "$BASE/models/$name" "$catalogue/$name"
 fi
 actual=$(sha256sum "$catalogue/$name")
 [[ ${actual%% *} == "${entry#*@}" ]] || fail 'The model changed during installation.'
done <<< "$choices"
install -d -o en-horatius -g en-horatius -m700 /var/lib/en-horatius /var/log/en-horatius
install -d -o root -g root -m700 /var/lib/en-horatius-firewall
if [[ ! -e $MARK ]]; then printf 'Horatius scripted deployment v1\n' > "$MARK"; chmod 600 "$MARK"; fi
install -Dm755 "$BASE/bin/en-horatiusd" /usr/local/sbin/en-horatiusd
install -Dm755 "$BASE/bin/en-horatiusctl" "$CTL"
install -Dm755 "$BASE/bin/en-horatius-helper" /usr/local/libexec/en-horatius-helper
if (( !core )); then install -Dm755 "$BASE/bin/en-horatius-tui" /usr/local/bin/en-horatius-tui; else rm -f /usr/local/bin/en-horatius-tui; fi
install -d -o root -g root -m755 "$admin" "$admin/scripts"
for script in common activate deactivate uninstall setup; do
 install -o root -g root -m755 "$BASE/scripts/$script.sh" "$admin/scripts/$script.sh"
done
for serviceUnit in "${UNITS[@]}"; do install -Dm644 "$BASE/packaging/systemd/$serviceUnit" "/etc/systemd/system/$serviceUnit"; done
if [[ ! -e $CONF && ! -L $CONF ]]; then
 tmp=$(mktemp /etc/en-horatius/.config.XXXXXX)
 "$CTL" defaults | sed 's/^profile = "default"$/profile = "observe"/' > "$tmp"
 if [[ -n $selected ]]; then
  sed -i "s|^model_version = .*|model_version = \"$selected\"|" "$tmp"
  rewrite_inferrence "$tmp" default "$tmp.opt"
  mv -T "$tmp.opt" "$tmp"
 fi
 chown root:en-horatius "$tmp"; chmod 640 "$tmp"; mv -T "$tmp" "$CONF"
fi
if (( !upgrade )) && [[ -z $selected ]]; then
 tmp=$(mktemp /etc/en-horatius/.opt-out.XXXXXX)
 trap 'rm -f -- "$tmp"' EXIT
 rewrite_inferrence "$CONF" disable "$tmp"
 "$CTL" -config "$tmp" config validate
 chown root:en-horatius "$tmp"; chmod 640 "$tmp"; mv -T "$tmp" "$CONF"
fi
if (( upgrade )); then
 mv -T "$tmp" "$CONF"
 published=1
else
 check_config
fi
runuser -u en-horatius -- "$CTL" -config "$CONF" init
systemctl daemon-reload
if ((upgrade)); then
 if ((start)) && [[ -n $restore_unit ]]; then
  systemctl start "$restore_unit"
  ready=0
  for attempt in {1..60}; do
   if systemctl is-active --quiet "$restore_unit" &&
      runuser -u en-horatius -- "$CTL" -config "$CONF" config-applied &&
      { [[ $restore_unit != en-horatiusd.service ]] || "$CTL" firewall-verify; }; then
    ready=1
    break
   fi
   sleep 1
  done
  ((ready)) || fail 'Upgraded service did not verify. Check service logs and firewall state.'
  printf 'Upgrade verified. Restored %s.\n' "$restore_unit"
 else
  printf 'Upgrade complete. Services remain stopped. Boot settings are unchanged.\n'
 fi
 exit 0
fi
if (( start )); then
 grep -Fxq 'profile = "observe"' "$CONF" || fail 'The saved configuration enables protection. Stop protection or review the configuration before starting.'
 systemctl enable --now en-horatius-lab.service
 systemctl is-active --quiet en-horatius-lab.service || fail 'Horatius could not start monitoring. Check the service log.'
fi
trap - EXIT
printf 'Horatius beta.1 is installed. Firewall protection is not active yet.\n'
printf 'To configure protection, run sudo %s setup.\n' "$CTL"
