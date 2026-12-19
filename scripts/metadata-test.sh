#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run this test as an ordinary user.' >&2; exit 1; }
CTL="$BASE/bin/en-horatiusctl"
DAEMON="$BASE/bin/en-horatiusd"
[[ -x $CTL && -x $DAEMON ]] || { echo 'Run make core first.' >&2; exit 1; }
work=$(mktemp -d)
LAB="$work/lab"
pid=''
cleanup() { if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
"$CTL" init --local "$LAB"
sed -i '/^\[detection\.inference\]$/,/^\[/ { s/^enabled = false$/enabled = true/; s/^mode = "disable"$/mode = "default"/; }' "$LAB/en-horatius.conf"
printf '192.0.2.0/24 64500\n192.0.2.128/25 64501\n' > "$work/asn.tsv"
chmod 600 "$work/asn.tsv"
sed -i "s|^asn_database = \"\"$|asn_database = \"$work/asn.tsv\"|;s|^expect_local_assets = false$|expect_local_assets = true|;s|^allowed_ips = \[\]$|allowed_ips = [\"192.0.2.86\"]|" "$LAB/en-horatius.conf"
"$DAEMON" -dry-run -config "$LAB/en-horatius.conf" > "$work/daemon.log" 2>&1 &
pid=$!
ctl() { "$CTL" -config "$LAB/en-horatius.conf" "$@"; }
ready=0
for ((iteration=0;iteration<80;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 state=$(ctl status) || state=''
 if grep -qi '^http_health  Reader connected' <<< "$state"; then ready=1; break; fi
 sleep 0.2
done
((ready)) || { cat "$work/daemon.log"; exit 1; }
start=$(($(date +%s)-15))
for ((iteration=0;iteration<6;iteration++)); do
 for addr in 192.0.2.81 192.0.2.86; do
  printf 'HORATIUS/3 {"ip":"%s","time":"%d.123","method":"GET","path":"/page%d","status":200,"user_agent":"Mozilla Firefox/140","content_type":"text/html","protocol":"HTTP/2.0","sec_ch_ua":"Chromium","sec_fetch_mode":"navigate","sec_fetch_dest":"image","ja3":"4b55d30307b81cc3ff4a175551ac2ab6","ja4":"t13d301000_1d37bd780c83_c3976d268853","http2":"1:65536;2:0|1|0|m,a,s,p","header_order":["Accept","User-Agent"],"browser":{"webdriver":true,"renderer":"software","width":1280,"height":720,"mobile":true,"touch":false}}\n' "$addr" "$((start+iteration))" "$iteration"
 done
done >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<150;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 history=$(ctl inference-history) || history=''
 if grep -q '192.0.2.81.*"ja4_samples":6.*"document_only_transitions":5.*"asn":64500' <<< "$history"; then ready=1; break; fi
 sleep 0.2
done
printf '%s\n' "$history"
((ready)) || { ctl status; cat "$work/daemon.log"; echo 'Expected metadata was not stored.'; exit 1; }
if grep -q '192.0.2.86\|t13d301000\|Mozilla Firefox\|/page' <<< "$history"; then echo 'Protected source or raw details retained.'; exit 1; fi
[[ $(ctl bans) == 'Requested temporary restrictions (recorded in the database).' ]] || { echo 'Unexpected restriction.'; exit 1; }
kill -TERM "$pid"; wait "$pid"; pid=''
ctl inference-baseline 192.0.2.81
state=$(ctl status); grep '^inference_' <<< "$state"
grep -q '^inference_storage_failures  0$' <<< "$state"
echo 'PASS: 12 synthetic records. Transport and HTTP metadata, asset sequence, local ASN, browser claims, protected-address exclusion and no bans.'
