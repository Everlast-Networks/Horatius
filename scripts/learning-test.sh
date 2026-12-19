#!/bin/bash
set -euo pipefail
export LC_ALL=C
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run as an ordinary user.' >&2; exit 1; }
work=$(mktemp -d); LAB="$work/lab"; pid=''
cleanup() { if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf -- "$work"; }
trap cleanup EXIT
ctl() { "$BASE/bin/en-horatiusctl" -config "$LAB/en-horatius.conf" "$@"; }
"$BASE/bin/en-horatiusctl" init --local "$LAB"
sed -i '/^\[detection\.inference\]$/,/^\[/ { s/^enabled = false$/enabled = true/; s/^mode = "disable"$/mode = "default"/; }' "$LAB/en-horatius.conf"
sed -i 's/^mode = "default"$/mode = "learn"/;s/^allowed_ips = \[\]$/allowed_ips = ["192.0.2.44"]/;s/^finish_learning = false$/finish_learning = true/' "$LAB/en-horatius.conf"
"$BASE/bin/en-horatiusd" -dry-run -config "$LAB/en-horatius.conf" > "$work/daemon.log" 2>&1 & pid=$!
ready=0
for ((iteration=0;iteration<80;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 state=$(ctl status) || state=''
 if grep -q '^http_health  Reader connected' <<< "$state" && grep -q '^inference_learning  Learning:' <<< "$state"; then ready=1; break; fi
 sleep .25
done
((ready)) || { cat "$work/daemon.log"; ctl status; exit 1; }
epoch=$(date +%s)
for ((iteration=19;iteration>=0;iteration--)); do
 stamp=$(date -u -d "@$((epoch-iteration))" '+%d/%b/%Y:%H:%M:%S +0000')
 for client in 41 42 43 44 45; do
  agent=FixtureBrowser
  ref=https://example.test/
  if [[ $client == 42 ]]; then agent=HeadlessChrome/123; fi
  if [[ $client == 43 ]] || [[ $client == 45 && $((iteration%2)) == 1 ]]; then ref=-; fi
  printf '192.0.2.%s - - [%s] "GET /ordinary HTTP/1.1" 200 10 "%s" "%s"\n' "$client" "$stamp" "$ref" "$agent"
 done
done >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<100;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 state=$(ctl status) || state=''
 if grep -q '^inference_learning  Learning: 1 eligible.*insufficient eligible observations' <<< "$state" &&
    grep -q '^inference_learning_quality  .*high scores 1' <<< "$state" &&
    grep -q 'withheld_gen1' <<< "$(ctl inference-history 192.0.2.45)"; then ready=1; break; fi
 sleep .25
done
printf '%s\n' "$state" | grep '^inference_'
((ready)) || { cat "$work/daemon.log"; ctl inference-history; exit 1; }
[[ $(ctl inference-local-profile) == 'No local profile has been trained yet.' ]]
[[ $(ctl bans) == 'Requested temporary restrictions (recorded in the database).' ]]
grep -q '^inference_learning_quality  .*Retained IP-hours 1.*high scores 1' <<< "$state"
for pair in 41:accepted 42:rejected 43:rejected_gen1 45:withheld_gen1; do
 grep -Fq '"learning_admission":"'"${pair#*:}" <<< "$(ctl inference-history "192.0.2.${pair%:*}")"
done
[[ -z $(ctl inference-history 192.0.2.44) ]]
if ctl inference-reset >/dev/null 2>&1; then echo 'Unconfirmed reset succeeded'; exit 1; fi
ctl inference-reset --confirm
ctl status | grep -q '^inference_learning_quality  No retained training samples.'
kill -TERM "$pid"; wait "$pid"; pid=''
printf 'PASS: learning reached the writer, suspicious and protected clients were excluded, early activation refused insufficient data, no restrictions.\n'
