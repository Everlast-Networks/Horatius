#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run the sequence test as an ordinary user.' >&2; exit 1; }
CTL="$BASE/bin/en-horatiusctl"
DAEMON="$BASE/bin/en-horatiusd"
[[ -x $CTL && -x $DAEMON ]] || { echo 'Run make core first.' >&2; exit 1; }
work=$(mktemp -d)
LAB="$work/lab"
pid=''
cleanup() {
 if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi
 rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
"$CTL" init --local "$LAB"
sed -i '/^\[detection\.inference\]$/,/^\[/ { s/^enabled = false$/enabled = true/; s/^mode = "disable"$/mode = "default"/; }' "$LAB/en-horatius.conf"
sed -i 's|^allowed_ips = \[\]$|allowed_ips = ["192.0.2.86"]|' "$LAB/en-horatius.conf"
sed -i 's|^target_paths = \[\]$|target_paths = ["/private/unused-a", "/private/unused-b"]|' "$LAB/en-horatius.conf"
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
start=$(($(date +%s)-26))
for ((iteration=0;iteration<24;iteration++)); do
 stamp=$(LC_ALL=C date -u -d "@$((start+iteration))" '+%d/%b/%Y:%H:%M:%S +0000')
 target="/group$((iteration%3))/resource-$iteration"
 if ((iteration==1)); then target=/private/unused-a; fi
 if ((iteration==2)); then target=/private/unused-b; fi
 printf '192.0.2.81 - - [%s] "GET %s HTTP/1.1" 200 10 "-" "FixtureBrowser" HORATIUS/2 "-" "en-AU" "cors" "?1"\n' "$stamp" "$target"
 printf '192.0.2.82 - - [%s] "GET %s HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp" "$target"
 printf '192.0.2.83 - - [%s] "GET /group%d/image-%d.png HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp" "$((iteration%3))" "$iteration"
 printf '192.0.2.84 - - [%s] "GET /ordinary HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp"
 printf '192.0.2.85 - - [%s] "GET %s HTTP/1.1" 200 10 "-" "FixtureBrowser%d" HORATIUS/2 "-" "en-AU" "cors" "?1"\n' "$stamp" "$target" "$((iteration%2))"
 printf '192.0.2.86 - - [%s] "GET %s HTTP/1.1" 200 10 "-" "FixtureBrowser" HORATIUS/2 "-" "en-AU" "cors" "?1"\n' "$stamp" "$target"
done >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<120;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 history=$(ctl inference-history) || history=''
 if grep -q '192.0.2.81.*agent_like_activity' <<< "$history" && grep -q '192.0.2.82.*structured_exploration_suspected' <<< "$history" && grep -q '192.0.2.83.*unclassified' <<< "$history" && grep -q '192.0.2.84.*unclassified' <<< "$history" && grep -q '192.0.2.85.*structured_exploration_suspected' <<< "$history"; then ready=1; break; fi
 sleep 0.2
done
printf '%s\n' "$history"
((ready)) || { ctl status; cat "$work/daemon.log"; echo 'Expected sequence classifications were not stored.'; exit 1; }
if grep -q '192.0.2.86\|unused-a\|FixtureBrowser' <<< "$history"; then echo 'Protected source or raw client details were retained.'; exit 1; fi
if [[ $(ctl bans) != 'Requested temporary restrictions (recorded in the database).' ]]; then echo 'Unexpected restriction.'; exit 1; fi
kill -TERM "$pid"
wait "$pid"
pid=''
ctl inference-baseline 192.0.2.81
state=$(ctl status)
grep '^inference_' <<< "$state"
grep -q '^inference_storage_failures  0$' <<< "$state"
echo 'PASS: 144 synthetic HTTP records. Successful exploration, conflicting headers, mixed source evidence, static asset exclusion, protected address exclusion and local history. No bans or network activity were required.'
