#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run the inference test as an ordinary user.' >&2; exit 1; }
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
sed -i 's|^allowed_ips = \[\]$|allowed_ips = ["192.0.2.44"]|' "$LAB/en-horatius.conf"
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
for ((iteration=0;iteration<20;iteration++)); do
 printf '192.0.2.41 - - [14/Dec/2026:00:00:%02d +0000] "GET /ordinary HTTP/1.1" 200 10 "-" "FixtureBrowser" HORATIUS/1 "-" "en-AU"\n' "$iteration"
 printf '192.0.2.42 - - [14/Dec/2026:00:00:%02d +0000] "GET /ordinary HTTP/1.1" 200 10 "-" "HeadlessChrome/123" HORATIUS/1 "\\x22HeadlessChrome\\x22" "-"\n' "$iteration"
done >> "$LAB/http.log"
printf '%s\n' '192.0.2.43 - - [14/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Claude-Agent/1.0"' '192.0.2.44 - - [14/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Claude-Agent/1.0"' >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<100;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 history=$(ctl inference-history) || history=''
 if grep -q '192.0.2.41.*unclassified' <<< "$history" && grep -q '192.0.2.42.*automation_suspected.*Claude, Gemini, ChatGPT' <<< "$history" && grep -q '192.0.2.43.*declared_ai_unverified' <<< "$history"; then ready=1; break; fi
 sleep 0.2
done
printf '%s\n' "$history"
((ready)) || { ctl status; cat "$work/daemon.log"; echo 'The expected inference records were not stored.'; exit 1; }
if grep -q '192.0.2.44' <<< "$history"; then echo 'A protected source was retained.'; exit 1; fi
if [[ $(ctl bans) != 'Requested temporary restrictions (recorded in the database).' ]]; then echo 'Unexpected restriction.'; exit 1; fi
kill -TERM "$pid"
wait "$pid"
pid=''
ctl inference-baseline 192.0.2.42
state=$(ctl status)
grep '^inference_' <<< "$state"
grep -q '^inference_storage_failures  0$' <<< "$state"
echo 'PASS: local inference, research reference matching, persistent history and protected-source exclusion. No bans or network activity were required.'
