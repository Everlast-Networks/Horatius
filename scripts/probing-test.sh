#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run the probing test as an ordinary user.' >&2; exit 1; }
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
sed -i 's|^allowed_ips = \[\]$|allowed_ips = ["192.0.2.54"]|' "$LAB/en-horatius.conf"
sed -i '/^\[detection.inference.probing\]$/,$s/^mode = "observe"$/mode = "enforce"/' "$LAB/en-horatius.conf"
"$DAEMON" -dry-run -config "$LAB/en-horatius.conf" > "$work/daemon.log" 2>&1 &
pid=$!
ctl() { "$CTL" -config "$LAB/en-horatius.conf" "$@"; }
ready=0
for ((iteration=0;iteration<100;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 state=$(ctl status) || state=''
 if grep -qi '^http_health  Reader connected' <<< "$state"; then ready=1; break; fi
 sleep 0.2
done
((ready)) || { cat "$work/daemon.log"; exit 1; }
stamp=$(LC_ALL=C date -u '+%d/%b/%Y:%H:%M:%S +0000')
for path in '/.env' '/.git/config' '/etc/passwd'; do
 printf '192.0.2.51 - - [%s] "GET %s HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp" "$path"
 printf '192.0.2.54 - - [%s] "GET %s HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp" "$path"
done >> "$LAB/http.log"
for ((iteration=0;iteration<5;iteration++)); do
 printf '192.0.2.52 - - [%s] "GET /missing/%d HTTP/1.1" 404 10 "-" "FixtureBrowser"\n' "$stamp" "$iteration"
 printf '192.0.2.53 - - [%s] "GET /ordinary/%d HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp" "$iteration"
done >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<110;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 history=$(ctl inference-history) || history=''
 if grep -q '192.0.2.51.*HFR-INFER-000002' <<< "$history" && grep -q '192.0.2.52.*HFR-INFER-000001' <<< "$history" && grep -q '192.0.2.53' <<< "$history"; then ready=1; break; fi
 sleep 0.2
done
printf '%s\n' "$history"
((ready)) || { ctl status; cat "$work/daemon.log"; echo 'Expected probing findings were not stored.'; exit 1; }
if grep -q '192.0.2.53.*HFR-INFER-' <<< "$history" || grep -q '192.0.2.54' <<< "$history"; then echo 'Unexpected inference finding.'; exit 1; fi
if [[ $(ctl bans) != 'Requested temporary restrictions (recorded in the database).' ]]; then echo 'Unexpected restriction in dry-run.'; exit 1; fi
kill -TERM "$pid"
wait "$pid"
pid=''
echo 'PASS: missing and successful sensitive paths detected. Ordinary paths, protected sources and dry-run restrictions excluded.'
