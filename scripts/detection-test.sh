#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run the detection test as an ordinary user.' >&2; exit 1; }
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
sed -i 's|^canary_paths = \[\]$|canary_paths = ["/test-decoy-token"]|' "$LAB/en-horatius.conf"
"$DAEMON" -dry-run -config "$LAB/en-horatius.conf" > "$work/daemon.log" 2>&1 &
pid=$!
status() { "$CTL" -config "$LAB/en-horatius.conf" status; }
logs() { "$CTL" -config "$LAB/en-horatius.conf" logs; }
ready=0
for ((iteration=0;iteration<60;iteration++)); do
 kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
 state=$(status) || state=''
 if grep -q '^http_health  Reader connected' <<< "$state" && grep -q '^ssh_health  Reader connected' <<< "$state" && grep -qi '^network_health  reader connected' <<< "$state"; then ready=1; break; fi
 if grep -qi '^http_health  reader connected' <<< "$state" && grep -qi '^ssh_health  reader connected' <<< "$state" && grep -qi '^network_health  reader connected' <<< "$state"; then ready=1; break; fi
 sleep 0.2
done
((ready)) || { status; cat "$work/daemon.log"; echo 'The test log readers did not initialise.'; exit 1; }
for ((iteration=1;iteration<=20;iteration++)); do
 printf '192.0.2.10 - - [14/Dec/2026:00:00:00 +0000] "GET /test-missing/%d HTTP/1.1" 404 100 "-" "LabFixture"\n' "$iteration"
 printf '192.0.2.11 - - [14/Dec/2026:00:00:00 +0000] "GET /test-denied/%d HTTP/1.1" 403 100 "-" "LabFixture"\n' "$iteration"
done >> "$LAB/http.log"
for ((iteration=1;iteration<=5;iteration++)); do
 printf 'Dec 14 00:00:00 lab sshd[100]: Failed password for test from 192.0.2.12 port 12345 ssh2\n'
done >> "$LAB/ssh.log"
for ((iteration=1;iteration<=15;iteration++)); do
 printf 'kernel: [UFW BLOCK] IN=lab OUT= SRC=192.0.2.13 DST=192.0.2.1 PROTO=TCP DPT=%d SYN\n' "$((8000+iteration))"
done >> "$LAB/network.log"
for ((iteration=1;iteration<=10;iteration++)); do
 printf '192.0.2.14 - - [14/Dec/2026:00:00:00 +0000] "GET /login HTTP/1.1" 401 100 "-" "LabFixture"\n'
done >> "$LAB/http.log"
printf '192.0.2.15 - - [14/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Claude-Agent/1.0"\n' >> "$LAB/http.log"
printf '192.0.2.15 - - [14/Dec/2026:00:00:00 +0000] "GET /test-decoy-token HTTP/1.1" 404 100 "-" "LabFixture"\n' >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<60;iteration++)); do
 result=$(logs) || result=''
 if grep -q HFR-HTTP-000001 <<< "$result" && grep -q HFR-HTTP-000002 <<< "$result" && grep -q HFR-SSH-000001 <<< "$result" && grep -q HFR-NET-000001 <<< "$result" && grep -q HFR-HTTP-000003 <<< "$result" && grep -q HFR-AI-000001 <<< "$result" && grep -q HFR-AI-000002 <<< "$result" && grep -q ai_claim_correlated <<< "$result"; then ready=1; break; fi
 sleep 0.2
done
printf '%s\n' "$result"
((ready)) || { status; cat "$work/daemon.log"; echo 'One or more expected findings were not recorded.'; exit 1; }
bans=$("$CTL" -config "$LAB/en-horatius.conf" bans)
if [[ $bans != "Requested temporary restrictions (recorded in the database)." ]]; then echo 'Unexpected ban in offline observation mode.'; exit 1; fi
kill -TERM "$pid"
if ! wait "$pid"; then cat "$work/daemon.log"; echo "The test daemon did not stop cleanly." >&2; exit 1; fi
pid=''
status | grep '^detector_'
echo 'PASS: seven detection rules and AI claim correlation produced log findings. No bans or network activity were required.'
