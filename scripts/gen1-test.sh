#!/bin/bash
set -euo pipefail
export LC_ALL=C
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $EUID != 0 ]] || { echo 'Run as an ordinary user.' >&2; exit 1; }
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
ctl() { "$CTL" -config "$LAB/en-horatius.conf" "$@"; }
"$CTL" init --local "$LAB"
sed -i '/^\[detection\.inference\]$/,/^\[/ { s/^enabled = false$/enabled = true/; s/^mode = "disable"$/mode = "default"/; }' "$LAB/en-horatius.conf"
case "${1:-v1}" in
    v2) sed -i 's/^model_version = "v1"$/model_version = "v2"/' "$LAB/en-horatius.conf" ;;
    v1) ;;
    *) echo 'Select v1 or v2.' >&2; exit 2 ;;
esac
"$DAEMON" -dry-run -config "$LAB/en-horatius.conf" > "$work/daemon.log" 2>&1 &
pid=$!
ready=0
for ((iteration=0;iteration<100;iteration++)); do
    kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
    state=$(ctl status) || state=''
    if grep -qx "inference_model_version  ${1:-v1}" <<< "$state" &&
       grep -q '^http_health  Reader connected' <<< "$state" &&
       grep -q '^inference_mode  default$' <<< "$state" &&
       grep -q '^inference_candidate_name  horatius-ml-gen1$' <<< "$state" &&
       grep -q '^inference_candidate_origin  bundled$' <<< "$state"; then
        ready=1
        break
    fi
    sleep .25
done
((ready)) || { cat "$work/daemon.log"; ctl status; exit 1; }
epoch=$(date +%s)
for ((iteration=19;iteration>=0;iteration--)); do
    stamp=$(date -u -d "@$((epoch-iteration))" '+%d/%b/%Y:%H:%M:%S +0000')
    printf '192.0.2.19 - - [%s] "GET /ordinary HTTP/1.1" 200 10 "-" "FixtureBrowser"\n' "$stamp"
done >> "$LAB/http.log"
ready=0
for ((iteration=0;iteration<120;iteration++)); do
    kill -0 "$pid" || { cat "$work/daemon.log"; exit 1; }
    history=$(ctl inference-history 192.0.2.19) || history=''
    if grep -q '"automation_score_uncalibrated":0\.904' <<< "$history"; then
        ready=1
        break
    fi
    sleep .25
done
((ready)) || { cat "$work/daemon.log"; ctl status; printf '%s\n' "$history"; exit 1; }
[[ $(ctl bans) == 'Requested temporary restrictions (recorded in the database).' ]]
kill -TERM "$pid"
wait "$pid"
pid=''
echo "PASS: ${1:-v1} loaded the bundled Gen1 baseline, scored a complete HTTP window and requested no restrictions."
