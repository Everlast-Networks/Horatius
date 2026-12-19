#!/bin/bash
set -euo pipefail
export LC_ALL=C
[[ $EUID != 0 ]] || { echo 'Run this test as an ordinary account.' >&2; exit 1; }
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d)
lab="$work/test"
cfg="$lab/en-horatius.conf"
pid=''
cleanup() {
 if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi
 rm -rf -- "$work"
}
trap cleanup EXIT
ctl() { "$BASE/bin/en-horatiusctl" -config "$cfg" "$@"; }
"$BASE/bin/en-horatiusctl" init --local "$lab"
ctl setup-render learn 'direct automatic on block block enforce bundled week' > "$work/plan"
mv "$work/plan" "$cfg"
"$BASE/bin/en-horatiusd" -dry-run -config "$cfg" > "$work/app.log" 2>&1 & pid=$!
for ((iteration=0;iteration<60;iteration++)); do
 kill -0 "$pid" || { cat "$work/app.log"; exit 1; }
 state=$(ctl status)
 if grep -q '^http_health  Reader connected' <<< "$state" && grep -q '^inference_learning_progress  0%' <<< "$state"; then break; fi
 sleep .2
done
grep -q '^inference_learning_progress  0%' <<< "$state"
grep -q '^http_source  direct$' <<< "$state"
grep -q '^runtime_mode  monitor$' <<< "$state"
grep -q '^inference_rules_model  horatius-research-02$' <<< "$state"
grep -q '^inference_automation_model  horatius-ml-gen1 (bundled)$' <<< "$state"
grep -q '^inference_live_decisions  .*Saved 0,' <<< "$state"
grep -q '^status  Monitoring only' <<< "$state"
ctl config-applied
sed -i 's/^ssh_ports = .*/ssh_ports = [2222]/' "$cfg"
if ctl config-applied 2>/dev/null; then echo 'Settings mismatch missed'; exit 1; fi
sed -i 's/^ssh_ports = .*/ssh_ports = [22]/' "$cfg"
ctl config-applied
printf '192.0.2.80 - - [%s] "GET / HTTP/1.1" 200 100 "-" "Claude-Agent/1.0"\n' "$(date -u '+%d/%b/%Y:%H:%M:%S +0000')" >> "$lab/http.log"
for ((iteration=0;iteration<100;iteration++));do
 state=$(ctl status)
 if grep -q '^inference_live_classes  AI declarations 1,' <<< "$state";then break;fi
 sleep .2
done
grep -q '^inference_live_classes  AI declarations 1,' <<< "$state"
grep -q '^inference_learning_quality  .*rejected 1' <<< "$state"
[[ $(ctl bans) == 'Requested temporary restrictions (recorded in the database).' ]]
kill -TERM "$pid"; wait "$pid"; pid=''
if ctl config-applied 2>/dev/null; then echo 'Stopped daemon reported as running';exit 1;fi
echo 'PASS: idle log, saved configuration, drift detection, declared client, monitoring and shutdown.'
