#!/bin/bash
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source "$BASE/scripts/common.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"$BASE/bin/en-horatiusctl" defaults > "$work/original"
sha=$(sha256sum "$work/original")
for mode in default learn disable; do
 rewrite_inferrence "$work/original" "$mode" "$work/result"
 "$BASE/bin/en-horatiusctl" -config "$work/result" config validate
 expected=true; [[ $mode != disable ]] || expected=false
 awk -v mode="$mode" -v enabled="$expected" '
 /^\[detection\.inference\]$/ {inSection=1;next} /^\[/ {inSection=0}
 inSection && $1=="mode" {modeCount++; if ($3 != "\"" mode "\"") exit 1}
 inSection && $1=="enabled" {enabledCount++; if ($3 != enabled) exit 1}
 END {if (modeCount!=1 || enabledCount!=1) exit 1}' "$work/result"
 diff -u <(awk '/^\[detection\.inference\]$/ {inSection=1;next} /^\[/ {inSection=0} !inSection {print}' "$work/original") <(awk '/^\[detection\.inference\]$/ {inSection=1;next} /^\[/ {inSection=0} !inSection {print}' "$work/result")
 echo "PASS: $mode"
done
if (rewrite_inferrence "$work/original" bogus "$work/result"); then echo 'Unsupported mode accepted' >&2; exit 1; fi
[[ $(sha256sum "$work/original") == "$sha" ]]
echo 'PASS: mode selection preserves unrelated configuration and rejects unsupported choices.'
