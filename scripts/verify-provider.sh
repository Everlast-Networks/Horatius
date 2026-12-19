#!/bin/bash
set -euo pipefail
[[ $# == 1 ]] || { printf 'Usage: %s PROVIDER\n' "$0" >&2; exit 1; }
[[ $EUID != 0 ]] || { printf 'Run this command from your normal account. It requests administrator access when needed.\n' >&2; exit 1; }
raw=$(sudo -u en-horatius /usr/local/bin/en-horatiusctl provider-active "$1")
[[ -n $raw ]] || { echo 'No current approved prefixes are available.' >&2; exit 1; }
mapfile -t prefixes <<< "$raw"
sudo /usr/local/bin/en-horatiusctl firewall-contains "${prefixes[@]}"
