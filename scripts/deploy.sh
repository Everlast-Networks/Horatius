#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $EUID != 0 ]] || { echo 'Run deploy.sh as your ordinary user, not root.' >&2; exit 1; }
core=0; interactive=1
for arg in "$@"; do case "$arg" in --core-only) core=1;; --no-start) interactive=0;; --upgrade) ;; *) echo 'Usage: deploy.sh [--core-only] [--no-start] [--upgrade]' >&2; exit 1;; esac; done
if ((core)); then make core; else make tui-deps; make all; make tui-test; python3 ./scripts/setup-terminal-test.py; fi
make test
make vet
make race
./scripts/detection-test.sh
./scripts/inference-test.sh
./scripts/gen1-test.sh
python3 ./scripts/gen2-check.py
python3 ./scripts/gen2-test.py
./scripts/learning-test.sh
./scripts/policy-test.sh
./scripts/sequence-test.sh
./scripts/probing-test.sh
./scripts/native-test.sh
sudo ./scripts/install.sh "$@"

if (( !core && interactive )) && [[ -t 0 && -t 2 ]]; then
 sudo /usr/local/bin/en-horatiusctl setup
fi
