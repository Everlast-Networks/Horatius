#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $EUID != 0 ]] || { echo 'Run as an ordinary user. sudo is used only for the isolated test.' >&2; exit 1; }
SYSTEM_PATH=/usr/sbin:/usr/bin:/sbin:/bin
for tool in nft ip ping nsenter unshare sudo python3; do
 if ! PATH="$SYSTEM_PATH" command -v "$tool" >/dev/null; then
  case "$tool" in
   nft) package=nftables ;;
   ip) package=iproute2 ;;
   ping) package=iputils-ping ;;
   nsenter|unshare) package=util-linux ;;
   python3) package=python3 ;;
   sudo) package=sudo ;;
  esac
  printf 'Horatius could not find %s in the system directories. Install %s before running the firewall tests.\n' "$tool" "$package" >&2
  exit 1
 fi
done
printf 'Horatius will check the firewall in temporary isolated network namespaces. Your existing firewall will not change.\n'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go test -c -o "$tmp/firewall.test" ./internal/firewall
for test in TestNativeCoexistence TestNativePacketVerdicts; do
 /usr/bin/sudo /usr/bin/unshare --net -- /usr/bin/env PATH="$SYSTEM_PATH" HORATIUS_NATIVE_TEST=1 "$tmp/firewall.test" -test.run "^${test}$" -test.v
done

printf 'Firewall integration checks passed in isolated network namespaces. Your existing firewall was not modified.\n'
