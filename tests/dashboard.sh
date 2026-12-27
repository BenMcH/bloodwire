#!/bin/bash
set -euo pipefail
exec unshare -Urn bash -euo pipefail <<'SANDBOX'
umask 077
d=$(mktemp -d)
trap 'kill ${manager:-} 2>/dev/null || true; rm -rf "$d"' EXIT
ip link set lo up
./bloodwire init "$d/s" vpn.example:51820 10.8.0.0/24 -
./bloodwire serve "$d/s" & manager=$!
node tests/dashboard.cjs "$d/s/admin"
SANDBOX
