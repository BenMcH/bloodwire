#!/bin/bash
set -euo pipefail
exec unshare -Urn bash -euo pipefail <<'SANDBOX'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
nft add table inet unrelated
./bloodwire firewall eth0 nat4 isolated 10.0.0.0/8,fd00::/8 >"$tmp/plan"
nft -c -f "$tmp/plan"
nft -f "$tmp/plan"
nft list table inet bloodwire | grep -q masquerade
if nft -f "$tmp/plan" 2>/dev/null; then exit 1; fi
nft delete table inet bloodwire
./bloodwire firewall eth0 routed mesh 0.0.0.0/0,::/0 | nft -f -
nft list table inet unrelated >/dev/null
echo "PASS nftables isolation, NAT, dual-stack routing and collision refusal"
SANDBOX
