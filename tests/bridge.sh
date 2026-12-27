#!/bin/bash
set -euo pipefail
exec unshare -Urn bash -euo pipefail <<'NS'
d=$(mktemp -d)
trap 'kill ${p:-} 2>/dev/null || true; rm -rf "$d"' EXIT
ip link set lo up
ip link add eth0 type dummy
ip addr add 192.0.2.5/24 dev eth0
ip link set eth0 up
bin=build/bloodwire-amd64
"$bin" init "$d/state" vpn.example:51820 10.33.0.0/24 -
BLOODWIRE_ADMIN_INTERFACE=eth0 BLOODWIRE_ADMIN_ALLOWED_NETWORKS=192.0.2.0/24 "$bin" serve "$d/state" & p=$!
for i in {1..50}; do
  "$bin" check "$d/state" 2>/dev/null && break
  sleep .05
done
auth() { curl --noproxy '*' -s -o /dev/null --max-time 2 -H 'Host: 127.0.0.1:51821' -w '%{http_code}' "http://$1:51821/" || true; }
[[ $(auth 192.0.2.5) == 401 ]]
[[ $(auth 10.33.0.1) == 000 ]]
echo 'PASS Docker interface binding and tunnel isolation'
NS
