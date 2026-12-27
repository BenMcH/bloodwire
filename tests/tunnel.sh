#!/bin/bash
set -euo pipefail
# Always enter fresh namespaces before running any networking command.
exec unshare -Urn bash -euo pipefail <<'SANDBOX'
umask 077
tmp=$(mktemp -d)
trap 'kill ${server:-} ${client:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
ip link set lo up
unshare -n sleep 120 & client=$!
ns() { nsenter -t "$client" -n "$@"; }
for i in {1..100}; do
    [[ $(readlink /proc/self/ns/net) != "$(readlink /proc/$client/ns/net)" ]] && break
    sleep .02
done
ns ip link set lo up
dir=$tmp/original
./bloodwire init "$dir" 127.0.0.1:51820 10.8.0.0/24 -
url=http://127.0.0.1:51821
api() { curl --noproxy '*' -fsS --max-time 5 -K "$tmp/auth" "$url/$1" "${@:2}"; }
post() { api "$1" -H 'X-Bloodwire: 1' --data-binary "$2"; }
start() {
    printf 'user = "admin:%s"\n' "$(cat "$dir/admin")" >"$tmp/auth"
    ./bloodwire serve "$dir" & server=$!
    for i in {1..100}; do
        if api api >"$tmp/api" 2>/dev/null; then return; fi
        sleep .03
    done
    exit 1
}
stop() { kill "$server"; wait "$server" || true; unset server; }
start
[[ $(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$url/api") == 401 ]]
api '' >"$tmp/home"
grep -qi bloodwire "$tmp/home"
! api add -d invalid 2>/dev/null
post add phone >/dev/null
post config phone >"$tmp/phone.conf"
post qr phone >"$tmp/qr"
grep -q '^<svg' "$tmp/qr"
if [[ ${CHECK_QR:-0} == 1 ]]; then
    rsvg-convert -w 1000 -h 1000 "$tmp/qr" >"$tmp/qr.png"
    python3 - "$tmp" <<'PYTHON'
import sys,zxingcpp
from pathlib import Path
from PIL import Image
d = Path(sys.argv[1])
code = zxingcpp.read_barcode(Image.open(d / 'qr.png'))
assert code and code.bytes == (d / 'phone.conf').read_bytes()
PYTHON
fi
ip link add client0 type wireguard
ip link set client0 netns "$client"
wg-quick strip "$tmp/phone.conf" >"$tmp/client"
ns wg setconf client0 "$tmp/client"
ns ip addr add 10.8.0.2/32 dev client0
ns ip link set client0 up
ns ip route add 10.8.0.0/24 dev client0
probe() { ns ping -nq -c 1 -W 1 10.8.0.1 >/dev/null; }
probe
api api >"$tmp/api"
python3 - "$tmp/api" "$dir/state.json" <<'PY'
import sys,json
raw=open(sys.argv[1]).read()
s=json.load(open(sys.argv[2]))
assert all(key not in raw for key in [s['privateKey'],s['peers'][0]['privateKey'],s['peers'][0]['preSharedKey']])
p=json.loads(raw)['peers'][0]
assert p['rx'] and p['tx'] and p['handshake']
PY
post add tablet >/dev/null
post pause tablet >/dev/null
[[ $(wg show bw0 peers | wc -l) -eq 1 ]]
if post config tablet >/dev/null 2>&1; then exit 1; fi
post resume tablet >/dev/null
[[ $(wg show bw0 peers | wc -l) -eq 2 ]]
[[ -f $dir/previous.1 && -f $dir/previous.2 && -f $dir/previous.3 ]]
probe
post revoke tablet >/dev/null
before=$(wg show bw0 latest-handshakes)
./bloodwire backup "$dir" "$tmp/online"
if ./bloodwire backup "$dir" "$tmp/online" 2>/dev/null; then exit 1; fi
cmp "$dir/state.json" "$tmp/online"
ns ping -q -i .1 -c 20 10.8.0.1 >"$tmp/traffic" & flow=$!
stop
probe
./bloodwire backup "$dir" "$tmp/snapshot"
start
wait "$flow"
grep -q ', 0% packet loss' "$tmp/traffic"
[[ "$before" == "$(wg show bw0 latest-handshakes)" ]]
post revoke phone >/dev/null
[[ -z $(wg show bw0 peers) ]]
if probe; then exit 1; fi
stop
ip link del bw0
dir=$tmp/restored
./bloodwire restore "$dir" "$tmp/snapshot"
start
post config phone >"$tmp/copy"
cmp "$tmp/phone.conf" "$tmp/copy"
ns wg setconf client0 "$tmp/client"
probe
stop
# A foreign interface must survive an attempted takeover.
old=$(wg show bw0 public-key)
if timeout 3 ./bloodwire serve "$tmp/original" 2>/dev/null; then exit 1; fi
[[ $(wg show bw0 public-key) == "$old" ]]
ip link del bw0
# Build an independent client config before the legacy file is imported.
PYTHONPATH=tests python3 - "$tmp" <<'PYTHON'
import sys
from legacy import write_fixture
from pathlib import Path
d=Path(sys.argv[1])
_, k=write_fixture(d)
(d/'before-import').write_text(f"""[Interface]
PrivateKey = {k.client_private}
[Peer]
PublicKey = {k.server_public}
PresharedKey = {k.preshared}
AllowedIPs = 10.8.0.0/24
Endpoint = 127.0.0.1:51820
""")
PYTHON
dir=$tmp/migrated
./bloodwire import "$dir" "$tmp/wg0.json" 127.0.0.1:51820 10.8.0.0/24 -
start
ns wg setconf client0 "$tmp/before-import"
probe
stop
cp "$dir/state.json" "$tmp/pre-upgrade"
./bloodwire enable-ipv6 "$dir" auto
cmp "$tmp/pre-upgrade" "$dir/previous.1"
./bloodwire profile "$dir" legacy-client '10.8.0.0/24,fd12::/64' '192.0.2.1,fd12::1'
start
probe
post config legacy-client >"$tmp/profile"
grep -Eq '^Address = 10.8.0.2/32, fd[0-9a-f]+:.*::2/128' "$tmp/profile"
grep -qx 'AllowedIPs = 10.8.0.0/24,fd12::/64' "$tmp/profile"
grep -qx 'DNS = 192.0.2.1,fd12::1' "$tmp/profile"
echo "PASS IPv6 upgrade, profile overrides and rolling recovery files"
echo "PASS v14 migration with unchanged client keys and foreign interface refusal"
echo "PASS kernel tunnel, authorization, redaction, stats, QR, restart, revocation and recovery"
SANDBOX
