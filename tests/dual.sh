#!/bin/bash
set -euo pipefail

run_dual() {
    local mode=$1 allowed=$2 server_addresses=$3 ping4=$4 ping6=$5 endpoint=${6:-127.0.0.1:51820}
    (
        set -euo pipefail
        umask 077
        tmp=$(mktemp -d)
        server=
        client=
        trap 'kill ${server:-} ${client:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT

        ip link set lo up
        unshare -n sleep 120 & client=$!
        ns() { nsenter -t "$client" -n "$@"; }
        for i in {1..100}; do
            [[ $(readlink /proc/self/ns/net) != "$(readlink "/proc/$client/ns/net")" ]] && break
            sleep .02
        done
        [[ $(readlink /proc/self/ns/net) != "$(readlink "/proc/$client/ns/net")" ]]
        ns ip link set lo up

        dir=$tmp/server
        ./bloodwire init "$dir" "$endpoint" "$allowed" - "$server_addresses" 51820
        url=http://127.0.0.1:51821
        api() { curl --noproxy '*' -fsS --max-time 5 -K "$tmp/auth" "$url/$1" "${@:2}"; }
        post() { api "$1" -H 'X-Bloodwire: 1' --data-binary "$2"; }

        printf 'user = "admin:%s"\n' "$(cat "$dir/admin")" >"$tmp/auth"
        ./bloodwire serve "$dir" & server=$!
        ready=0
        for i in {1..100}; do
            if api api >/dev/null 2>&1; then ready=1; break; fi
            sleep .03
        done
        [[ $ready == 1 ]]

        post add phone >/dev/null
        post config phone >"$tmp/phone.conf"

        python3 - "$tmp/phone.conf" "$mode" "$endpoint" <<'PY'
import ipaddress
import sys
from pathlib import Path

path, mode, endpoint = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
sections = []
current = None
for raw in path.read_text().splitlines():
    line = raw.strip()
    if not line or line.startswith('#') or line.startswith(';'):
        continue
    if line.startswith('[') and line.endswith(']'):
        current = line[1:-1].strip()
        sections.append((current, {}))
        if len(sections) > 2:
            raise SystemExit('unexpected config section')
        continue
    if current is None or '=' not in line:
        raise SystemExit('invalid config line')
    key, value = (part.strip() for part in line.split('=', 1))
    data = sections[-1][1]
    data.setdefault(key, []).append(value)

if [name for name, _ in sections] != ['Interface', 'Peer']:
    raise SystemExit(f'unexpected sections: {[name for name, _ in sections]}')
iface, peer = sections[0][1], sections[1][1]

def values(data, key):
    out = []
    for value in data.get(key, []):
        out.extend(part.strip() for part in value.split(',') if part.strip())
    return out

if len(iface.get('PrivateKey', [])) != 1 or not iface['PrivateKey'][0]:
    raise SystemExit('missing Interface PrivateKey')
if len(peer.get('PublicKey', [])) != 1 or not peer['PublicKey'][0]:
    raise SystemExit('missing Peer PublicKey')
if len(peer.get('PresharedKey', [])) != 1 or not peer['PresharedKey'][0]:
    raise SystemExit('missing Peer PresharedKey')
if peer.get('Endpoint') != [endpoint]:
    raise SystemExit(f'unexpected Endpoint: {peer.get("Endpoint")}')

addresses = [ipaddress.ip_interface(x) for x in values(iface, 'Address')]
allowed = [ipaddress.ip_network(x, strict=True) for x in values(peer, 'AllowedIPs')]

if mode == 'dual':
    if len(addresses) != 2 or {str(a.ip) for a in addresses} != {'10.33.0.2', 'fd42:1234::2'}:
        raise SystemExit(f'unexpected dual-stack Address: {addresses}')
    if len(allowed) != 2 or {str(n) for n in allowed} != {'10.33.0.0/24', 'fd42:1234::/64'}:
        raise SystemExit(f'unexpected dual-stack AllowedIPs: {allowed}')
elif mode == 'ipv6':
    if len(addresses) != 1 or addresses[0].version != 6 or str(addresses[0].ip) != 'fd42:99::2':
        raise SystemExit(f'unexpected IPv6-only Address: {addresses}')
    if len(allowed) != 1 or allowed[0].version != 6 or str(allowed[0]) != 'fd42:99::/64':
        raise SystemExit(f'unexpected IPv6-only AllowedIPs: {allowed}')
else:
    raise SystemExit(f'unknown mode: {mode}')

path.with_name('addresses').write_text(''.join(f'{a}\n' for a in addresses))
path.with_name('allowed').write_text(''.join(f'{n}\n' for n in allowed))
PY

        if [[ $mode == dual ]]; then
            ip -4 -o addr show dev bw0 | grep -Eq 'inet 10\.33\.0\.1/24 '
            ip -6 -o addr show dev bw0 | grep -Eq 'inet6 fd42:1234::1/64 '
        else
            if ip -4 -o addr show dev bw0 | grep -q ' inet '; then exit 1; fi
            ip -6 -o addr show dev bw0 | grep -Eq 'inet6 fd42:99::1/64 '
        fi
        [[ $(wg show bw0 listen-port) == 51820 ]]

        ip link add client0 type wireguard
        ip link set client0 netns "$client"
        wg-quick strip "$tmp/phone.conf" >"$tmp/wg.conf"
        ns wg setconf client0 "$tmp/wg.conf"
        while IFS= read -r addr; do
            [[ -n $addr ]] || continue
            ns ip addr add "$addr" dev client0
        done <"$tmp/addresses"
        ns ip link set client0 up
        while IFS= read -r cidr; do
            [[ -n $cidr ]] || continue
            if [[ $cidr == *:* ]]; then
                ns ip -6 route replace "$cidr" dev client0
            else
                ns ip route replace "$cidr" dev client0
            fi
        done <"$tmp/allowed"

        if [[ $mode == ipv6 ]]; then
            if ns ip -4 -o addr show dev client0 | grep -q ' inet '; then exit 1; fi
        fi

        probe4() { ns ping -4 -nq -c 1 -W 1 "$1" >/dev/null 2>&1; }
        probe6() { ns ping -6 -nq -c 1 -W 1 "$1" >/dev/null 2>&1; }

        if [[ -n $ping4 ]]; then probe4 "$ping4"; fi
        probe6 "$ping6"

        ns wg show client0 endpoints | cut -f2 | grep -Fxq "$endpoint"
        if [[ $endpoint == 127.* ]]; then
            wg show bw0 endpoints | grep -Eq '[[:space:]]127[.]0[.]0[.]1:[0-9]+$'
        else
            wg show bw0 endpoints | grep -Fq '[::1]:'
        fi
        post policy phone >"$tmp/policy"
        python3 - "$tmp/policy" <<'POLICY'
import json,sys
data=json.load(open(sys.argv[1]))
assert set(data) == {"allowed","dns","publicKey"}
data.update(allowed="0.0.0.0/0,::/0",dns="fd42::1,192.0.2.1")
open(sys.argv[1],"w").write(json.dumps(data))
POLICY
        post profile "$(cat "$tmp/policy")" >/dev/null
        post config phone >"$tmp/updated"
        grep -qx 'AllowedIPs = 0.0.0.0/0,::/0' "$tmp/updated"
        grep -qx 'DNS = fd42::1,192.0.2.1' "$tmp/updated"
        if post profile "$(sed 's@::/0@::/129@' "$tmp/policy")" >/dev/null 2>&1; then exit 1; fi
        post config phone >"$tmp/unchanged"
        cmp "$tmp/updated" "$tmp/unchanged"
        [[ $(wg show bw0 latest-handshakes | awk '{print $2}') != 0 ]]

        post revoke phone >/dev/null
        [[ -z $(wg show bw0 peers) ]]
        if post config phone >/dev/null 2>&1; then exit 1; fi
        if [[ -n $ping4 ]]; then
            if probe4 "$ping4"; then exit 1; fi
        fi
        if probe6 "$ping6"; then exit 1; fi

        kill "$server"
        wait "$server" || true
        server=
    )
}

cd "$(dirname "$0")/.."
export -f run_dual
unshare -Urn bash -euo pipefail -c 'run_dual dual 10.33.0.0/24,fd42:1234::/64 10.33.0.1/24,fd42:1234::1/64 10.33.0.1 fd42:1234::1'
unshare -Urn bash -euo pipefail -c 'run_dual ipv6 fd42:99::/64 fd42:99::1/64 "" fd42:99::1'
unshare -Urn bash -euo pipefail -c 'run_dual dual 10.33.0.0/24,fd42:1234::/64 10.33.0.1/24,fd42:1234::1/64 10.33.0.1 fd42:1234::1 "[::1]:51820"'
echo "PASS IPv4 and IPv6 endpoints, dual-stack and IPv6-only traffic, route overrides and revocation"
