#!/bin/bash
set -euo pipefail
# Always enter fresh user and network namespaces before any networking command.
exec unshare -Urn bash -euo pipefail <<'SANDBOX'
umask 077
tmp=$(mktemp -d)
server=
trap 'kill ${server:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
ip link set lo up

dir=$tmp/state
./bloodwire init "$dir" 127.0.0.1:51820 10.8.0.0/24 -
url=http://127.0.0.1:51821
printf 'user = "admin:%s"\n' "$(cat "$dir/admin")" >"$tmp/auth"
printf 'user = "admin:%064d"\n' 0 >"$tmp/badauth"

api() { curl --noproxy '*' -fsS --max-time 5 -K "$tmp/auth" "$url/$1" "${@:2}"; }
post() { api "$1" -H 'X-Bloodwire: 1' --data-binary "$2"; }
code() { curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' "$@"; }
post_code() { code -K "$tmp/auth" -H 'X-Bloodwire: 1' --data-binary "$2" "$url/$1"; }
invalid_post() {
    local path=$1 body=$2 status
    cp "$dir/state.json" "$tmp/before-invalid"
    status=$(post_code "$path" "$body")
    [[ $status =~ ^4[0-9][0-9]$ ]]
    cmp "$tmp/before-invalid" "$dir/state.json"
}

start() {
    ./bloodwire serve "$dir" & server=$!
    for i in {1..100}; do
        if api api >"$tmp/api" 2>/dev/null; then return; fi
        sleep .03
    done
    exit 1
}
stop() { kill "$server"; wait "$server" || true; unset server; }
start

# Authentication and request-forgery gates cover health and every admin action.
# Keep failed attempts below the server's short authentication backoff window.
[[ $(code "$url/api") == 401 ]]
[[ $(code -K "$tmp/badauth" "$url/health") == 401 ]]
[[ $(code -K "$tmp/badauth" -H 'X-Bloodwire: 1' --data-binary x "$url/settings") == 401 ]]
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
for path in rotate rename settings backup reconcile; do
    [[ $(code --data-binary x "$url/$path") == 401 ]]
    [[ $(code -K "$tmp/auth" --data-binary x "$url/$path") == 403 ]]
done

api api >"$tmp/api"
python3 - "$tmp/api" "$dir/state.json" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
a = json.loads(raw)
s = json.load(open(sys.argv[2]))
assert type(a['listen']) is int and a['listen'] == 51820
assert type(a['healthy']) is bool and a['healthy'] is True
assert a['endpoint'] == '127.0.0.1:51820'
secrets = [s['privateKey']] + [k for p in s['peers'] for k in (p['privateKey'], p['preSharedKey'])]
assert all(x not in raw for x in secrets)
PY

post add phone >/dev/null
post config phone >"$tmp/old.conf"
cp "$dir/state.json" "$tmp/before-rotate.json"
post rotate phone >/dev/null
cp "$dir/state.json" "$tmp/after-rotate.json"
api api >"$tmp/api.rotated"
post config phone >"$tmp/rotated.conf"
wg show bw0 peers >"$tmp/kernel-peers"
python3 - "$tmp/old.conf" "$tmp/rotated.conf" "$tmp/api.rotated" \
    "$tmp/before-rotate.json" "$tmp/after-rotate.json" "$tmp/kernel-peers" <<'PY'
import json, sys

def fields(path):
    result = {}
    for line in open(path):
        if '=' in line:
            key, value = line.split('=', 1)
            result[key.strip()] = value.strip()
    return result

old, new = fields(sys.argv[1]), fields(sys.argv[2])
# Client configs reference the unchanged server key. Derive the peer key independently.
import subprocess
assert old['PublicKey'] == new['PublicKey']
for cfg in (old,new):
    cfg['peer'] = subprocess.check_output(['wg','pubkey'], input=cfg['PrivateKey']+'\n', text=True).strip()
for key in ('PrivateKey', 'PresharedKey', 'peer'):
    assert old[key] and old[key] != new[key]
assert old['Address'] == new['Address']
a = json.load(open(sys.argv[3]))
peer_api = next(p for p in a['peers'] if p['name'] == 'phone')
assert peer_api['address'] + '/32' == old['Address']
assert peer_api['publicKey'] == new['peer']
before = json.load(open(sys.argv[4]))['peers'][0]
after = json.load(open(sys.argv[5]))['peers'][0]
assert before['name'] == after['name'] == 'phone'
assert before['address'] == after['address']
assert before['publicKey'] == old['peer'] and after['publicKey'] == new['peer']
assert before['privateKey'] != after['privateKey']
assert before['preSharedKey'] != after['preSharedKey']
peers = open(sys.argv[6]).read().split()
assert old['peer'] not in peers and new['peer'] in peers
PY
invalid_post rotate missing
invalid_post rotate 'bad/name'

python3 - "$tmp/api.rotated" "$tmp/rename.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
p = next(x for x in a['peers'] if x['name'] == 'phone')
json.dump({'publicKey': p['publicKey'], 'name': 'laptop'}, open(sys.argv[2], 'w'))
PY
post rename "$(<"$tmp/rename.json")" >/dev/null
api api >"$tmp/api.renamed"
post config laptop >"$tmp/renamed.conf"
cmp "$tmp/rotated.conf" "$tmp/renamed.conf"
python3 - "$tmp/api.renamed" "$tmp/api.rotated" <<'PY'
import json, sys
new = json.load(open(sys.argv[1]))
old = json.load(open(sys.argv[2]))
assert not any(p['name'] == 'phone' for p in new['peers'])
p = next(p for p in new['peers'] if p['name'] == 'laptop')
q = next(p for p in old['peers'] if p['name'] == 'phone')
assert p['publicKey'] == q['publicKey'] and p['address'] == q['address']
PY
if post config phone >/dev/null 2>&1; then exit 1; fi

post add tablet >/dev/null
python3 - "$tmp/api.renamed" "$dir/state.json" "$tmp/rename-dup.json" \
    "$tmp/rename-bad.json" <<'PY'
import json, sys
api = json.load(open(sys.argv[1]))
state = json.load(open(sys.argv[2]))
laptop = next(p for p in state['peers'] if p['name'] == 'laptop')
tablet = next(p for p in state['peers'] if p['name'] == 'tablet')
json.dump({'publicKey': tablet['publicKey'], 'name': 'laptop'}, open(sys.argv[3], 'w'))
json.dump({'publicKey': laptop['publicKey'], 'name': 'bad/name'}, open(sys.argv[4], 'w'))
PY
invalid_post rename "$(<"$tmp/rename-dup.json")"
invalid_post rename "$(<"$tmp/rename-bad.json")"
invalid_post rename '{"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","name":"other"}'
invalid_post rename '{"publicKey":'

post settings '{"endpoint":"vpn.example.test:51822","listen":51830,"allowed":"10.8.0.0/24,192.168.50.0/24","dns":"192.168.50.1"}' >/dev/null
[[ $(wg show bw0 listen-port) == 51830 ]]
api api >"$tmp/api.settings"
python3 - "$tmp/api.settings" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a['endpoint'] == 'vpn.example.test:51822'
assert a['allowed'] == '10.8.0.0/24,192.168.50.0/24'
assert a['dns'] == '192.168.50.1'
assert type(a['listen']) is int and a['listen'] == 51830
assert type(a['healthy']) is bool and a['healthy'] is True
PY
post config laptop >"$tmp/settings.conf"
grep -qx 'Endpoint = vpn.example.test:51822' "$tmp/settings.conf"
grep -qx 'AllowedIPs = 10.8.0.0/24,192.168.50.0/24' "$tmp/settings.conf"
grep -qx 'DNS = 192.168.50.1' "$tmp/settings.conf"

# A port owned by another socket must never become the persisted listener.
ip link add busy type wireguard
wg set busy listen-port 51831
ip link set busy up
invalid_post settings '{"endpoint":"vpn.example.test:51831","listen":51831,"allowed":"10.8.0.0/24","dns":"-"}'
[[ $(wg show bw0 listen-port) == 51830 ]]
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
ip link del busy

invalid_settings=(
    '{"endpoint":'
    '{"endpoint":"127.0.0.1:51820","listen":"51820","allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":true,"allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":0,"allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":65536,"allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":-1,"allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1","listen":51820,"allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:70000","listen":51820,"allowed":"10.8.0.0/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":51820,"allowed":"192.168.50.1/24","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":51820,"allowed":"bad","dns":"-"}'
    '{"endpoint":"127.0.0.1:51820","listen":51820,"allowed":"10.8.0.0/24","dns":"not-an-ip"}'
    '{"endpoint":"127.0.0.1:51820","listen":51820,"allowed":"10.8.0.0/24","dns":""}'
    '{"endpoint":"127.0.0.1:51820","allowed":"10.8.0.0/24","dns":"-"}'
)
for body in "${invalid_settings[@]}"; do
    invalid_post settings "$body"
    [[ $(wg show bw0 listen-port) == 51830 ]]
done
api api >"$tmp/api.settings-after-invalid"
cmp "$tmp/api.settings" "$tmp/api.settings-after-invalid"

backup_name=$(post backup create)
[[ -n $backup_name ]]
[[ $backup_name != */* && $backup_name != . && $backup_name != .. ]]
[[ $backup_name =~ ^[A-Za-z0-9._-]+$ ]]
[[ -f "$dir/$backup_name" && ! -L "$dir/$backup_name" ]]
[[ $(stat -c %a "$dir/$backup_name") == 600 ]]
cmp "$dir/state.json" "$dir/$backup_name"
ls -1 "$dir" >"$tmp/files-before-invalid-backup"
invalid_post backup restore
invalid_post backup '../escape'
invalid_post backup ''
ls -1 "$dir" >"$tmp/files-after-invalid-backup"
cmp "$tmp/files-before-invalid-backup" "$tmp/files-after-invalid-backup"

[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
wg set bw0 listen-port 51899
[[ $(wg show bw0 listen-port) == 51899 ]]
[[ $(code -K "$tmp/auth" "$url/health") != 200 ]]
api api >"$tmp/api.drift"
python3 - "$tmp/api.drift" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert type(a['healthy']) is bool and a['healthy'] is False
assert type(a['listen']) is int and a['listen'] == 51830
PY
invalid_post reconcile noop
[[ $(wg show bw0 listen-port) == 51899 ]]
[[ $(code -K "$tmp/auth" "$url/health") != 200 ]]
cp "$dir/state.json" "$tmp/before-reconcile"
post reconcile apply >/dev/null
cmp "$tmp/before-reconcile" "$dir/state.json"
[[ $(wg show bw0 listen-port) == 51830 ]]
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
api api >"$tmp/api.repaired"
python3 - "$tmp/api.repaired" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert type(a['healthy']) is bool and a['healthy'] is True
assert type(a['listen']) is int and a['listen'] == 51830
PY

ip addr del 10.8.0.1/24 dev bw0
[[ $(code -K "$tmp/auth" "$url/health") == 503 ]]
post reconcile apply >/dev/null
ip link set bw0 down
[[ $(code -K "$tmp/auth" "$url/health") == 503 ]]
post reconcile apply >/dev/null
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
./bloodwire check "$dir"
# Sudden manager death leaves the kernel link intact and restart revalidates it.
kill -KILL "$server"
wait "$server" 2>/dev/null || true
unset server
[[ $(wg show bw0 listen-port) == 51830 ]]
start
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
[[ $(code -K "$tmp/auth" -H 'Origin: https://example.org' -H 'X-Bloodwire: 1' --data-binary phone "$url/add") == 403 ]]
for i in {1..12}; do status=$(code -K "$tmp/badauth" "$url/health"); done
[[ $status == 429 ]]
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
stop
./bloodwire reset-admin "$dir"
cp "$tmp/auth" "$tmp/oldauth"
printf 'user = "admin:%s"\n' "$(cat "$dir/admin")" >"$tmp/auth"
start
[[ $(code -K "$tmp/oldauth" "$url/health") == 401 ]]
stop

# A user-chosen password is stored as an Argon2id hash and used for login.
# Start the second manager in the same namespace without the first owner's link.
ip link del bw0
chosen=$tmp/chosen
BLOODWIRE_ADMIN_PASSWORD='correct-horse-battery-staple' ./bloodwire init "$chosen" 127.0.0.1:51820 10.8.0.0/24 -
grep -Eq '^\$argon2id\$' "$chosen/admin"
dir=$chosen
printf 'user = "admin:%s"\n' 'correct-horse-battery-staple' >"$tmp/auth"
printf 'user = "admin:%s"\n' 'wrong-password-123' >"$tmp/chosenbad"
start
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
[[ $(code -K "$tmp/chosenbad" "$url/health") == 401 ]]
stop
BLOODWIRE_ADMIN_PASSWORD='a-second-strong-password' ./bloodwire reset-admin "$chosen"
grep -Eq '^\$argon2id\$' "$chosen/admin"
cp "$tmp/auth" "$tmp/oldauth"
printf 'user = "admin:%s"\n' 'a-second-strong-password' >"$tmp/auth"
start
[[ $(code -K "$tmp/oldauth" "$url/health") == 401 ]]
[[ $(code -K "$tmp/auth" "$url/health") == 200 ]]
stop
if BLOODWIRE_ADMIN_PASSWORD=short ./bloodwire init "$tmp/short" 127.0.0.1:51820 10.8.0.0/24 - 2>/dev/null; then exit 1; fi

# Dashboard source networks, bind address and Host header policy.
BLOODWIRE_ADMIN_ALLOWED_NETWORKS=198.51.100.0/24 ./bloodwire serve "$chosen" & server=$!
for i in {1..100}; do
    status=$(code -K "$tmp/auth" "$url/health" 2>/dev/null || true)
    [[ $status == 403 ]] && break
    sleep .03
done
[[ $status == 403 ]]
stop
BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.0/8,192.0.2.0/24,::1/128 ./bloodwire serve "$chosen" & server=$!
for i in {1..100}; do
    status=$(code -K "$tmp/auth" "$url/health" 2>/dev/null || true)
    [[ $status == 200 ]] && break
    sleep .03
done
[[ $status == 200 ]]
[[ $(code -K "$tmp/auth" -H 'Host: 198.51.100.5:51821' "$url/health") == 403 ]]
[[ $(code -K "$tmp/auth" -H 'Host: 192.0.2.5:51821' "$url/health") == 200 ]]
stop
BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.0/8 BLOODWIRE_ADMIN_HOSTS=vpn.example.test ./bloodwire serve "$chosen" & server=$!
for i in {1..100}; do
    status=$(code -K "$tmp/auth" -H 'Host: vpn.example.test:51821' "$url/health" 2>/dev/null || true)
    [[ $status == 200 ]] && break
    sleep .03
done
[[ $status == 200 ]]
[[ $(code -K "$tmp/auth" -H 'Host: other.example.test:51821' "$url/health") == 403 ]]
stop
if env -u BLOODWIRE_ADMIN_ALLOWED_NETWORKS BLOODWIRE_ADMIN_BIND=0.0.0.0 ./bloodwire serve "$chosen" 2>/dev/null; then exit 1; fi
if BLOODWIRE_ADMIN_BIND=0.0.0.0 BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.1/24 ./bloodwire serve "$chosen" 2>/dev/null; then exit 1; fi
BLOODWIRE_ADMIN_BIND=0.0.0.0 BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.0/8 ./bloodwire serve "$chosen" & server=$!
for i in {1..100}; do
    status=$(code -K "$tmp/auth" "$url/health" 2>/dev/null || true)
    [[ $status == 200 ]] && break
    sleep .03
done
[[ $status == 200 ]]
stop
echo "PASS admin authentication, rotate, rename, settings, backup and health"
echo "PASS chosen admin password, hashing and reset"
echo "PASS dashboard source networks, bind policy and Host validation"
echo "PASS malformed admin requests rejected without state changes"
echo "PASS health drift detection and reconcile repair"
SANDBOX
