#!/bin/bash
set -euo pipefail
exec unshare -Urn bash -euo pipefail <<'SANDBOX'
umask 077
tmp=$(mktemp -d)
trap 'kill ${server:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
ip link set lo up
./bloodwire init "$tmp/s" vpn.example:51820 10.9.0.0/24,fd99::/64 - 10.9.0.1/24,fd99::1/64
python3 - "$tmp/s/state.json" <<'PY'
import json, subprocess, sys
def wg(cmd, data=''):
    return subprocess.check_output(['wg', cmd],input=data,text=True).strip()
s=json.load(open(sys.argv[1]))
for i in range(2,255):
    key=wg('genkey')
    s['peers'].append(dict(name=f'p{i}',address=f'10.9.0.{i},fd99::{i:x}',enabled=True,
        privateKey=key,publicKey=wg('pubkey',key+'\n'),preSharedKey=wg('genpsk'),allowed='',dns=''))
with open(sys.argv[1],'w') as f:
    json.dump(s,f)
PY
printf 'user = "admin:%s"\n' "$(cat "$tmp/s/admin")" >"$tmp/auth"
api(){ curl --noproxy '*' -fsS --max-time 20 -K "$tmp/auth" "http://127.0.0.1:51821/$1" "${@:2}"; }
./bloodwire serve "$tmp/s" & server=$!
for n in {1..100}; do
    if api health >/dev/null 2>&1; then break; fi
    sleep .05
done
api api >"$tmp/api"
python3 - "$tmp/api" <<'PY'
import json,sys
state=json.load(open(sys.argv[1]))
assert state['healthy'] and len(state['peers'])==253
PY
[[ $(wg show bw0 peers | wc -l) == 253 ]]
if api add -H 'X-Bloodwire: 1' -d overflow >/dev/null 2>&1; then exit 1; fi
api revoke -H 'X-Bloodwire: 1' -d p120 >/dev/null
[[ $(wg show bw0 peers | wc -l) == 252 ]]
api add -H 'X-Bloodwire: 1' -d replacement >/dev/null
api health >/dev/null
[[ $(wg show bw0 peers | wc -l) == 253 ]]
echo "PASS 253 dual-stack peers, multipart read/write, capacity, removal and address reuse"
SANDBOX
