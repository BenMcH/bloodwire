#!/bin/bash
# A disposable private namespace with no published ports and no host mounts.
set -euo pipefail
image=${IMAGE:-bloodwire:local}
volume=$(docker volume create)
server=
trap 'if [[ -n "$server" ]]; then docker rm -fv "$server" >/dev/null; fi; docker volume rm "$volume" >/dev/null' EXIT
docker run --rm --network none --read-only -v "$volume:/data" "$image" init /data/state \
    127.0.0.1:51820 10.33.0.0/24,fd42:1234::/64 - 10.33.0.1/24,fd42:1234::1/64
server=$(docker run -d --network none --read-only --cap-drop ALL --cap-add NET_ADMIN \
    --cap-add SETUID --cap-add SETGID --cap-add SYS_CHROOT --security-opt no-new-privileges \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$volume:/data" "$image")
check() {
    for i in {1..30}; do
        if docker exec "$server" /bloodwire check /data/state >/dev/null 2>&1; then return; fi
        sleep .1
    done
    docker logs "$server" >&2
    exit 1
}
check
docker run --rm -i --network "container:$server" -v "$volume:/data:ro" alpine:3.23 sh -eu <<'PROBE'
auth=$(printf 'admin:%s' "$(cat /data/state/admin)" | base64 | tr -d '\n')
printf 'POST /add HTTP/1.1\r\nHost: 127.0.0.1:51821\r\nAuthorization: Basic %s\r\nX-Bloodwire: 1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nphone' "$auth" | nc -w 5 127.0.0.1 51821 | grep -q '200 OK'
PROBE
docker restart -t 2 "$server" >/dev/null
check
docker run --rm --network "container:$server" alpine:3.23 ip addr show bw0 | grep -q "fd42:1234::1/64"
docker run --rm --network none -v "$volume:/data:ro" alpine:3.23 grep -q "fd42:1234::2" /data/state/state.json
echo 'PASS scratch startup, loopback HTTP, peer creation and restart'
