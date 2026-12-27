#!/bin/bash
# Optional. Requires Docker and a local Docker daemon. No host interfaces or mounts.
set -euo pipefail
image=ghcr.io/wg-easy/wg-easy:14
docker image inspect "$image" >/dev/null || docker pull "$image"
docker image inspect --format 'wg-easy {{.Id}} image bytes {{.Size}}' "$image"
stat -c 'bloodwire executable bytes %s' bloodwire
container=$(docker run -d --rm --network none --cap-add NET_ADMIN \
    -e WG_HOST=127.0.0.1 -e WG_POST_UP=true -e WG_POST_DOWN=true "$image")
scratch=
volume=
cleanup() {
    docker rm -fv "$container" >/dev/null || true
    if [[ -n $scratch ]]; then docker rm -fv "$scratch" >/dev/null; fi
    if [[ -n $volume ]]; then docker volume rm "$volume" >/dev/null; fi
}
trap cleanup EXIT
if [[ -n ${IMAGE:-} ]]; then
    docker image inspect --format 'scratch {{.Id}} image bytes {{.Size}}' "$IMAGE"
    volume=$(docker volume create)
    docker run --rm --network none --read-only -v "$volume:/data" "$IMAGE" init /data/state 127.0.0.1:51820 10.8.0.0/24 -
    scratch=$(docker run -d --network none --read-only --cap-drop ALL --cap-add NET_ADMIN --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT --security-opt no-new-privileges -v "$volume:/data" "$IMAGE")
fi
sleep 4
pids=$(docker top "$container" -eo pid | tail -n +2 | xargs)
extra=
if [[ -n $scratch ]]; then
    docker exec "$scratch" /usr/bin/wg show bw0 listen-port | grep -qx 51820
    extra=$(docker top "$scratch" -eo pid | tail -n +2 | xargs)
fi
unshare -Urn bash -euo pipefail -s "$pids" "$extra" <<'SANDBOX'
d=$(mktemp -d)
trap 'kill ${manager:-} 2>/dev/null || true; rm -rf "$d"' EXIT
ip link set lo up
./bloodwire init "$d/s" 127.0.0.1:51820 10.8.0.0/24 -
./bloodwire serve "$d/s" & manager=$!
sleep 4
web=$(pgrep -P "$manager")
python3 - "$1" "$manager $web" "$2" <<'PY'
import os,sys,time
def sample(group):
    rss = ticks = 0
    for pid in group.split():
        fields = open(f'/proc/{int(pid)}/stat').read().split()
        rss += int(fields[23]) * os.sysconf('SC_PAGE_SIZE')
        ticks += int(fields[13]) + int(fields[14])
    return rss, ticks
groups = [g for g in sys.argv[1:] if g]
before = list(map(sample, groups))
start = time.monotonic()
time.sleep(30)
elapsed = time.monotonic() - start
for name, (rss, ticks), group in zip(['wg-easy','bloodwire','scratch'], before, groups):
    end, cpu = sample(group)
    print(name, 'RSS KiB start/end', rss//1024, end//1024, 'ticks',cpu-ticks,
          'one-core %',round(100*(cpu-ticks)/os.sysconf('SC_CLK_TCK')/elapsed, 3))
PY
SANDBOX
