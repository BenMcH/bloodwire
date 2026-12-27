# Deployment and operations

Keep any existing VPN separate while evaluating Bloodwire. Run one manager per network namespace, and make sure the host kernel supports WireGuard before starting. The main [README](../README.md) has the short image-first setup; this file collects the detailed Compose, Docker, and native service notes.

## Docker Compose

The published image is `ghcr.io/benmch/bloodwire:0.2` (also `:0.2.1`, `:latest`, and per-commit architecture tags) for Linux amd64 and arm64. It is a scratch filesystem containing only the statically linked `/bloodwire` executable and `/data`. There is no shell, dynamic loader, `wg`, or `ip`.

[compose.yaml](../compose.yaml):

- publishes only `51820:51820/udp` and binds the dashboard to host loopback at `127.0.0.1:51821:51821/tcp`;
- sets `BLOODWIRE_ADMIN_BIND=eth0` so the container's HTTP child listens on the Docker bridge interface, which the loopback-only host port mapping can reach;
- sets `BLOODWIRE_ADMIN_ALLOWED_NETWORKS` to private and loopback CIDRs by default, overridable with an environment variable or `.env`;
- runs read-only with `NET_ADMIN`, `SETUID`, `SETGID`, and `SYS_CHROOT`, `no-new-privileges`, and IPv6 enabled in the container;
- stores all state in the named `state` volume mounted at `/data`;
- checks `/bloodwire check /data/state` every 30 seconds.

The admin listener binds `127.0.0.1` by default, `eth0` in Compose, or any IPv4 address/`0.0.0.0` you configure. A non-loopback bind requires an explicit CIDR allowlist. Requests from other source networks are rejected before authentication, and `Host` must be `localhost`/`127.0.0.1`, an IP inside an allowed network, or listed in `BLOODWIRE_ADMIN_HOSTS`.

Download the Compose file and initialize with your chosen admin password. It must be 8–128 characters; only the short-lived `init` container receives the environment variable, and the stored credential is an Argon2id hash.

```sh
curl -fsSLO https://raw.githubusercontent.com/BenMcH/bloodwire/main/compose.yaml

printf 'Admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD

docker compose run --rm --no-deps -e BLOODWIRE_ADMIN_PASSWORD bloodwire init \
  /data/state vpn.example.org:51820 10.8.0.0/24 -

unset BLOODWIRE_ADMIN_PASSWORD
docker compose up -d --wait
```

Sign in at <http://127.0.0.1:51821> as `admin`. For remote administration, tunnel host loopback over SSH; do not add a public TCP mapping.

```sh
ssh -N -L 127.0.0.1:51821:127.0.0.1:51821 user@server
```

If you change the public UDP port, update the `ports:` mapping. If you change the local listen port from 51820, keep the container-side port consistent. Re-running `init` against an existing state directory fails safely. To reset a forgotten password with the stack stopped:

```sh
docker compose stop
printf 'New admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD
docker compose run --rm --no-deps -e BLOODWIRE_ADMIN_PASSWORD bloodwire \
  reset-admin /data/state
unset BLOODWIRE_ADMIN_PASSWORD
docker compose start
```

Docker Desktop and some rootless or user-namespace setups do not expose the kernel WireGuard interface or required capabilities in the same way as a Linux Docker daemon. Verify with `docker compose exec bloodwire /bloodwire check /data/state` and an isolated client before cutover.

### Dashboard access control

| Variable | Behavior |
|---|---|
| `BLOODWIRE_ADMIN_BIND` | IPv4 bind address, `eth0`, or `0.0.0.0`. Defaults to `127.0.0.1`. The legacy `BLOODWIRE_ADMIN_INTERFACE=eth0` is accepted as a fallback. |
| `BLOODWIRE_ADMIN_ALLOWED_NETWORKS` | Comma-separated IPv4/IPv6 CIDRs allowed to connect. Required for a non-loopback bind; invalid CIDRs or missing config fail startup. Defaults to loopback for a loopback bind. |
| `BLOODWIRE_ADMIN_HOSTS` | Optional comma-separated hostnames accepted in the HTTP `Host` header. Entries may include a port (`vpn.example.org:51821`) or just the hostname. `localhost`, `127.0.0.1`, `[::1]`, and IP literals inside allowed networks are accepted automatically. |

To allow only VPN clients, bind all interfaces in the container, allow the tunnel subnet, and remove the published TCP port:

```sh
docker run ... \
  -e BLOODWIRE_ADMIN_BIND=0.0.0.0 \
  -e BLOODWIRE_ADMIN_ALLOWED_NETWORKS=10.8.0.0/24 \
  ... -p 51820:51820/udp ghcr.io/benmch/bloodwire:0.2
```

VPN clients then use `http://10.8.0.1:51821`. The admin listener is IPv4; IPv6-only tunnel clients should use a published host port instead. To expose the dashboard to a LAN through Docker, bind the published port to the host LAN address (`-p 192.168.1.10:51821:51821/tcp` or an explicit firewall boundary) and set `BLOODWIRE_ADMIN_ALLOWED_NETWORKS=192.168.1.0/24` plus `BLOODWIRE_ADMIN_HOSTS` for any DNS names. Keep TLS at a reverse proxy or use SSH; Basic auth over plain HTTP should stay on trusted links. The HTTP worker still checks `Origin` against `Host` and rate-limits failed logins.

### Updating

```sh
docker compose pull
docker compose up -d --wait
```

Restarting or replacing the manager does not tear down `bw0` or drop established WireGuard sessions. Existing clients keep their handshake and continue passing traffic.

### Backup and restore

Named backups are written inside `/data` with owner-only permissions. They contain all VPN private keys in plaintext, so move them off-host promptly and encrypt them.

```sh
docker compose exec bloodwire /bloodwire backup /data/state /data/backup.json
docker compose cp bloodwire:/data/backup.json ./bloodwire-backup.json
docker compose exec bloodwire /bloodwire check /data/state
```

`backup` snapshots one published generation, validates it, and refuses to overwrite an existing file. Each successful edit also keeps three rolling generations (`previous.1` through `previous.3`) in the state directory; they share the same disk and are not off-host backups.

Restore validates a backup into a fresh directory and creates a random admin password file for compatibility. Keep the original volume until the recovered instance is verified, and do not leave two owners of `bw0` running. Set a new password on the fresh volume with `reset-admin` before serving it.

```sh
docker compose down
docker volume create bloodwire-recovered

docker run --rm --network none --read-only \
  -v bloodwire-recovered:/data \
  -v "$PWD/bloodwire-backup.json:/backup.json:ro" \
  ghcr.io/benmch/bloodwire:0.2 restore /data/state /backup.json

printf 'Recovered admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD
docker run --rm --network none --read-only -v bloodwire-recovered:/data \
  -e BLOODWIRE_ADMIN_PASSWORD ghcr.io/benmch/bloodwire:0.2 \
  reset-admin /data/state
unset BLOODWIRE_ADMIN_PASSWORD

docker run -d --name bloodwire-recovered --restart unless-stopped \
  --read-only --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID \
  --cap-add SETGID --cap-add SYS_CHROOT --security-opt no-new-privileges \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -e BLOODWIRE_ADMIN_BIND=eth0 \
  -e BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 \
  -v bloodwire-recovered:/data -p 51820:51820/udp \
  -p 127.0.0.1:51821:51821/tcp \
  ghcr.io/benmch/bloodwire:0.2 serve /data/state
```

A surviving `bw0` owned by a different state directory is deliberately refused; start recovery in a clean network namespace or remove the old instance first. Older backups can reauthorize revoked peers; review before serving. Restore validation rejects malformed archives, invalid keys, and ownership mismatches before writing state. Files are created atomically in a mode-0700 directory.

## Direct Docker run

The image-first quick start in the main README uses this path. It sets `BLOODWIRE_ADMIN_PASSWORD` only on the ephemeral `init` container (or `reset-admin`), and runs the service with:

- `--read-only`, `--cap-drop ALL`, and only `NET_ADMIN`, `SETUID`, `SETGID`, `SYS_CHROOT`;
- `--security-opt no-new-privileges`;
- `BLOODWIRE_ADMIN_BIND=eth0`, `BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`, and `-p 127.0.0.1:51821:51821/tcp`; change the bind/allowlist and host port mapping to allow LAN, VPN, or other networks;
- `-p 51820:51820/udp` for WireGuard;
- the named `bloodwire-data` volume at `/data`.

The server never needs `BLOODWIRE_ADMIN_PASSWORD`; it reads the stored hash from `/data/state/admin`. The variable is scrubbed at startup when not consumed by `init` or `reset-admin`, so it does not reach the unprivileged web child.

To back up a running container, use `docker exec bloodwire /bloodwire backup /data/state /data/backup.json`, then copy the file out with `docker cp`. To inspect the generated password fallback on an old deployment, copy `/data/state/admin` privately; new deployments should choose a password instead.

If you want the older loopback-only container listener (no published TCP port), omit `BLOODWIRE_ADMIN_BIND`, `BLOODWIRE_ADMIN_ALLOWED_NETWORKS`, and the `-p 127.0.0.1:51821:51821/tcp` flag. The dashboard then listens only on container loopback with loopback-only access, and a trusted local relay can reach it:

```sh
pid=$(docker inspect -f '{{.State.Pid}}' bloodwire)
test "$pid" -gt 1 && socat TCP4-LISTEN:51821,bind=127.0.0.1,reuseaddr,fork \
  "EXEC:nsenter -t $pid -n socat STDIO TCP4:127.0.0.1:51821"
```

## Building the image

`make image` stages the Blood musl archive and embedded frontend before Docker builds the local `bloodwire:local` amd64 image. `make static` extracts the resulting executable to `build/bloodwire-amd64` with its SHA-256 file. Use `ARCH=arm64 IMAGE=bloodwire:arm64` on an arm64-capable builder; the release workflow builds and tests both architectures natively on GitHub runners.

The build pins the Alpine base digest in [Dockerfile](../Dockerfile) and checks the upstream source hashes in [sources.sha256](../sources.sha256). Alpine package revisions follow the 3.23 repositories.

```sh
make test-image     # isolated image smoke test
make test-static    # full isolated tests against the static Netlink executable
```

The scratch executable uses direct Netlink and rejects `BLOODWIRE_BACKEND=tools`. `bloodwire check DIR` verifies stored configuration against the owned kernel interface and does not start the web process.

## Native binary and systemd

Release archives contain static `bloodwire-amd64` and `bloodwire-arm64` executables. `make static` reproduces amd64 (or `make static ARCH=arm64`); `make netlink` builds a dynamic Netlink executable for local development. The default `make` build uses system `wg` and `ip` tools and needs libmicrohttpd, libqrencode, libsodium, and their development headers.

The [systemd unit](bloodwire.service) expects a root-owned executable in `/usr/local/bin` and an initialized `/var/lib/bloodwire` directory. It needs access to the host network namespace and manages `bw0` there. Validate on a dedicated VM before enabling it. The unit leaves interface teardown to the administrator; stop the manager before offline CLI changes. The unit file has been syntax-checked but not exercised by an automated boot test.

```sh
sudo install -m 0755 bloodwire-amd64 /usr/local/bin/bloodwire
sudo install -d -m 0700 /var/lib/bloodwire

printf 'Admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD
sudo --preserve-env=BLOODWIRE_ADMIN_PASSWORD /usr/local/bin/bloodwire \
  init /var/lib/bloodwire vpn.example.org:51820 10.8.0.0/24 -
unset BLOODWIRE_ADMIN_PASSWORD

sudo cp deploy/bloodwire.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bloodwire
```

The native admin listener defaults to `127.0.0.1:51821`; sign in as `admin` with the password chosen at init. To serve the dashboard to specific networks, set `BLOODWIRE_ADMIN_BIND` and `BLOODWIRE_ADMIN_ALLOWED_NETWORKS` (and `BLOODWIRE_ADMIN_HOSTS` for DNS names) in the systemd unit's environment or a root-owned drop-in; a non-loopback bind refuses to start without an allowlist. Keep the defaults loopback-only and use SSH forwarding or a trusted encrypted proxy for remote access. Without `BLOODWIRE_ADMIN_PASSWORD`, `init` writes a generated 64-character password to the owner-only `admin` file for backward compatibility.

## Operating the manager

Authenticated `GET /health` returns 200 when `bw0` is up with its expected addresses and MTU, and the kernel server public key, port, active peer identities, and host routes match desired state. It returns 503 on drift. It does not compare preshared keys, test reachability, or inspect forwarding policy. Authenticated `POST /reconcile` with body `apply` and header `X-Bloodwire: 1` reapplies state after an ownership check; unmanaged peers on the owned link are removed. The manager never silently adopts a foreign `bw0`.

Use `bloodwire reset-admin DIR` (or the image equivalent) with the service stopped and `BLOODWIRE_ADMIN_PASSWORD` set to replace the password. The new credential is stored as a libsodium Argon2id hash; the old password stops working on restart. Without the variable, `reset-admin` falls back to writing a generated 64-character password in `admin`. The HTTP worker rejects mismatched browser origins and returns 429 after ten failed logins per 30-second window; a correct password still works. Keep SSH or another trusted encrypted access boundary in front of the listener.

The single admin can pause or resume peers (removing or restoring kernel access while reserving keys and addresses), rotate peer identities (invalidating the old client profile immediately), rename peers, and edit per-peer routes and DNS. Revoking a peer removes it from current state; older backups still contain its secrets. Use the dashboard or the offline CLI commands documented in the main README when changing settings. Every generated client config or QR code contains the device private key.

State files are plaintext in a mode-0700 directory with mode-0600 files. The password record is a hash for chosen passwords, or a generated 64-character value for legacy deployments. Protect the host, volume, and backups. The web process is trusted to authorize peer operations including intentional client secret export; a compromise of the UI could manage peers. The server private key is excluded from the web protocol. This release has not had an independent security audit.

## Explicit forwarding policy

The native binaries include the optional command below. It prints an nftables batch and has no network side effects. Review it, then apply it in the same network namespace as `bw0`. The scratch image contains no `nft` executable, so generate the file with a native binary and apply it from a namespace-aware helper or host install. A separate network administrator remains responsible for enabling forwarding in that namespace, return routes, local service protection, and WAN exposure. Existing firewall chains can still deny traffic.

```sh
bloodwire firewall eth0 routed isolated 192.168.50.0/24,fd42:1234::/64 > bloodwire.nft
nft --check --file bloodwire.nft
# After review in the target network namespace
nft --file bloodwire.nft
```

Modes are `routed` or `nat4` (IPv4 masquerading only), and `isolated` or `mesh` (peer-to-peer forwarding). The final argument permits forwarded traffic to listed destination CIDRs through that uplink; other forwarded traffic involving `bw0` is denied except established replies. The batch creates an exclusive inet `bloodwire` table and refuses a name collision. Retire it with `nft delete table inet bloodwire`; that also removes its restrictions.

## WireGuard adapter

`make netlink` builds `build/bloodwire` with the pinned [WireGuard embeddable library](https://git.zx2c4.com/wireguard-tools/tree/contrib/embeddable-wg-library) (LGPL-2.1-or-later). The archive is verified against [sources.sha256](../sources.sha256) before extraction. The default native `make` build uses system tools and needs no download. On a native Netlink build, `BLOODWIRE_BACKEND=tools` explicitly selects the reference tools implementation. There is no fallback after a partial kernel update.

The Netlink adapter gets the existing device, retains existing peer sessions, submits per-peer host routes, and explicitly removes missing peers. It avoids sending unchanged preshared keys. It exposes only the server public key, port, peer public keys, host routes, handshake times, and counters to the status renderer. `make test-netlink` runs isolated interoperability, migration, restart, administration, and 253-peer tests with each backend.

## Dashboard checks

The first-peer wizard reviews the initialized server before creating a peer. The dashboard computes rates from per-key deltas in memory; refreshing starts a new history. Settings can update advertised endpoints, the listen port, and client defaults. The repair action requires confirmation and removes unmanaged peers on `bw0`.

For an optional DOM integration test, install jsdom 26 in a temporary directory and use Node.js 22 or later. It drives the embedded frontend against an isolated manager, including setup, rename, rotation, port changes, and a manual snapshot. This is a test-only dependency.

```sh
testdir=$(mktemp -d)
npm install --prefix "$testdir" --ignore-scripts jsdom@26
NODE_PATH="$testdir/node_modules" bash tests/dashboard.sh
```

## Measurements

Run `make && make image && IMAGE=bloodwire:local bash tests/idle.sh` for an optional 30-second comparison with a local Docker daemon. Native Bloodwire runs in a private network namespace. The two containers run on Docker network `none` with `NET_ADMIN`, no host mounts, and wg-easy firewall hooks disabled. No peers or active UI sessions are used.

On Linux 7.3.10 x86-64 (100 clock ticks/s) with wg-easy v14 (`sha256:32ec7e...`), the scratch container measured about 1.5 MiB summed RSS and zero CPU ticks over 30 seconds, while wg-easy measured about 65 MiB RSS, four ticks (0.13% of one core), and a 166.6 MiB image. RSS comes from process stat counters and can double-count shared pages; CPU excludes short-lived subprocesses. These are idle observations, not sustained-load results.
