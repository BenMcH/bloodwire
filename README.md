<p align="center">
  <img src="assets/logo.png" width="140" alt="Bloodwire">
</p>

# Bloodwire

A small, self-hosted WireGuard manager with an embedded web UI. One static executable, dual-stack tunnels, automatic peer addressing, QR codes, live transfer statistics, and wg-easy migration. No shell or application runtime in the container.

## Screenshots

<img src="assets/screenshots/desktop.png" width="100%" alt="Desktop dashboard">

<p>
  <img src="assets/screenshots/phone.png" width="170" alt="Mobile dashboard">
  <img src="assets/screenshots/routes.png" width="520" alt="Per-peer routes and DNS">
</p>

## Quick start with Docker

Requirements: a Linux host with kernel WireGuard and Docker. Use a dedicated VM or host: the manager owns the `bw0` interface in its container network namespace and publishes UDP 51820 on the host. Images are published at `ghcr.io/benmch/bloodwire:0.2` for amd64 and arm64.

1. Create a state volume and initialize it with your admin password. Replace `vpn.example.org` with the address clients will connect to, and choose a subnet that does not overlap your LAN or existing VPNs. The password must be 8–128 characters and is stored as an Argon2id hash; the `-e` flag passes it only to this short-lived init container.

```sh
docker volume create bloodwire-data

printf 'Admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD

docker run --rm --network none --read-only \
  -v bloodwire-data:/data \
  -e BLOODWIRE_ADMIN_PASSWORD \
  ghcr.io/benmch/bloodwire:0.2 \
  init /data/state vpn.example.org:51820 10.8.0.0/24 -

unset BLOODWIRE_ADMIN_PASSWORD
```

2. Start the VPN and dashboard.

```sh
docker run -d --name bloodwire --restart unless-stopped \
  --read-only --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID \
  --cap-add SETGID --cap-add SYS_CHROOT --security-opt no-new-privileges \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -e BLOODWIRE_ADMIN_INTERFACE=eth0 \
  -v bloodwire-data:/data \
  -p 51820:51820/udp \
  -p 127.0.0.1:51821:51821/tcp \
  ghcr.io/benmch/bloodwire:0.2
```

3. Verify the interface. Then open <http://127.0.0.1:51821> and sign in as `admin` with the password you chose.

```sh
docker exec bloodwire /bloodwire check /data/state
```

The dashboard is published on the Docker host's loopback only. From a remote machine, forward it over SSH and browse locally:

```sh
ssh -N -L 127.0.0.1:51821:127.0.0.1:51821 user@your-server
```

4. Click **Add peer**, then scan the QR code or download the `.conf` file. Either contains that device's private key, so transfer it privately.

The container runs from a read-only root filesystem with only `NET_ADMIN`, `SETUID`, `SETGID`, and `SYS_CHROOT`, plus `no-new-privileges`. State lives in the `bloodwire-data` volume at `/data/state`. Keep it private and back it up encrypted.

> The admin UI uses HTTP Basic authentication without built-in TLS. Keep port 51821 on host loopback and use an SSH tunnel or encrypted reverse proxy for remote access. Never publish the dashboard port.

### Prefer Docker Compose?

The repository's [compose.yaml](compose.yaml) carries the same settings. Download just that file, initialize, then start:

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

Compose stores state in its project `state` volume instead of `bloodwire-data`. The remaining commands in this README use the direct `docker run` names; [deploy/README.md](deploy/README.md) covers the Compose equivalents.

## Configure the VPN

### Changes while running

Use the dashboard for day-to-day work: add, rename, pause, resume, rotate, or revoke peers; edit per-peer routes and DNS; change the advertised endpoint, listen port, and defaults; create backups; and repair configuration drift. The **Routes** dialog edits live client profiles. Blank fields inherit server defaults; `-` omits DNS.

Stopping or restarting the management container does not interrupt established WireGuard sessions. The kernel interface stays up.

### IPv6 and dual-stack

Transport and tunnel addresses are independent. You can run an IPv6 tunnel over an IPv4-only internet connection; public IPv6 internet access only requires IPv6 from your provider or an upstream gateway.

For a **new dual-stack deployment**, use both families in `init`. Set and export `BLOODWIRE_ADMIN_PASSWORD` again as in the quick start if you have not already.

```sh
docker volume create bloodwire-dual

docker run --rm --network none --read-only \
  -v bloodwire-dual:/data \
  -e BLOODWIRE_ADMIN_PASSWORD \
  ghcr.io/benmch/bloodwire:0.2 \
  init /data/state vpn.example.org:443 \
  10.33.0.0/24,fd42:1234::/64 - \
  10.33.0.1/24,fd42:1234::1/64 51820
```

This example accepts UDP 443 on the host and forwards it to local port 51820 in the container: change `-p 51820:51820/udp` to `-p 443:51820/udp` in the `docker run` command and mount `bloodwire-dual` instead of `bloodwire-data`. Peers receive IPv4 and private IPv6 (ULA) addresses.

For an **IPv6-only tunnel**, use `fd42:99::/64` and `fd42:99::1/64` for the allowed subnet and server address.

To add IPv6 to an **existing IPv4 deployment** without changing keys or IPv4 addresses, back up first, then enable a random ULA `/64` (or pass an explicit gateway CIDR instead of `auto`):

```sh
docker exec bloodwire /bloodwire backup /data/state /data/before-ipv6.json
docker cp bloodwire:/data/before-ipv6.json ./before-ipv6.json
docker stop bloodwire
docker run --rm --network none --read-only -v bloodwire-data:/data \
  ghcr.io/benmch/bloodwire:0.2 enable-ipv6 /data/state auto
docker start bloodwire
```

Download or re-scan each client configuration to pick up the new IPv6 address and route. Existing IPv4 profiles keep working.

Private IPv6 between the server and clients works without ISP IPv6. Peer-to-peer or LAN IPv6 traffic also needs forwarding and return routes. For full tunneling, route both `0.0.0.0/0` and `::/0`; an omitted family can bypass the tunnel. Routing a family without a working upstream can blackhole traffic.

### Endpoint, routes and DNS from the CLI

Prefer the dashboard while running. For offline scripted changes, stop the container first:

```sh
docker stop bloodwire
docker run --rm --network none --read-only -v bloodwire-data:/data \
  ghcr.io/benmch/bloodwire:0.2 settings /data/state \
  vpn.example.org:443 10.8.0.0/24,192.168.50.0/24 192.168.50.1 51820
docker run --rm --network none --read-only -v bloodwire-data:/data \
  ghcr.io/benmch/bloodwire:0.2 profile /data/state phone \
  10.8.0.0/24,fd42:1234::/64 10.8.0.1,fd42:1234::1
docker run --rm --network none --read-only -v bloodwire-data:/data \
  ghcr.io/benmch/bloodwire:0.2 profile /data/state phone inherit inherit
docker start bloodwire
```

The optional final `settings` argument sets the local listen port; omit it to match the endpoint port. DNS addresses must point to real resolvers. Client `AllowedIPs` choose routes; the server grants each peer only its assigned `/32` and/or `/128`. Up to 253 peers are supported, subject to subnet capacity. Names are unique, case-sensitive, and limited to 48 ASCII letters, digits, dots, underscores, or hyphens.

### Routing, NAT and firewall

Bloodwire manages WireGuard peers and addresses. Forwarding, NAT, firewall rules, and upstream routes are operator-managed. The support container has no `nft`; generate a reviewable nftables policy with the native binary (or a build that has the command), then apply it in the same network namespace as `bw0`:

```sh
bloodwire firewall eth0 routed isolated 192.168.50.0/24,fd42:1234::/64 > bloodwire.nft
nft --check --file bloodwire.nft
# After review
nft --file bloodwire.nft
```

Modes are `routed` or `nat4` (IPv4 masquerading only) and `isolated` or `mesh` (peer-to-peer forwarding). The final argument permits forwarded traffic to those destination CIDRs through the uplink. See [deploy/README.md](deploy/README.md) for details.

## Operations

### Health and drift recovery

```sh
docker exec bloodwire /bloodwire check /data/state
```

`check` exits successfully when `bw0` is up with the expected addresses and MTU and the kernel server key, port, active peers, and host routes match desired state. It does not compare preshared keys, test reachability, or inspect firewall policy. If the interface drifts, use **Repair** in the dashboard or `POST /reconcile` (authenticated, with `X-Bloodwire: 1`). Repair requires confirmation and removes unmanaged peers on the owned `bw0`.

### Backups and restore

Each successful state change keeps the three previous generations (`previous.1` newest through `previous.3`) in the state directory. Create an off-host backup regularly:

```sh
docker exec bloodwire /bloodwire backup /data/state /data/backup.json
docker cp bloodwire:/data/backup.json ./bloodwire-backup.json
```

Backups are plaintext and contain every private key. Encrypt them before leaving the host and prune old copies. `backup` refuses to overwrite an existing destination.

Restore validates a backup into a **fresh** state directory or volume. Keep the original state for rollback, and do not restore into a directory while an older owner still controls `bw0`.

```sh
docker rm -f bloodwire
docker volume create bloodwire-recovered

docker run --rm --network none --read-only \
  -v bloodwire-recovered:/data \
  -v "$PWD/bloodwire-backup.json:/backup.json:ro" \
  ghcr.io/benmch/bloodwire:0.2 restore /data/state /backup.json
```

Set a new admin password on the recovered volume (a restore leaves a generated password file for compatibility):

```sh
printf 'Recovered admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD

docker run --rm --network none --read-only -v bloodwire-recovered:/data \
  -e BLOODWIRE_ADMIN_PASSWORD ghcr.io/benmch/bloodwire:0.2 \
  reset-admin /data/state

unset BLOODWIRE_ADMIN_PASSWORD
```

Then start a container with the recovered volume using the same `docker run` command from the quick start, changing `-v bloodwire-data:/data` to `-v bloodwire-recovered:/data` and `--name bloodwire` to a temporary name if you kept the old container. An older backup can reauthorize revoked peers; review before serving.

### Upgrade

```sh
docker pull ghcr.io/benmch/bloodwire:0.2
docker rm -f bloodwire
```

Recreate the container with the same `docker run` command and `bloodwire-data` volume. Pulling the `0.1` tag picks up patch releases; pin the full version (`0.2.0`) or digest if you prefer deliberate upgrades. State version 1 upgrades to version 2 on the next successful edit. Restore a backup rather than hand-editing `state.json`.

### Reset the admin password

Stop the container first, then set a new password. The change is stored as an Argon2id hash and the old password stops working on restart.

```sh
docker stop bloodwire

printf 'New admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD

docker run --rm --network none --read-only -v bloodwire-data:/data \
  -e BLOODWIRE_ADMIN_PASSWORD ghcr.io/benmch/bloodwire:0.2 \
  reset-admin /data/state

unset BLOODWIRE_ADMIN_PASSWORD
docker start bloodwire
```

The HTTP worker rate-limits repeated failed logins. If `reset-admin` is run without `BLOODWIRE_ADMIN_PASSWORD`, it keeps the older behavior and writes a generated 64-character password to the `admin` file.

## Migrate from wg-easy

Imports write a fresh state directory. Stop the old manager first and never run two managers against the same VPN identity. Create a new volume for the import, import, set a password, then start the container against that volume.

### wg-easy v14 JSON

Use a private copy of `wg0.json`. Preserve the existing endpoint, routes, DNS, and port. Start from an empty volume.

```sh
docker volume create bloodwire-imported

docker run --rm --network none --read-only \
  -v bloodwire-imported:/data \
  -v "$PWD/wg0.json:/wg0.json:ro" \
  ghcr.io/benmch/bloodwire:0.2 \
  import /data/state /wg0.json vpn.example.org:51820 10.8.0.0/24 -

printf 'Admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD

docker run --rm --network none --read-only -v bloodwire-imported:/data \
  -e BLOODWIRE_ADMIN_PASSWORD ghcr.io/benmch/bloodwire:0.2 \
  reset-admin /data/state

unset BLOODWIRE_ADMIN_PASSWORD
```

Start the container with `-v bloodwire-imported:/data` instead of `bloodwire-data`.

The importer validates public/private pairs, and preserves keys, preshared keys, addresses, and disabled status. It requires a `.1` server on an IPv4 `/24`, unique supported names, and complete client key material. Disabled entries reserve both address and keys. Test an unchanged client configuration in an isolated environment before cutover.

### wg-easy v15

An offline converter handles a restricted dual-stack subset of v15 SQLite snapshots. See [tools/README.md](tools/README.md). It rejects hooks, expiry, and unsupported access policies.

## Native binary and systemd

Release artifacts are single static executables for Linux amd64 and arm64; the manager uses the official WireGuard Netlink API and needs no `wg` or `ip` executables at runtime. Download them from the [GitHub releases](https://github.com/BenMcH/bloodwire/releases), or build locally with `make static` and `make static ARCH=arm64`.

```sh
sudo install -m 0755 bloodwire-amd64 /usr/local/bin/bloodwire
sudo install -d -m 0700 /var/lib/bloodwire

printf 'Admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD
sudo --preserve-env=BLOODWIRE_ADMIN_PASSWORD /usr/local/bin/bloodwire \
  init /var/lib/bloodwire vpn.example.org:51820 10.8.0.0/24 -
unset BLOODWIRE_ADMIN_PASSWORD

sudo /usr/local/bin/bloodwire serve /var/lib/bloodwire
```

The native listener defaults to `127.0.0.1:51821` and uses the password chosen at init. [deploy/README.md](deploy/README.md) covers the systemd unit, firewall policy, driver backends, Docker network details, and recovery. The scratch container is the primary deployment; the dynamic `make` build uses system `wg` and `ip` tools and needs libmicrohttpd, libqrencode, and libsodium.

## Security and boundaries

- The web process forks before VPN state loads, enters an empty chroot, drops capabilities, and switches to UID/GID 65534 where mapped. A small protocol over a socket pair crosses into the privileged parent, which owns networking and never exposes the server private key to the web process.
- User-chosen passwords are stored as Argon2id hashes in the owner-only admin file. Existing 64-character generated passwords remain accepted for compatibility. The password environment variable is scrubbed before the long-running manager starts and is only consumed by `init` and `reset-admin`.
- The dashboard API excludes private keys. Client configuration and QR export require explicit authenticated actions. Every generated config contains client secrets.
- State is plaintext in a mode-0700 directory with mode-0600 files. Protect the host, Docker volume, backups, and browser credentials.
- The kernel WireGuard implementation performs all tunnel cryptography. Bloodwire does not implement its own cryptography.
- Firewall and NAT control, site-to-site subnet ownership, custom per-peer IP editing, and continuous drift polling are outside v0.2. This has not had an independent security audit.

Idle sample on Linux amd64 (no peers or dashboard polling, 30 seconds): the scratch container used about 1.5 MiB summed RSS and below tick-resolution CPU, and the image is roughly 1.3 MiB, versus about 65 MiB RSS and 0.13% CPU for wg-easy v14. Run `IMAGE=bloodwire:local bash tests/idle.sh` to reproduce with a local Docker daemon.

## Development and verification

Build with [Blood](https://github.com/anomalyco/blood) 0.0.23, GNU Make, a C compiler at `/usr/bin/cc`, `xxd`, and development headers for libmicrohttpd, libqrencode, and libsodium.

```sh
make                 # dynamic build using wg/ip tools
make test            # unit, migration, admin, firewall and isolated tunnel tests
make test-image      # scratch image smoke test
make test-static     # build and test the static Netlink executable
make test-netlink    # test the direct WireGuard Netlink backend
```

Tunnel tests enter disposable user and network namespaces with synthetic keys and never touch host interfaces. They need Linux WireGuard, Bash, Python 3, curl, ping, nftables, wg-quick, util-linux, and unprivileged namespaces. For QR round-trip verification install `rsvg-convert`, Pillow, zxing-cpp, and run `CHECK_QR=1 make test`. Dashboard DOM checks are described in [deploy/README.md](deploy/README.md).

Architecture: [main.blood](main.blood) owns state, allocation, validation, migration, and rendering; [native.c](native.c) is the narrow privilege/library boundary; [netlink.c](netlink.c) uses the official embeddable WireGuard library for Generic Netlink; [route.c](route.c) uses libnl-route for addresses and link state; [ui/index.html](ui/index.html) is embedded in the executable.
