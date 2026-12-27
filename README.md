<p align="center">
  <img src="assets/logo.png" width="140" alt="Bloodwire">
</p>

# Bloodwire

A small, self-hosted WireGuard manager with an embedded web UI. One static executable, dual-stack tunnels, automatic peer addressing, QR codes, live transfer statistics, and wg-easy migration. No shell or application runtime in the container.

**New here? Start with [Docker Compose](#quick-start-with-docker-compose).**

## Quick start with Docker Compose

Requirements: a Linux host with kernel WireGuard and Docker Compose v2. Use a dedicated VM or host: the manager owns the `bw0` interface in its container network namespace and publishes UDP 51820 on the host.

1. Clone the repository. The included [compose.yaml](compose.yaml) uses `ghcr.io/benmch/bloodwire:0.1` (amd64 and arm64).

```sh
git clone https://github.com/BenMcH/bloodwire.git
cd bloodwire
```

2. Initialize persistent state in the named `state` volume. Replace `vpn.example.org` with the address clients will connect to, and choose a subnet that does not overlap your LAN or existing VPNs.

```sh
docker compose run --rm --no-deps bloodwire init \
  /data/state vpn.example.org:51820 10.8.0.0/24 -
```

3. Start the service and check its health.

```sh
docker compose up -d
docker compose ps
```

4. Read the generated 64-character admin password. The username is `admin`.

```sh
docker compose cp bloodwire:/data/state/admin - | tar -xO
```

5. Open <http://127.0.0.1:51821> and sign in. Compose publishes the dashboard on the Docker host's loopback only. From a remote machine, forward it over SSH and browse locally:

```sh
ssh -N -L 127.0.0.1:51821:127.0.0.1:51821 user@your-server
```

6. Click **Add peer**, then scan the QR code or download the `.conf` file. Either contains that device's private key, so transfer it privately.

The container runs from a read-only root filesystem with only `NET_ADMIN`, `SETUID`, `SETGID`, and `SYS_CHROOT`, plus `no-new-privileges`. State lives in the `state` Docker volume at `/data/state`. Keep it private and back it up encrypted.

> The admin UI uses HTTP Basic authentication without built-in TLS. Keep port 51821 on host loopback and use an SSH tunnel or encrypted reverse proxy for remote access. Never publish the dashboard port.

## Configure the VPN

### Changes while running

Use the dashboard for day-to-day work: add, rename, pause, resume, rotate, or revoke peers; edit per-peer routes and DNS; change the advertised endpoint, listen port, and defaults; create backups; and repair configuration drift. The **Routes** dialog edits live client profiles. Blank fields inherit server defaults; `-` omits DNS.

Stopping or restarting the management process does not interrupt established WireGuard sessions. The kernel interface stays up.

### IPv6 and dual-stack

Transport and tunnel addresses are independent. You can run an IPv6 tunnel over an IPv4-only internet connection; public IPv6 internet access only requires IPv6 from your provider or an upstream gateway.

For a **new dual-stack deployment**, replace the init command above with both families:

```sh
docker compose run --rm --no-deps bloodwire init \
  /data/state vpn.example.org:443 \
  10.33.0.0/24,fd42:1234::/64 - \
  10.33.0.1/24,fd42:1234::1/64 51820
```

This example accepts UDP 443 on the host, forwards it to local port 51820 in the container, and gives peers IPv4 and private IPv6 (ULA) addresses. Update the `ports:` mapping in [compose.yaml](compose.yaml) from `51820:51820/udp` to `443:51820/udp`.

For an **IPv6-only tunnel**:

```sh
docker compose run --rm --no-deps bloodwire init \
  /data/state vpn.example.org:51820 \
  fd42:99::/64 - fd42:99::1/64
```

To add IPv6 to an **existing IPv4 deployment** without changing keys or IPv4 addresses, back up first, then enable a random ULA `/64` (or pass an explicit gateway CIDR instead of `auto`):

```sh
docker compose exec bloodwire /bloodwire backup /data/state /data/before-ipv6.json
docker compose cp bloodwire:/data/before-ipv6.json ./before-ipv6.json
docker compose stop
docker compose run --rm --no-deps bloodwire enable-ipv6 /data/state auto
docker compose start
```

Download or re-scan each client configuration to pick up the new IPv6 address and route. Existing IPv4 profiles keep working.

Private IPv6 between the server and clients works without ISP IPv6. Peer-to-peer or LAN IPv6 traffic also needs forwarding and return routes. For full tunneling, route both `0.0.0.0/0` and `::/0`; an omitted family can bypass the tunnel. Routing a family without a working upstream can blackhole traffic.

### Endpoint, routes and DNS from the CLI

Prefer the dashboard while running. For offline scripted changes, stop the service first:

```sh
docker compose stop
docker compose run --rm --no-deps bloodwire settings \
  /data/state vpn.example.org:443 10.8.0.0/24,192.168.50.0/24 192.168.50.1 51820
docker compose run --rm --no-deps bloodwire profile \
  /data/state phone 10.8.0.0/24,fd42:1234::/64 10.8.0.1,fd42:1234::1
docker compose run --rm --no-deps bloodwire profile \
  /data/state phone inherit inherit
docker compose start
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
docker compose exec bloodwire /bloodwire check /data/state
```

`check` exits successfully when `bw0` is up with the expected addresses and MTU and the kernel server key, port, active peers, and host routes match desired state. It does not compare preshared keys, test reachability, or inspect firewall policy. If the interface drifts, use **Repair** in the dashboard or `POST /reconcile` (authenticated, with `X-Bloodwire: 1`). Repair requires confirmation and removes unmanaged peers on the owned `bw0`.

### Backups and restore

Each successful state change keeps the three previous generations (`previous.1` newest through `previous.3`) in the state directory. Create an off-host backup regularly:

```sh
docker compose exec bloodwire /bloodwire backup /data/state /data/backup.json
docker compose cp bloodwire:/data/backup.json ./bloodwire-backup.json
```

Backups are plaintext and contain every private key. Encrypt them before leaving the host and prune old copies. `backup` refuses to overwrite an existing destination.

Restore validates a backup into a **fresh** state directory or volume and generates a new admin password there. Keep the original state for rollback, and do not restore into a directory while an older owner still controls `bw0`.

```sh
docker compose down
docker volume create bloodwire-recovered
docker run --rm --network none --read-only \
  -v bloodwire-recovered:/data \
  -v "$PWD/bloodwire-backup.json:/backup.json:ro" \
  ghcr.io/benmch/bloodwire:0.1 restore /data/state /backup.json
```

Point a fresh Compose project at that volume (for example with an override file setting `volumes.state.name: bloodwire-recovered`) or use the `docker run` invocation in [deploy/README.md](deploy/README.md) with `-v bloodwire-recovered:/data`. Read the new password from `/data/state/admin`. An older backup can reauthorize revoked peers; review before serving.

### Upgrade and reset admin

```sh
docker compose pull
docker compose up -d
```

State version 1 upgrades to version 2 on the next successful edit. Restore a backup rather than hand-editing `state.json`.

Reset the admin password with the service stopped:

```sh
docker compose stop
docker compose run --rm --no-deps bloodwire reset-admin /data/state
docker compose start
```

The previous password stops working immediately on restart. The HTTP worker also rate-limits repeated failed logins.

## Migrate from wg-easy

Imports write a fresh state directory. Stop the old manager first and never run two managers against the same VPN identity.

### wg-easy v14 JSON

Use a private copy of `wg0.json`. Preserve the existing endpoint, routes, DNS, and port. Start from an empty `state` volume (for a new Compose project, `docker compose down -v` removes the volume; only do that when you intend to discard it).

```sh
docker compose run --rm --no-deps \
  -v "$PWD/wg0.json:/wg0.json:ro" \
  bloodwire import /data/state /wg0.json vpn.example.org:51820 10.8.0.0/24 -
docker compose up -d
```

The importer validates public/private pairs, and preserves keys, preshared keys, addresses, and disabled status. It requires a `.1` server on an IPv4 `/24`, unique supported names, and complete client key material. Disabled entries reserve both address and keys. Test an unchanged client configuration in an isolated environment before cutover.

### wg-easy v15

An offline converter handles a restricted dual-stack subset of v15 SQLite snapshots. See [tools/README.md](tools/README.md). It rejects hooks, expiry, and unsupported access policies.

## Native binary and systemd

Release artifacts are single static executables for Linux amd64 and arm64; the manager uses the official WireGuard Netlink API and needs no `wg` or `ip` executables at runtime. Download them from the [GitHub releases](https://github.com/BenMcH/bloodwire/releases), or build locally with `make static` and `make static ARCH=arm64`.

```sh
sudo install -m 0755 bloodwire-amd64 /usr/local/bin/bloodwire
sudo install -d -m 0700 /var/lib/bloodwire
sudo /usr/local/bin/bloodwire init /var/lib/bloodwire vpn.example.org:51820 10.8.0.0/24 -
sudo /usr/local/bin/bloodwire serve /var/lib/bloodwire
```

The native listener defaults to `127.0.0.1:51821` with the same admin password in `/var/lib/bloodwire/admin`. [deploy/README.md](deploy/README.md) covers the systemd unit, firewall policy, driver backends, Docker network details, and recovery. The scratch container is the primary deployment; the dynamic `make` build uses system `wg` and `ip` tools and needs libmicrohttpd, libqrencode, and libsodium.

## Security and boundaries

- The web process forks before VPN state loads, enters an empty chroot, drops capabilities, and switches to UID/GID 65534 where mapped. A small protocol over a socket pair crosses into the privileged parent, which owns networking and never exposes the server private key to the web process.
- The dashboard API excludes private keys. Client configuration and QR export require explicit authenticated actions. Every generated config contains client secrets.
- State is plaintext in a mode-0700 directory with mode-0600 files. Protect the host, Docker volume, backups, and browser credentials.
- The kernel WireGuard implementation performs all tunnel cryptography. Bloodwire does not implement its own cryptography.
- Firewall and NAT control, site-to-site subnet ownership, custom per-peer IP editing, and continuous drift polling are outside v0.1. This has not had an independent security audit.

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
