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

## Quick start

You need a Linux host with kernel WireGuard and Docker. The image is `ghcr.io/benmch/bloodwire:0.2` for amd64 and arm64. Run it in a dedicated VM or host: the manager owns `bw0` inside the container network namespace and publishes UDP 51820.

1. Create a state volume and initialize it with your admin password. Replace `vpn.example.org` with the address clients connect to, and choose a subnet that does not overlap your LAN or existing VPNs. The password is 8–128 characters and stored as an Argon2id hash; `-e` passes it only to this short-lived init container.

```sh
docker volume create bloodwire-data

printf 'Admin password: '
read -rs BLOODWIRE_ADMIN_PASSWORD; echo
export BLOODWIRE_ADMIN_PASSWORD

docker run --rm --network none --read-only \
  -v bloodwire-data:/data -e BLOODWIRE_ADMIN_PASSWORD \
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
  -e BLOODWIRE_ADMIN_BIND=eth0 \
  -e BLOODWIRE_ADMIN_ALLOWED_NETWORKS=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 \
  -v bloodwire-data:/data \
  -p 51820:51820/udp \
  -p 127.0.0.1:51821:51821/tcp \
  ghcr.io/benmch/bloodwire:0.2
```

3. Check the interface, then open <http://127.0.0.1:51821> and sign in as `admin` with your chosen password.

```sh
docker exec bloodwire /bloodwire check /data/state
```

4. Click **Add peer**, then scan the QR code or download the `.conf` file. Either contains that device's private key, so transfer it privately.

The container is read-only and keeps only `NET_ADMIN`, `SETUID`, `SETGID`, and `SYS_CHROOT`, plus `no-new-privileges`. State lives in `bloodwire-data` at `/data/state`. Keep the volume and backups private and encrypted off-host.

Prefer Compose? [compose.yaml](compose.yaml) carries the same settings. [deploy/README.md](deploy/README.md) covers Compose and the systemd/native install.

## Dashboard access

The dashboard uses HTTP Basic auth without TLS. Default to loopback and an SSH tunnel (`ssh -N -L 127.0.0.1:51821:127.0.0.1:51821 user@server`), or put an encrypted reverse proxy in front of it.

Three environment variables control access:

| Variable | Purpose |
|---|---|
| `BLOODWIRE_ADMIN_BIND` | IPv4 bind address, `eth0`, or `0.0.0.0`. Defaults to `127.0.0.1`. |
| `BLOODWIRE_ADMIN_ALLOWED_NETWORKS` | Comma-separated IPv4/IPv6 CIDRs allowed to connect. Required when binding a non-loopback address; requests from other networks get `403`. |
| `BLOODWIRE_ADMIN_HOSTS` | Optional comma-separated hostnames allowed in the HTTP `Host` header, for access by name instead of IP. IP literals inside an allowed network and `localhost` are accepted automatically. |

Examples:

- **Only VPN clients:** set `BLOODWIRE_ADMIN_BIND=0.0.0.0` and `BLOODWIRE_ADMIN_ALLOWED_NETWORKS=10.8.0.0/24`, and omit the TCP port publish. Clients browse to `http://10.8.0.1:51821` over the tunnel. The admin listener is IPv4; use the tunnel's IPv4 gateway address or publish a host port for IPv6-only clients. Keep any host publish bound to loopback or a private LAN address.
- **LAN access:** change the publish to `-p 192.168.1.10:51821:51821/tcp` and set `BLOODWIRE_ADMIN_ALLOWED_NETWORKS=192.168.1.0/24`. Add `BLOODWIRE_ADMIN_HOSTS=vpn.example.org` if you use a DNS name. Use HTTPS or an SSH tunnel for anything beyond a trusted LAN.
- **Compose:** defaults to `BLOODWIRE_ADMIN_BIND=eth0` and allows private/loopback ranges while publishing only on host loopback. Override the variables in [compose.yaml](compose.yaml) to restrict or widen access.

A non-loopback bind without an explicit allowlist fails at startup. The old `BLOODWIRE_ADMIN_INTERFACE=eth0` variable is still accepted as a bind fallback.

## Configure WireGuard

Use the dashboard to add, rename, pause, resume, rotate, or revoke peers; edit routes and DNS; change the endpoint, port, and defaults; create backups; and repair drift. Restarting the manager does not interrupt existing WireGuard sessions.

New dual-stack deployment (set `BLOODWIRE_ADMIN_PASSWORD` as in the quick start; adjust the host port mapping to `443:51820/udp`):

```sh
docker run --rm --network none --read-only \
  -v bloodwire-data:/data -e BLOODWIRE_ADMIN_PASSWORD \
  ghcr.io/benmch/bloodwire:0.2 \
  init /data/state vpn.example.org:443 \
  10.33.0.0/24,fd42:1234::/64 - \
  10.33.0.1/24,fd42:1234::1/64 51820
```

Add IPv6 to an existing IPv4 deployment without changing keys or IPv4 addresses:

```sh
docker stop bloodwire
docker run --rm --network none --read-only -v bloodwire-data:/data \
  ghcr.io/benmch/bloodwire:0.2 enable-ipv6 /data/state auto
docker start bloodwire
```

Re-download client profiles after changing addresses, routes, or DNS. Public IPv6 internet access needs IPv6 upstream; private IPv6 works over an IPv4-only connection. Forwarding, NAT, firewall rules, and upstream routes remain operator-managed. Bloodwire can print a reviewable nftables policy with `bloodwire firewall` (see [deploy/README.md](deploy/README.md)).

## Operations

```sh
# Health and drift check
docker exec bloodwire /bloodwire check /data/state

# Online backup; copy it off-host and encrypt it (it contains private keys)
docker exec bloodwire /bloodwire backup /data/state /data/backup.json
docker cp bloodwire:/data/backup.json ./bloodwire-backup.json
```

Restore into a fresh volume with `ghcr.io/benmch/bloodwire:0.2 restore /data/state /backup.json`, set a new password with `reset-admin`, then start the container against that volume. Full recovery steps are in [deploy/README.md](deploy/README.md). Each edit also keeps three rolling generations in the state directory.

Upgrade by pulling `ghcr.io/benmch/bloodwire:0.2`, removing the container (`docker rm -f bloodwire`), and recreating it with the same `docker run` command and volume. Pin `:0.2.1` or a digest for deliberate upgrades.

Reset the admin password while stopped:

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

The previous password stops working on restart. Failed logins are rate-limited. If `BLOODWIRE_ADMIN_PASSWORD` is omitted, `init`/`reset-admin` keep the legacy fallback of writing a generated 64-character password to the owner-only `admin` file.

## Migrate from wg-easy

Stop the old manager first and never run two managers against the same VPN identity. Imports need an empty volume:

```sh
docker volume create bloodwire-imported

# wg-easy v14 JSON; preserves keys, addresses, PSKs and disabled peers
docker run --rm --network none --read-only \
  -v bloodwire-imported:/data -v "$PWD/wg0.json:/wg0.json:ro" \
  ghcr.io/benmch/bloodwire:0.2 \
  import /data/state /wg0.json vpn.example.org:51820 10.8.0.0/24 -
```

Set an admin password with `reset-admin` as above (using `-v bloodwire-imported:/data`), then start the container with that volume. Test an unchanged client before cutover. For wg-easy v15 SQLite snapshots, use the offline converter in [tools/README.md](tools/README.md).

## Native binary and systemd

Release assets and `make static` provide single static executables for Linux amd64 and arm64 using direct WireGuard Netlink with no `wg` or `ip` at runtime. Initialize as root with a chosen password, then run `bloodwire serve /var/lib/bloodwire`; the [systemd unit](deploy/bloodwire.service) and deployment notes are in [deploy/README.md](deploy/README.md).

## Security and development

- The web process forks before VPN state loads, enters an empty chroot, drops capabilities, and switches to UID/GID 65534 where mapped. The privileged parent owns networking and never exposes the server private key to the web process.
- User-chosen passwords are Argon2id hashes; legacy 64-character generated passwords remain accepted. The password environment variable is scrubbed before the long-running manager starts.
- The dashboard API excludes private keys. Config/QR export requires explicit authenticated actions. State is plaintext in mode-0700/0600 files; protect the host, volume, and backups.
- The kernel performs all tunnel cryptography. Firewall/NAT control, site-to-site routing, and continuous drift polling are outside v0.2. There has not been an independent security audit.

Build with [Blood](https://github.com/anomalyco/blood) 0.0.30, GNU Make, `xxd`, and libmicrohttpd/libqrencode/libsodium headers. Tests use disposable user and network namespaces with synthetic keys and never touch host interfaces.

```sh
make test            # unit, migration, admin, firewall and isolated tunnel tests
make test-image      # scratch image smoke test
make test-static     # static Netlink executable tests
```

See [deploy/README.md](deploy/README.md) for architecture, firewall policy, backend parity, dashboard DOM tests, and idle measurements.
