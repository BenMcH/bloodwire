<img src="assets/icon.svg" width="64" height="64" alt="">

# Bloodwire

A small, single-admin Linux WireGuard manager. IPv4, dual-stack and IPv6-only tunnels work over IPv4 or IPv6 endpoints. Keep your existing VPN available while evaluating it in a separate VM.

## Try it without touching host interfaces

Build on Linux with [Blood](https://github.com/anomalyco/blood) 0.0.23, GNU Make, a system C compiler at `/usr/bin/cc`, xxd and development headers for libmicrohttpd, libqrencode and libsodium. At runtime the executable needs the corresponding shared libraries, Linux WireGuard, procfs, `/usr/bin/wg` and `/usr/bin/ip`. The HTML, CSS and JavaScript are embedded. No interpreter or database service is required.

```sh
make
make test
```

Tests need Bash, Python 3, curl, ping, nftables, wg-quick, util-linux and enabled unprivileged user and network namespaces. The tunnel test enters a new user and network namespace before any network setup. A second network namespace holds the ordinary client. All keys are synthetic. For QR round-trip verification also install rsvg-convert, Pillow and zxing-cpp for Python and run `CHECK_QR=1 make test`.

## Static container

Run `make test-image` for a Linux amd64 scratch image and isolated smoke test. See [deployment instructions](deploy/README.md) for persistent storage, private UI access, and the optional native systemd service. The final image contains one statically linked executable and a data mount point. It runs with a read-only root filesystem. Use `make static` to extract `build/bloodwire-amd64` with its SHA-256 file, or `make test-static` to run the full isolated tunnel tests against that executable. It requires the host kernel WireGuard implementation.

## First run in a disposable VM

Use a trusted root-owned parent directory. Run these commands as root inside the VM. Replace the example hostname with the address clients use. The local UDP port defaults to the public endpoint port. Only `serve` changes networking. It creates or reconciles `bw0`, assigns 10.8.0.1/24 and sets MTU 1420. Choose a VM without conflicting routes, listeners or interfaces.

```sh
bloodwire init /var/lib/bloodwire vpn.example.org:51820 10.8.0.0/24 -
bloodwire serve /var/lib/bloodwire
```

Open http://127.0.0.1:51821/ using the username `admin` and the random 64-character password stored in `/var/lib/bloodwire/admin`. Read it privately. For remote access use an SSH tunnel such as `ssh -N -L 127.0.0.1:51821:127.0.0.1:51821 user@vm`. Keep the local port unchanged. HTTP Basic authentication is loopback-only and has no built-in TLS. Close the browser session to clear cached credentials. Never publish the HTTP listener.

Add a peer and scan its QR code or download its .conf file. Either contains the device private key. Names are unique, case-sensitive and accept up to 48 ASCII letters, digits, dots, underscores and hyphens. Pause removes kernel access while reserving the addresses and keys. Resume restores access. Revoke removes the peer from current state. Older backups still contain its secrets. Stopping the manager leaves the tunnel running.

### IPv6 over an IPv4 connection

Transport and tunnel addresses are independent. The public endpoint can be a hostname, IPv4 address or bracketed IPv6 literal such as `[2001:db8::5]:443`. The last two init arguments below are the server interface addresses with prefixes and a separate local UDP port. Use one address per family. The original invocation without those arguments still creates 10.8.0.1/24.

```sh
# Fresh dual-stack tunnel with public UDP 443 forwarded to local UDP 51820
bloodwire init /var/lib/bloodwire vpn.example.org:443 10.33.0.0/24,fd42:1234::/64 - 10.33.0.1/24,fd42:1234::1/64 51820

# Alternative IPv6-only tunnel reached over public IPv4
bloodwire init /var/lib/bloodwire 192.0.2.1:51820 fd42:99::/64 - fd42:99::1/64
```

For an **existing IPv4 deployment**, stop the manager, back up, and add a randomly generated private ULA /64. Supply a specific gateway CIDR instead of `auto` to choose a subnet. This preserves existing peer keys, IPv4 addresses and endpoint. It adds the new subnet to inherited client routes unless already covered by ::/0. Per-peer overrides stay unchanged.

```sh
bloodwire backup /var/lib/bloodwire /secure/before-ipv6.json
bloodwire enable-ipv6 /var/lib/bloodwire auto
bloodwire serve /var/lib/bloodwire
```

The old IPv4 profile still works. Download or scan the new profile to use IPv6. Private IPv6 between the server and clients works without IPv6 from your ISP. Public IPv6 internet access requires an upstream route, for example an IPv6-capable gateway. Internal LAN and peer-to-peer traffic also require forwarding and appropriate return routes.

### Routing and DNS

Use **Routes** on a peer card for live profile edits. Blank fields inherit server defaults. A dash omits DNS. Use comma-separated canonical network CIDRs and resolver IPs. Changes apply when clients reinstall their configuration. For offline CLI changes stop the manager first.

```sh
bloodwire settings /var/lib/bloodwire vpn.example.org:443 10.8.0.0/24,192.168.50.0/24 192.168.50.1 51820
bloodwire profile /var/lib/bloodwire phone 10.8.0.0/24,fd42:1234::/64 10.8.0.1,fd42:1234::1
bloodwire profile /var/lib/bloodwire phone inherit inherit
```

The optional final settings argument sets the local listen port. Omitting it resets that port to the public endpoint port. DNS addresses must identify real resolvers. Client AllowedIPs select routes. They do not enforce LAN access restrictions. The server grants each peer only its assigned /32 and/or /128. For full tunneling consider both `0.0.0.0/0` and `::/0`. An omitted family can bypass the VPN, while routing a family without functional upstream connectivity can blackhole traffic. Verify both on the intended client.

Forwarding, firewall rules, NAT and upstream routes remain operator-managed. The allocator supports up to 253 peers subject to subnet capacity, reserves the server and subnet base addresses and excludes IPv4 broadcast. Use a dedicated unicast subnet with at least two host bits. Site-to-site subnet ownership and automatic firewall management are outside this version.

## Migration and recovery

For [wg-easy v14](https://github.com/wg-easy/wg-easy/blob/v14/src/lib/WireGuard.js), use a private copy of wg0.json. Preserve the existing endpoint, port, routes and DNS. Import into a new directory.

```sh
bloodwire import /var/lib/bloodwire /secure/wg0.json vpn.example.org:51820 10.8.0.0/24 -
bloodwire backup /var/lib/bloodwire /secure/bloodwire-backup.json
bloodwire restore /var/lib/bloodwire-recovered /secure/bloodwire-backup.json
```

Import checks public/private pairs and preserves keys, preshared keys, addresses and disabled status. It requires a .1 server on an IPv4 /24, unique supported names and complete client key material. Disabled entries reserve their addresses and can be revoked. The built-in importer supports v14 JSON. An [optional offline v15 SQLite converter](tools/README.md) handles a restricted dual-stack subset. It rejects hooks, expiry and unsupported access policies. Test an unchanged client in isolation before cutover. Avoid running two owners of the same VPN identity on a live network.

Version 1 state loads in memory and upgrades to version 2 on the next successful edit. Each replacement retains up to three local generations named `previous.1` (newest) through `previous.3`. These can be passed to restore. They share the same disk and are no substitute for an off-host backup.

State is plaintext in a mode-0700 directory with mode-0600 files. Protect the filesystem and encrypt off-host backups. The manager locks its directory, fsyncs and atomically renames peer state before applying it via Netlink or [wg syncconf](https://man7.org/linux/man-pages/man8/wg.8.html). Changes to kernel authorization require both stages. A live listen-port edit first tries a port-only kernel update and saves only if that succeeds. If saving fails, the manager attempts to restore the old port. Profile-only edits need no kernel update. If sync fails, the manager attempts to bring the managed link down and exits. Check kernel state and restart to reconcile before assuming a revoke succeeded. There is no continuous drift repair. A restart checks the interface alias against the local ownership marker and reconciles the full peer set. Unmanaged peers on that interface will be removed.

Online backup reads a single published generation, validates it and refuses to overwrite a destination. Use a trusted local filesystem supporting hard links and directory fsync. Restore validates into a new directory with a fresh admin password and ownership marker. Start it in a clean VM or namespace without an existing bw0. A surviving interface from a different directory is deliberately refused. Keep the original directory for rollback. An older snapshot can reauthorize revoked peers. Review it before serving.

## Boundaries and measurements

[Blood](main.blood) owns [state and allocation](state.blood), [network validation](network.blood), [legacy migration](migration.blood), request dispatch and config rendering. The [native adapter](native.c) uses C for process isolation, Linux file operations, library bindings and tool execution. The standalone build uses the [official WireGuard library](netlink.c) for [Generic Netlink](https://docs.kernel.org/netlink/specs/wireguard.html) and [libnl-route](route.c) for addresses and link state. The reference tools build passes secrets through memory-backed descriptors, never shell commands. The kernel handles tunnel cryptography.

The HTTP child forks before VPN state is loaded, enters an empty chroot, drops capabilities and sets no-new-privileges. It switches to UID/GID 65534 where mapped. The privileged parent exposes a small request protocol over a private socket pair. The web process is trusted to authorize peer operations, including intentional client secret export. A compromise of the UI could manage peers. Server private keys are excluded from that protocol. This is an early implementation without an independent security audit.

Run `make && make image && IMAGE=bloodwire:local bash tests/idle.sh` for an optional 30-second comparison with a local Docker daemon. Native Bloodwire runs in a private network namespace. The two containers run on Docker network none with NET_ADMIN, no host mounts and wg-easy firewall hooks disabled. No peers or active UI sessions. Linux 7.3.10 x86-64, 100 clock ticks/s, wg-easy v14 image ID 32ec7e2b1355.

| Idle measurement | Native Bloodwire | Scratch Bloodwire | wg-easy v14 |
|---|---:|---:|---:|
| Summed process RSS, start → end | 8,248 → 8,248 KiB | 1,560 → 1,560 KiB | 68,240 → 66,988 KiB |
| User + system CPU ticks over 30 s | 0 | 0 | 4 |
| Average fraction of one core | below tick resolution | below tick resolution | 0.133% |
| Executable bytes | 991,880 | 1,373,416 | — |
| Docker image bytes | — | 1,373,416 | 174,738,886 |

RSS is sampled from process stat counters and can double-count shared pages. CPU excludes short-lived subprocesses. The native executable excludes shared libraries and tools. The scratch build has no helper executables. These are idle observations, not sustained-load results.

## Dashboard checks

The first-peer wizard reviews the initialized server before creating a peer. The dashboard computes rates from per-key deltas in memory. Refreshing starts a new history. Settings can update advertised endpoints, the listen port and client defaults. The repair action is available for configuration drift. It requires confirmation and removes unmanaged peers on bw0.

For an optional DOM integration test, install jsdom 26 in a temporary directory and use Node.js 22 or later. It drives the embedded frontend against an isolated manager, including setup, rename, rotation, port changes and a manual snapshot. This is a test-only dependency.

```sh
testdir=$(mktemp -d)
npm install --prefix "$testdir" --ignore-scripts jsdom@26
NODE_PATH="$testdir/node_modules" bash tests/dashboard.sh
```
