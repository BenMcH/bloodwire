# Deployment in a test VM

Keep the existing VPN separate. Run only one manager per network namespace. Ensure that the kernel supports WireGuard before starting either deployment.

## Scratch image

Use `make image` from the repository root. The Makefile stages the Blood musl archive and the embedded frontend before Docker builds the static Linux amd64 image. The final filesystem contains only /bloodwire and a data mount point. There is no shell or dynamic loader. The build pins the Alpine base digest and checks the three upstream source hashes in [sources.sha256](../sources.sha256). Alpine compiler, libnl and libsodium package revisions follow the 3.23 repositories.

The default architecture is amd64. For arm64 use `make static ARCH=arm64 IMAGE=bloodwire:arm64` with an arm64-capable Docker builder. The Blood archive was cross-compiled for arm64, but the linked image and tests have only been verified on amd64. The native Netlink build also requires pkg-config and libnl-route-3 development headers. The scratch executable uses Netlink exclusively and rejects the tools override. The optional read-only `bloodwire check DIR` compares stored configuration against the owned kernel interface in the current network namespace. It requires NET_ADMIN and does not start the web process.

For an automated smoke test run `make test-image`. It creates a temporary Docker volume, runs without external networking, and verifies HTTP peer creation and restart. For a persistent lab deployment, replace the example endpoint and subnets and pick a new volume.

```sh
docker volume create bloodwire-data

docker run --rm --network none --read-only \
  -v bloodwire-data:/data bloodwire:local \
  init /data/state vpn.example.org:51820 10.33.0.0/24,fd42:1234::/64 - \
  10.33.0.1/24,fd42:1234::1/64 51820

docker run -d --name bloodwire --restart unless-stopped \
  --read-only --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID \
  --cap-add SETGID --cap-add SYS_CHROOT --security-opt no-new-privileges \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -v bloodwire-data:/data -p 51820:51820/udp bloodwire:local
```

The second command publishes UDP in the VM. It does not publish HTTP. The management listener is confined to **container loopback**. Publishing a TCP port will not reach it. A trusted administration proxy or SSH service can share the network namespace without mounting the volume. Keep access private and use encrypted transport for any remote hop. To inspect the UI locally on a Linux Docker host, an alternative is a temporary loopback relay using socat and nsenter, run as root on the VM.

```sh
pid=$(docker inspect -f '{{.State.Pid}}' bloodwire)
test "$pid" -gt 1 && socat TCP4-LISTEN:51821,bind=127.0.0.1,reuseaddr,fork \
  "EXEC:nsenter -t $pid -n socat STDIO TCP4:127.0.0.1:51821"
```

Stop the relay before restarting or removing the container. For a remote VM, use SSH local port forwarding to that VM's loopback. On a trusted local terminal, read the admin password privately from the volume's `state/admin` file. Avoid passing credentials to process arguments or collecting them in logs. The mounted state contains VPN secrets, including previous generations.

To make a backup from the running container, use a new filename each time and copy it to encrypted storage.

```sh
docker exec bloodwire /bloodwire backup /data/state /data/backup.json
```

## Native service

The [systemd unit](bloodwire.service) expects a root-owned executable in `/usr/local/bin` and an initialized `/var/lib/bloodwire` directory. Install the dynamic dependencies from the main README. The service needs access to the host network namespace and will manage bw0 there. Validate on a dedicated VM before enabling it. The unit deliberately leaves interface teardown to the administrator. Stop the manager before offline configuration changes. The service file has been syntax-checked only.

## Operating the manager

Authenticated GET /health returns 200 when bw0 is up with its expected addresses and MTU, and the kernel server public key, port, active peer identities and host routes match desired state. It returns 503 on drift. This check does not compare preshared keys, test reachability or inspect forwarding policy. Authenticated POST /reconcile with body `apply` and header `X-Bloodwire: 1` reapplies state after the ownership check. Unknown peers on the owned link are removed. The manager never silently adopts a foreign bw0.

Use `bloodwire reset-admin DIR` with the service stopped to replace the random password. The old password stops working on restart. The HTTP worker rejects mismatched browser origins and returns 429 after ten failed logins per 30-second window. A correct password still works. Keep SSH or another trusted encrypted access boundary in front of the loopback listener. The single admin can rotate peer identities. Rotation invalidates the old client profile immediately, and requires reinstalling the new one. Named manual backups are owner-only files inside DIR. Move them off-host securely and prune them separately.

## Explicit forwarding policy

The optional native command below prints an nftables batch. It has no network side effects. Review it and run nft in the same network namespace as bw0. The scratch image does not contain nft. A separate network administrator remains responsible for enabling forwarding in that namespace, return routes, local service protection and WAN exposure. Existing firewall chains can still deny traffic.

```sh
bloodwire firewall eth0 routed isolated 192.168.50.0/24,fd42:1234::/64 > bloodwire.nft
nft --check --file bloodwire.nft
# After reviewing the policy in the target VM
nft --file bloodwire.nft
```

The modes are `routed` or `nat4` (IPv4 masquerading only), and `isolated` or `mesh` (peer-to-peer forwarding). The final argument is the permitted list of destination CIDRs through that uplink. Other forwarded traffic involving bw0 is denied except for established replies. The generated batch creates an exclusive inet bloodwire table and refuses a name collision. Remove only that table with `nft delete table inet bloodwire` if retiring this policy. Removing it also removes its restrictions.

## WireGuard adapter

`make netlink` builds `build/bloodwire` with the pinned [WireGuard embeddable library](https://git.zx2c4.com/wireguard-tools/tree/contrib/embeddable-wg-library) (LGPL-2.1-or-later). The archive is verified against [sources.sha256](../sources.sha256) before extraction. The default native `make` build uses system tools and needs no download. On a native Netlink build, `BLOODWIRE_BACKEND=tools` explicitly selects the reference tools implementation. There is no fallback after a partial kernel update.

The Netlink adapter gets the existing device, retains existing peer sessions, submits per-peer host routes and explicitly removes missing peers. It avoids sending unchanged preshared keys. It exposes only the server public key, port and peer public keys, host routes, handshake and counters to the status renderer. `make test-netlink` runs isolated interoperability, migration, restart, administration and 253-peer tests with each backend.
