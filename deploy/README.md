# Deployment in a test VM

Keep the existing VPN separate. Run only one manager per network namespace. Ensure that the kernel supports WireGuard before starting either deployment.

## Scratch image

Use `make image` from the repository root. The Makefile stages the Blood musl archive and the embedded frontend before Docker builds the static Linux amd64 image. The final filesystem contains Bloodwire, the official wg and ip programs, and a data mount point. There is no shell or dynamic loader. The build pins the Alpine base digest and checks the four upstream source hashes in [sources.sha256](../sources.sha256). Alpine compiler and libsodium package revisions follow the 3.23 repositories.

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
