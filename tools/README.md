# Optional migration helpers

These scripts are offline, optional helpers. They are not required by
Bloodwire and run only during migration or testing.

## wg-easy v15 SQLite helper (`import_v15.py`)

`import_v15.py` converts a trusted, offline wg-easy v15 SQLite database into a
fresh Bloodwire directory. It uses only Python's standard library (`sqlite3`
opened with `mode=ro`), writes a version 2 state snapshot into a private
temporary directory, and invokes `./bloodwire restore NEWDIR SNAPSHOT`.
It never runs `serve`, changes networking, or prints keys or state contents.

```sh
python3 tools/import_v15.py /secure/wg-easy.db /var/lib/bloodwire-v15
```

The destination directory must not exist. The source database is only read.
Bloodwire creates the new mode-0700 directory with a fresh admin password and
ownership marker after validating the converted state, including key pairs
through `wg pubkey`. Review the result before serving. Keep the original
wg-easy data for rollback.

### Supported source schema and fields

The helper was checked against wg-easy v15.5.0 (migrations 0000–0009) from
the public upstream repository:
<https://github.com/wg-easy/wg-easy/tree/v15.5.0/src/server/database/migrations>.
It requires the seven v15 tables and rejects unknown columns in the four
tables it reads (`interfaces_table`, `clients_table`, `user_configs_table`,
`hooks_table`). Columns added by later v15 migrations may be absent; their
defaults are treated as unset.

Supported mapping:

- Exactly one `interfaces_table` row, enabled, `routing_table = 'auto'`,
  `mtu = 1420`, and `firewall_enabled = 0`.
- Interface `port` becomes Bloodwire's local `listen` port.
- Both `ipv4_cidr` and `ipv6_cidr` are required. Their first host address
  (network address + 1) becomes Bloodwire's dual-stack server address pool.
- Exactly one matching `user_configs_table` row. `host` and `port` become the
  client endpoint (IPv6 hosts are bracketed). `default_allowed_ips` and
  `default_dns` become server defaults; an empty DNS list becomes `-`.
- Every `clients_table` row becomes a peer in id order, preserving both its
  IPv4 and IPv6 address, name, private/public/preshared keys, and enabled
  state (including disabled peers).
- Per-client `allowed_ips` and `dns` are preserved as overrides. SQL `NULL`
  means inherit defaults; an explicit empty DNS array means `-` (omit DNS).
- `persistent_keepalive` accepts only 0 or 25 and `mtu` only 1420.
- Empty `hooks_table` hook fields and empty client `pre_up`/`post_up`/
  `pre_down`/`post_down` hooks only.
- AmneziaWG parameter columns must be at their schema defaults (or `NULL`).
  Interface `h1`–`h4` placeholders are ignored because wg-easy populates them
  even for standard WireGuard; they are not migrated.

### Rejected as unsupported

To avoid silently dropping policies, keys, or access restrictions, the helper
refuses and leaves `NEWDIR` uncreated when it finds:

- Any server or client hook text, including wg-easy's generated default
  iptables `post_up`/`post_down` hooks. A stock v15 database therefore needs
  those hook fields cleared in a private copy before conversion if Bloodwire's
  own networking is intended to replace them.
- Client expiry (`expires_at` non-null) or any one-time-link rows.
- Multiple users, multiple interfaces, or clients belonging to a different
  user/interface.
- Non-empty `server_allowed_ips`, `firewall_ips`, or `firewall_enabled`.
- Non-null `server_endpoint`, non-default AmneziaWG settings, non-1420 MTU,
  keepalive values other than 0/25, or non-`auto` routing table.
- Invalid/expired JSON, non-IP DNS entries, non-canonical or non-CIDR routes,
  malformed names, duplicate peers/addresses, addresses outside the interface
  pools, or invalid key material/key pairs (rejected by `bloodwire restore`).

### Limitations

- Only this explicit single-interface, single-user subset is supported.
- wg-easy users, passwords, 2FA, OAuth, roles, sessions, metrics settings,
  general settings, and one-time links are not migrated; `restore` creates a
  fresh Bloodwire admin credential and ownership marker.
- wg-easy hooks and per-client firewall rules are not translated; any
  non-empty values are rejected rather than dropped.
- Source `persistent_keepalive = 0` is accepted but Bloodwire always renders
  `PersistentKeepalive = 25` for clients; 25 is preserved. Other values are
  rejected.
- AmneziaWG obfuscation/header-protection fields are not migrated. Non-default
  tuning is rejected; the standard-WireGuard placeholder `h1`–`h4` values are
  ignored.
- The interface `device`, `mtu`, `routing_table`, timestamps, and unrelated
  metadata columns are not copied. Bloodwire owns `bw0` and sets MTU 1420.
- Endpoint labels may contain internal hyphens. Use bracketed IPv6 literals when specifying a port.
- The source file must be trusted; the helper does not sanitize arbitrary
  SQLite schema objects beyond checking the expected tables/columns and using
  read-only queries. Stop wg-easy or snapshot a checkpointed copy first.
- Bloodwire `restore` must be able to create the private destination directory
  and run `wg pubkey`; no live interface may conflict when serving later.

## Tests

The synthetic, network-free tests for the v15 helper live in
`tests/v15.py`:

```sh
python3 tests/v15.py
```
