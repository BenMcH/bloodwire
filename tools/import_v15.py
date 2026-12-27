#!/usr/bin/env python3
"""Optional offline converter from a wg-easy v15 SQLite database.

This helper reads a trusted wg-easy v15 database opened read-only, maps a
strict, well-defined subset of it to Bloodwire's version 2 state, writes that
state to a private temporary file, and invokes ``bloodwire restore NEWDIR`` to
create a fresh directory. It never changes networks or prints secret material.

Unsupported non-default settings are rejected rather than ignored. See
tools/README.md for the exact supported subset and limitations.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
BLOODWIRE = ROOT / "bloodwire"
MAX_STATE_BYTES = 256 * 1024

EXPECTED_TABLES = (
    "clients_table",
    "general_table",
    "hooks_table",
    "interfaces_table",
    "one_time_links_table",
    "users_table",
    "user_configs_table",
)

INTERFACE_COLUMNS = {
    "name",
    "device",
    "port",
    "private_key",
    "public_key",
    "ipv4_cidr",
    "ipv6_cidr",
    "mtu",
    "routing_table",
    "j_c",
    "j_min",
    "j_max",
    "s1",
    "s2",
    "s3",
    "s4",
    "h1",
    "h2",
    "h3",
    "h4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "header_protection_key",
    "content_padding_addition",
    "rekey_after_time",
    "rekey_timeout",
    "reject_after_time",
    "keepalive_timeout",
    "max_handshake_attempts",
    "random_trailers",
    "disable_cookies",
    "enabled",
    "firewall_enabled",
    "created_at",
    "updated_at",
}
INTERFACE_REQUIRED = {
    "name",
    "device",
    "port",
    "private_key",
    "public_key",
    "ipv4_cidr",
    "ipv6_cidr",
    "mtu",
    "enabled",
}

CLIENT_COLUMNS = {
    "id",
    "user_id",
    "interface_id",
    "name",
    "ipv4_address",
    "ipv6_address",
    "pre_up",
    "post_up",
    "pre_down",
    "post_down",
    "private_key",
    "public_key",
    "pre_shared_key",
    "expires_at",
    "allowed_ips",
    "server_allowed_ips",
    "firewall_ips",
    "persistent_keepalive",
    "mtu",
    "j_c",
    "j_min",
    "j_max",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "content_padding_addition",
    "rekey_after_time",
    "rekey_timeout",
    "reject_after_time",
    "keepalive_timeout",
    "max_handshake_attempts",
    "disable_cookies",
    "dns",
    "server_endpoint",
    "enabled",
    "created_at",
    "updated_at",
}
CLIENT_REQUIRED = {
    "id",
    "user_id",
    "interface_id",
    "name",
    "ipv4_address",
    "ipv6_address",
    "pre_up",
    "post_up",
    "pre_down",
    "post_down",
    "private_key",
    "public_key",
    "pre_shared_key",
    "expires_at",
    "allowed_ips",
    "server_allowed_ips",
    "persistent_keepalive",
    "mtu",
    "dns",
    "server_endpoint",
    "enabled",
}

USER_CONFIG_COLUMNS = {
    "id",
    "default_mtu",
    "default_persistent_keepalive",
    "default_dns",
    "default_allowed_ips",
    "default_j_c",
    "default_j_min",
    "default_j_max",
    "default_i1",
    "default_i2",
    "default_i3",
    "default_i4",
    "default_i5",
    "host",
    "port",
    "created_at",
    "updated_at",
}
USER_CONFIG_REQUIRED = {
    "id",
    "default_mtu",
    "default_persistent_keepalive",
    "default_dns",
    "default_allowed_ips",
    "host",
    "port",
}

HOOKS_COLUMNS = {
    "id",
    "pre_up",
    "post_up",
    "pre_down",
    "post_down",
    "created_at",
    "updated_at",
}
HOOKS_REQUIRED = {"id", "pre_up", "post_up", "pre_down", "post_down"}


class MigrationError(Exception):
    """A safe, value-free explanation of why conversion was refused."""


def refuse(message: str) -> None:
    raise MigrationError(message)


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')}


def validate_schema(
    conn: sqlite3.Connection,
    table: str,
    required: set[str],
    known: set[str],
) -> set[str]:
    found = table_columns(conn, table)
    missing = required - found
    if missing:
        refuse(f"unsupported schema: {table} is missing expected columns")
    unknown = found - known
    if unknown:
        refuse(f"unsupported schema: {table} has unknown columns")
    return found


def rows_as_dicts(conn: sqlite3.Connection, table: str) -> list[dict]:
    cursor = conn.execute(f'SELECT * FROM "{table}"')
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


def get(row: dict, column: str, default=None):
    return row[column] if column in row else default


def require_text(value, context: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        refuse(f"{context}: expected text")
    return value


def require_int(value, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        refuse(f"{context}: expected integer")
    return value


def require_boolean_int(value, context: str) -> bool:
    number = require_int(value, context)
    if number not in (0, 1):
        refuse(f"{context}: expected boolean")
    return bool(number)


def expect_in(value, allowed: tuple, context: str, field: str) -> None:
    if value not in allowed:
        refuse(f"{context}: unsupported {field}")


def require_supported_hooks(context: str, row: dict, fields: tuple[str, ...]) -> None:
    for field in fields:
        value = require_text(get(row, field), f"{context}.{field}")
        if value != "":
            refuse(f"{context}: unsupported non-empty {field}")


def require_supported_keepalive(value, context: str) -> None:
    number = require_int(value, context)
    # Bloodwire always emits PersistentKeepalive = 25. Accepting the wg-easy
    # default 0 avoids rejecting stock databases; other values are rejected.
    if number not in (0, 25):
        refuse(f"{context}: unsupported persistent_keepalive")


def require_supported_mtu(value, context: str) -> None:
    number = require_int(value, context)
    if number != 1420:
        refuse(f"{context}: unsupported mtu")


def require_supported_awg_interface(row: dict, context: str, present: set[str]) -> None:
    defaults = {
        "j_c": (None, 7),
        "j_min": (None, 10),
        "j_max": (None, 1000),
        "s1": (None, 128),
        "s2": (None, 56),
        "s3": (None,),
        "s4": (None,),
        "i1": (None,),
        "i2": (None,),
        "i3": (None,),
        "i4": (None,),
        "i5": (None,),
        "header_protection_key": (None,),
        "content_padding_addition": (None,),
        "rekey_after_time": (None,),
        "rekey_timeout": (None,),
        "reject_after_time": (None,),
        "keepalive_timeout": (None,),
        "max_handshake_attempts": (None,),
        "random_trailers": (None, 0),
        "disable_cookies": (None, 0),
    }
    for field, allowed in defaults.items():
        if field not in present:
            continue
        expect_in(get(row, field), allowed, context, field)
    for field in ("h1", "h2", "h3", "h4"):
        if field not in present:
            continue
        value = get(row, field)
        if not supported_h_placeholder(value):
            refuse(f"{context}: unsupported {field}")


def supported_h_placeholder(value) -> bool:
    # A stock v15 database may contain either migration default "0" or values
    # randomized by wg-easy startup even when AmneziaWG is not used. They are
    # ignored by standard WireGuard and therefore accepted here.
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value == 0 or 5 <= value <= 2**31 - 1
    if isinstance(value, str):
        if value == "0":
            return True
        if value.isascii() and value.isdigit() and len(value) <= 10:
            number = int(value)
            return 5 <= number <= 2**31 - 1
    return False


def require_supported_awg_client(row: dict, context: str, present: set[str]) -> None:
    defaults = {
        "j_c": (None, 7),
        "j_min": (None, 10),
        "j_max": (None, 1000),
        "i1": (None,),
        "i2": (None,),
        "i3": (None,),
        "i4": (None,),
        "i5": (None,),
        "content_padding_addition": (None,),
        "rekey_after_time": (None,),
        "rekey_timeout": (None,),
        "reject_after_time": (None,),
        "keepalive_timeout": (None,),
        "max_handshake_attempts": (None,),
        "disable_cookies": (None, 0),
    }
    for field, allowed in defaults.items():
        if field not in present:
            continue
        expect_in(get(row, field), allowed, context, field)


def parse_json_list(value, context: str, *, nullable: bool) -> list[str] | None:
    if value is None:
        if nullable:
            return None
        refuse(f"{context}: missing JSON array")
    text = require_text(value, context)
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        refuse(f"{context}: malformed JSON array")
    if parsed is None and nullable:
        return None
    if not isinstance(parsed, list):
        refuse(f"{context}: expected JSON array")
    for item in parsed:
        if not isinstance(item, str) or "\x00" in item:
            refuse(f"{context}: expected string array")
    return parsed


def parse_routes(entries: list[str], context: str, *, allow_empty: bool) -> str:
    if not entries:
        if allow_empty:
            return ""
        refuse(f"{context}: empty route list is unsupported")
    canonical: list[str] = []
    for entry in entries:
        if not entry or any(ord(char) < 33 or ord(char) > 126 for char in entry):
            refuse(f"{context}: invalid route entry")
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError:
            refuse(f"{context}: invalid route entry")
        canonical.append(str(network))
    joined = ",".join(canonical)
    if len(joined) > 512:
        refuse(f"{context}: route list exceeds supported length")
    return joined


def parse_dns(entries: list[str], context: str) -> str:
    if not entries:
        return "-"
    canonical: list[str] = []
    for entry in entries:
        if not entry or any(ord(char) < 33 or ord(char) > 126 for char in entry):
            refuse(f"{context}: invalid DNS entry")
        if "%" in entry:
            refuse(f"{context}: scoped IPv6 DNS is unsupported")
        try:
            address = ipaddress.ip_address(entry)
        except ValueError:
            refuse(f"{context}: DNS entries must be IP addresses")
        canonical.append(str(address))
    joined = ",".join(canonical)
    if len(joined) > 160:
        refuse(f"{context}: DNS list exceeds supported length")
    return joined


def valid_peer_name(name: str) -> bool:
    if not (1 <= len(name) <= 48):
        return False
    for char in name:
        code = ord(char)
        if not (
            65 <= code <= 90
            or 97 <= code <= 122
            or 48 <= code <= 57
            or char in "._-"
        ):
            return False
    return True


def parse_pool(text: str, context: str, version: int):
    text = require_text(text, context)
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        refuse(f"{context}: invalid CIDR")
    if network.version != version:
        refuse(f"{context}: wrong address family")
    width = 32 if version == 4 else 128
    if network.prefixlen < 1 or network.prefixlen > width - 2:
        refuse(f"{context}: unsupported prefix length")
    packed = network.network_address.packed
    if version == 4:
        if packed[0] in (0, 127) or packed[0] >= 224:
            refuse(f"{context}: unsupported IPv4 pool")
    else:
        if packed[0] in (0, 255) or (packed[0] == 254 and packed[1] >= 128):
            refuse(f"{context}: unsupported IPv6 pool")
    gateway = network.network_address + 1
    if gateway not in network or gateway == network.broadcast_address:
        refuse(f"{context}: unsupported pool gateway")
    return network, gateway, network.prefixlen


def parse_client_address(value, context: str, version: int, network, gateway):
    text = require_text(value, context)
    if "%" in text:
        refuse(f"{context}: scoped IPv6 is unsupported")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        refuse(f"{context}: invalid address")
    if address.version != version:
        refuse(f"{context}: wrong address family")
    if address not in network:
        refuse(f"{context}: address outside interface pool")
    if address == network.network_address or address == gateway:
        refuse(f"{context}: reserved address")
    if version == 4 and address == network.broadcast_address:
        refuse(f"{context}: broadcast address")
    return str(address)


def format_endpoint(host: str, port: int) -> str:
    host = require_text(host, "user_configs_table.host")
    if not host:
        refuse("user_configs_table: empty host")
    if any(ord(char) < 33 or ord(char) > 126 for char in host):
        refuse("user_configs_table: invalid host")
    bracketed = host.startswith("[") or host.endswith("]")
    if bracketed:
        if not (host.startswith("[") and host.endswith("]")):
            refuse("user_configs_table: malformed bracketed host")
        bare = host[1:-1]
        try:
            address = ipaddress.ip_address(bare)
        except ValueError:
            refuse("user_configs_table: invalid bracketed host")
        if address.version != 6 or address == ipaddress.IPv6Address("::"):
            refuse("user_configs_table: invalid bracketed host")
        return f"[{bare}]:{port}"
    bare = host
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        address = None
    if address is not None:
        if address.version == 6:
            if address == ipaddress.IPv6Address("::"):
                refuse("user_configs_table: unspecified host")
            return f"[{bare}]:{port}"
        if address == ipaddress.IPv4Address("0.0.0.0"):
            refuse("user_configs_table: unspecified host")
        return f"{bare}:{port}"
    if ":" in bare or "[" in bare or "]" in bare:
        refuse("user_configs_table: invalid host")
    if len(bare) > 253:
        refuse("user_configs_table: host too long")
    labels = bare.split(".")
    numeric = True
    for label in labels:
        if not (1 <= len(label) <= 63) or label.startswith("-") or label.endswith("-"):
            refuse("user_configs_table: invalid host")
        for char in label:
            code = ord(char)
            if 65 <= code <= 90 or 97 <= code <= 122:
                numeric = False
            elif 48 <= code <= 57:
                pass
            elif code == 45:
                numeric = False
            else:
                refuse("user_configs_table: invalid host")
    if numeric:
        try:
            address = ipaddress.ip_address(bare)
        except ValueError:
            refuse("user_configs_table: invalid host")
        if address.version != 4 or address == ipaddress.IPv4Address("0.0.0.0"):
            refuse("user_configs_table: invalid host")
    return f"{bare}:{port}"


def load_v15_state(source_db: Path) -> dict:
    if not source_db.is_file():
        refuse("source database is not a regular file")
    uri = "file:" + quote(str(source_db.resolve()), safe="/") + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        refuse("cannot open SQLite database read-only")
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        for table in EXPECTED_TABLES:
            found = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                (table,),
            ).fetchone()
            if not found:
                refuse(f"unsupported schema: missing {table}")

        interface_cols = validate_schema(
            conn, "interfaces_table", INTERFACE_REQUIRED, INTERFACE_COLUMNS
        )
        client_cols = validate_schema(
            conn, "clients_table", CLIENT_REQUIRED, CLIENT_COLUMNS
        )
        config_cols = validate_schema(
            conn, "user_configs_table", USER_CONFIG_REQUIRED, USER_CONFIG_COLUMNS
        )
        hooks_cols = validate_schema(
            conn, "hooks_table", HOOKS_REQUIRED, HOOKS_COLUMNS
        )

        interfaces = rows_as_dicts(conn, "interfaces_table")
        if len(interfaces) != 1:
            refuse("unsupported: expected exactly one interface row")
        interface = interfaces[0]
        interface_name = require_text(
            get(interface, "name"), "interfaces_table.name"
        )
        if not interface_name:
            refuse("interfaces_table: empty name")

        listen_port = require_int(
            get(interface, "port"), "interfaces_table.port"
        )
        if not (1 <= listen_port <= 65535):
            refuse("interfaces_table: invalid port")
        interface_enabled = require_boolean_int(
            get(interface, "enabled"), "interfaces_table.enabled"
        )
        if not interface_enabled:
            refuse("interfaces_table: disabled interface is unsupported")
        require_supported_mtu(get(interface, "mtu"), "interfaces_table")
        routing_table = require_text(
            get(interface, "routing_table", "auto"),
            "interfaces_table.routing_table",
        )
        if routing_table != "auto":
            refuse("interfaces_table: unsupported routing_table")
        firewall_enabled = require_boolean_int(
            get(interface, "firewall_enabled", 0),
            "interfaces_table.firewall_enabled",
        )
        if firewall_enabled:
            refuse("interfaces_table: unsupported firewall_enabled")
        require_supported_awg_interface(interface, "interfaces_table", interface_cols)

        net4, gateway4, prefix4 = parse_pool(
            get(interface, "ipv4_cidr"), "interfaces_table.ipv4_cidr", 4
        )
        net6, gateway6, prefix6 = parse_pool(
            get(interface, "ipv6_cidr"), "interfaces_table.ipv6_cidr", 6
        )
        private_key = require_text(
            get(interface, "private_key"), "interfaces_table.private_key"
        )
        public_key = require_text(
            get(interface, "public_key"), "interfaces_table.public_key"
        )
        pools = f"{gateway4}/{prefix4},{gateway6}/{prefix6}"

        configs = rows_as_dicts(conn, "user_configs_table")
        if len(configs) != 1:
            refuse("unsupported: expected exactly one user_configs row")
        config = configs[0]
        if require_text(get(config, "id"), "user_configs_table.id") != interface_name:
            refuse("unsupported: user_configs does not match interface")
        require_supported_mtu(get(config, "default_mtu"), "user_configs_table.default_mtu")
        require_supported_keepalive(
            get(config, "default_persistent_keepalive"),
            "user_configs_table.default_persistent_keepalive",
        )
        default_dns_list = parse_json_list(
            get(config, "default_dns"), "user_configs_table.default_dns", nullable=False
        )
        default_dns = parse_dns(default_dns_list, "user_configs_table.default_dns")
        default_allowed_list = parse_json_list(
            get(config, "default_allowed_ips"),
            "user_configs_table.default_allowed_ips",
            nullable=False,
        )
        default_allowed = parse_routes(
            default_allowed_list,
            "user_configs_table.default_allowed_ips",
            allow_empty=False,
        )
        endpoint_host = require_text(
            get(config, "host"), "user_configs_table.host"
        )
        endpoint_port = require_int(
            get(config, "port"), "user_configs_table.port"
        )
        if not (1 <= endpoint_port <= 65535):
            refuse("user_configs_table: invalid port")
        endpoint = format_endpoint(endpoint_host, endpoint_port)
        for field in ("default_j_c", "default_j_min", "default_j_max"):
            allowed = {
                "default_j_c": (None, 7),
                "default_j_min": (None, 10),
                "default_j_max": (None, 1000),
            }[field]
            if field in config_cols:
                expect_in(
                    get(config, field), allowed, "user_configs_table", field
                )
        for field in ("default_i1", "default_i2", "default_i3", "default_i4", "default_i5"):
            if field in config_cols:
                expect_in(
                    get(config, field), (None,), "user_configs_table", field
                )

        hooks_rows = rows_as_dicts(conn, "hooks_table")
        if len(hooks_rows) > 1:
            refuse("unsupported: multiple hooks rows")
        if hooks_rows:
            hooks_row = hooks_rows[0]
            if require_text(get(hooks_row, "id"), "hooks_table.id") != interface_name:
                refuse("unsupported: hooks does not match interface")
            require_supported_hooks(
                "hooks_table", hooks_row, ("pre_up", "post_up", "pre_down", "post_down")
            )

        one_time_links = conn.execute(
            "SELECT COUNT(*) FROM one_time_links_table"
        ).fetchone()[0]
        if one_time_links:
            refuse("unsupported: one-time links are not migrated")

        users = conn.execute("SELECT id FROM users_table").fetchall()
        if len(users) > 1:
            refuse("unsupported: multiple users are not migrated")
        user_id = users[0][0] if users else None
        if user_id is not None and not isinstance(user_id, int):
            refuse("unsupported: invalid user id")

        clients = rows_as_dicts(conn, "clients_table")
        for client in clients:
            require_int(get(client, "id"), "clients_table.id")
        clients.sort(key=lambda row: get(row, "id"))
        peers: list[dict] = []
        seen_names: set[str] = set()
        seen_v4: set[str] = set()
        seen_v6: set[str] = set()
        for client in clients:
            row_id = get(client, "id")
            context = f"clients_table row {row_id}"
            if require_text(get(client, "interface_id"), f"{context}.interface_id") != interface_name:
                refuse(f"{context}: belongs to another interface")
            client_user = require_int(get(client, "user_id"), f"{context}.user_id")
            if user_id is not None and client_user != user_id:
                refuse(f"{context}: belongs to another user")
            name = require_text(get(client, "name"), f"{context}.name")
            if not valid_peer_name(name):
                refuse(f"{context}: unsupported name")
            if name in seen_names:
                refuse(f"{context}: duplicate peer name")
            seen_names.add(name)

            address4 = parse_client_address(
                get(client, "ipv4_address"), f"{context}.ipv4_address", 4, net4, gateway4
            )
            address6 = parse_client_address(
                get(client, "ipv6_address"), f"{context}.ipv6_address", 6, net6, gateway6
            )
            if address4 in seen_v4:
                refuse(f"{context}: duplicate IPv4 address")
            if address6 in seen_v6:
                refuse(f"{context}: duplicate IPv6 address")
            seen_v4.add(address4)
            seen_v6.add(address6)

            require_supported_hooks(
                context, client, ("pre_up", "post_up", "pre_down", "post_down")
            )
            if get(client, "expires_at") is not None:
                refuse(f"{context}: unsupported expires_at")

            allowed_entries = parse_json_list(
                get(client, "allowed_ips"), f"{context}.allowed_ips", nullable=True
            )
            if allowed_entries is None:
                allowed_override = ""
            else:
                allowed_override = parse_routes(
                    allowed_entries, f"{context}.allowed_ips", allow_empty=False
                )
            server_allowed = parse_json_list(
                get(client, "server_allowed_ips"),
                f"{context}.server_allowed_ips",
                nullable=False,
            )
            if server_allowed:
                refuse(f"{context}: unsupported server_allowed_ips")
            firewall_entries = parse_json_list(
                get(client, "firewall_ips"), f"{context}.firewall_ips", nullable=True
            )
            if firewall_entries:
                refuse(f"{context}: unsupported firewall_ips")

            require_supported_keepalive(
                get(client, "persistent_keepalive"), context
            )
            require_supported_mtu(get(client, "mtu"), context)
            require_supported_awg_client(client, context, client_cols)

            dns_entries = parse_json_list(
                get(client, "dns"), f"{context}.dns", nullable=True
            )
            if dns_entries is None:
                dns_override = ""
            else:
                dns_override = parse_dns(dns_entries, f"{context}.dns")
            if get(client, "server_endpoint") is not None:
                refuse(f"{context}: unsupported server_endpoint")

            enabled = require_boolean_int(
                get(client, "enabled"), f"{context}.enabled"
            )
            peers.append(
                {
                    "name": name,
                    "address": f"{address4},{address6}",
                    "privateKey": require_text(
                        get(client, "private_key"), f"{context}.private_key"
                    ),
                    "publicKey": require_text(
                        get(client, "public_key"), f"{context}.public_key"
                    ),
                    "preSharedKey": require_text(
                        get(client, "pre_shared_key"), f"{context}.pre_shared_key"
                    ),
                    "enabled": enabled,
                    "allowed": allowed_override,
                    "dns": dns_override,
                }
            )

        return {
            "version": 2,
            "address": pools,
            "endpoint": endpoint,
            "listen": listen_port,
            "allowed": default_allowed,
            "dns": default_dns,
            "privateKey": private_key,
            "publicKey": public_key,
            "peers": peers,
        }
    except sqlite3.Error:
        refuse("cannot read SQLite database")
    finally:
        conn.close()


def write_snapshot(directory: str, state: dict) -> Path:
    snapshot = Path(directory) / "state.json"
    descriptor = os.open(
        snapshot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    try:
        encoded = json.dumps(state, separators=(",", ":")).encode("utf-8")
        if len(encoded) >= MAX_STATE_BYTES:
            refuse("converted state exceeds supported size")
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(encoded)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return snapshot


def import_database(source_db: Path, new_dir: Path, bloodwire: Path = BLOODWIRE) -> None:
    new_dir = Path(os.path.abspath(os.fspath(new_dir)))
    if os.path.lexists(str(new_dir)):
        refuse("destination directory already exists")
    if not bloodwire.is_file():
        refuse("bloodwire executable not found")
    state = load_v15_state(source_db)
    with tempfile.TemporaryDirectory(prefix="bloodwire-v15-") as tmp:
        snapshot = write_snapshot(tmp, state)
        try:
            result = subprocess.run(
                [str(bloodwire), "restore", str(new_dir), str(snapshot)],
                cwd=str(ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            refuse("failed to run bloodwire restore")
        if result.returncode != 0:
            refuse(f"bloodwire restore rejected the converted state (exit {result.returncode})")
    if not (new_dir / "state.json").is_file():
        refuse("bloodwire restore did not create state.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert a trusted wg-easy v15 SQLite database into a new Bloodwire state directory."
    )
    parser.add_argument("source_db", type=Path, help="wg-easy v15 SQLite file (read-only)")
    parser.add_argument("new_dir", type=Path, help="new Bloodwire directory (must not exist)")
    args = parser.parse_args(argv)
    try:
        import_database(args.source_db, args.new_dir)
    except MigrationError as error:
        print(f"import_v15: {error}", file=sys.stderr)
        return 1
    except Exception:
        print("import_v15: failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
