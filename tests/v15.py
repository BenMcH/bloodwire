#!/usr/bin/env python3
"""Synthetic offline tests for tools/import_v15.py.

Fixtures use the public wg-easy v15.5.0 SQLite schema and locally generated
WireGuard keys. No network access is used and test output never includes key
material.
"""

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "import_v15.py"
BLOODWIRE = ROOT / "bloodwire"


@dataclass(frozen=True)
class Keys:
    server_private: str
    server_public: str
    client1_private: str
    client1_public: str
    client1_psk: str
    client2_private: str
    client2_public: str
    client2_psk: str

    def secrets(self):
        return (
            ("server private", self.server_private),
            ("server public", self.server_public),
            ("client 1 private", self.client1_private),
            ("client 1 public", self.client1_public),
            ("client 1 psk", self.client1_psk),
            ("client 2 private", self.client2_private),
            ("client 2 public", self.client2_public),
            ("client 2 psk", self.client2_psk),
        )


def _run_wg(args, stdin=None):
    return subprocess.check_output(
        ["wg"] + args, input=stdin, text=True, timeout=10
    ).strip()


def generate_keys():
    server_private = _run_wg(["genkey"])
    server_public = _run_wg(["pubkey"], stdin=server_private + "\n")
    c1_private = _run_wg(["genkey"])
    c1_public = _run_wg(["pubkey"], stdin=c1_private + "\n")
    c1_psk = _run_wg(["genpsk"])
    c2_private = _run_wg(["genkey"])
    c2_public = _run_wg(["pubkey"], stdin=c2_private + "\n")
    c2_psk = _run_wg(["genpsk"])
    keys = Keys(
        server_private=server_private,
        server_public=server_public,
        client1_private=c1_private,
        client1_public=c1_public,
        client1_psk=c1_psk,
        client2_private=c2_private,
        client2_public=c2_public,
        client2_psk=c2_psk,
    )
    values = [value for _, value in keys.secrets()]
    if len(set(values)) != len(values) or not all(values):
        raise RuntimeError("wg generated incomplete or duplicate key material")
    return keys


SCHEMA = """
CREATE TABLE clients_table (
  id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
  user_id integer NOT NULL,
  interface_id text NOT NULL,
  name text NOT NULL,
  ipv4_address text NOT NULL,
  ipv6_address text NOT NULL,
  pre_up text DEFAULT '' NOT NULL,
  post_up text DEFAULT '' NOT NULL,
  pre_down text DEFAULT '' NOT NULL,
  post_down text DEFAULT '' NOT NULL,
  private_key text NOT NULL,
  public_key text NOT NULL,
  pre_shared_key text NOT NULL,
  expires_at text,
  allowed_ips text,
  server_allowed_ips text NOT NULL,
  firewall_ips text,
  persistent_keepalive integer NOT NULL,
  mtu integer NOT NULL,
  j_c integer,
  j_min integer,
  j_max integer,
  i1 text, i2 text, i3 text, i4 text, i5 text,
  content_padding_addition text,
  rekey_after_time text,
  rekey_timeout text,
  reject_after_time text,
  keepalive_timeout text,
  max_handshake_attempts text,
  disable_cookies integer,
  dns text,
  server_endpoint text,
  enabled integer NOT NULL,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE general_table (
  id integer PRIMARY KEY DEFAULT 1 NOT NULL,
  setup_step integer NOT NULL,
  session_password text NOT NULL,
  session_timeout integer NOT NULL,
  metrics_prometheus integer NOT NULL,
  metrics_json integer NOT NULL,
  metrics_password text,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE hooks_table (
  id text PRIMARY KEY NOT NULL,
  pre_up text NOT NULL,
  post_up text NOT NULL,
  pre_down text NOT NULL,
  post_down text NOT NULL,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE interfaces_table (
  name text PRIMARY KEY NOT NULL,
  device text NOT NULL,
  port integer NOT NULL,
  private_key text NOT NULL,
  public_key text NOT NULL,
  ipv4_cidr text NOT NULL,
  ipv6_cidr text NOT NULL,
  mtu integer NOT NULL,
  routing_table text DEFAULT 'auto' NOT NULL,
  j_c integer DEFAULT 7,
  j_min integer DEFAULT 10,
  j_max integer DEFAULT 1000,
  s1 integer DEFAULT 128,
  s2 integer DEFAULT 56,
  s3 integer,
  s4 integer,
  h1 text, h2 text, h3 text, h4 text,
  i1 text, i2 text, i3 text, i4 text, i5 text,
  header_protection_key text,
  content_padding_addition text,
  rekey_after_time text,
  rekey_timeout text,
  reject_after_time text,
  keepalive_timeout text,
  max_handshake_attempts text,
  random_trailers integer,
  disable_cookies integer,
  enabled integer NOT NULL,
  firewall_enabled integer DEFAULT 0 NOT NULL,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE one_time_links_table (
  id integer PRIMARY KEY NOT NULL,
  one_time_link text NOT NULL,
  expires_at text NOT NULL,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE users_table (
  id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
  username text NOT NULL,
  password text,
  email text,
  name text NOT NULL,
  role integer NOT NULL,
  totp_key text,
  totp_verified integer NOT NULL,
  enabled integer NOT NULL,
  oauth_provider text,
  oauth_id text,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
CREATE TABLE user_configs_table (
  id text PRIMARY KEY NOT NULL,
  default_mtu integer NOT NULL,
  default_persistent_keepalive integer NOT NULL,
  default_dns text NOT NULL,
  default_allowed_ips text NOT NULL,
  default_j_c integer DEFAULT 7,
  default_j_min integer DEFAULT 10,
  default_j_max integer DEFAULT 1000,
  default_i1 text, default_i2 text, default_i3 text,
  default_i4 text, default_i5 text,
  host text NOT NULL,
  port integer NOT NULL,
  created_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL,
  updated_at text DEFAULT (CURRENT_TIMESTAMP) NOT NULL
);
"""


def build_database(path, keys):
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA)
        conn.execute(
            """INSERT INTO general_table
            (id, setup_step, session_password, session_timeout, metrics_prometheus, metrics_json)
            VALUES (1, 0, 'synthetic-session', 3600, 0, 0)"""
        )
        conn.execute(
            """INSERT INTO users_table
            (id, username, name, role, totp_verified, enabled)
            VALUES (1, 'admin', 'Admin', 0, 0, 1)"""
        )
        conn.execute(
            """INSERT INTO interfaces_table
            (name, device, port, private_key, public_key, ipv4_cidr, ipv6_cidr,
             mtu, enabled, firewall_enabled, routing_table,
             j_c, j_min, j_max, s1, s2, h1, h2, h3, h4)
            VALUES (?, 'eth0', ?, ?, ?, ?, ?, 1420, 1, 0, 'auto',
                    7, 10, 1000, 128, 56, '12345', '23456', '34567', '45678')""",
            (
                "wg0",
                51820,
                keys.server_private,
                keys.server_public,
                "10.66.0.0/24",
                "fd42:1234:5678:9abc::/64",
            ),
        )
        conn.execute(
            """INSERT INTO hooks_table (id, pre_up, post_up, pre_down, post_down)
            VALUES ('wg0', '', '', '', '')"""
        )
        conn.execute(
            """INSERT INTO user_configs_table
            (id, default_mtu, default_persistent_keepalive, default_dns,
             default_allowed_ips, default_j_c, default_j_min, default_j_max,
             host, port)
            VALUES ('wg0', 1420, 0, ?, ?, 7, 10, 1000, ?, ?)""",
            (
                json.dumps(["1.1.1.1", "2606:4700:4700::1111"]),
                json.dumps(["0.0.0.0/0", "::/0"]),
                "vpn.example.org",
                443,
            ),
        )
        client_columns = """id, user_id, interface_id, name, ipv4_address,
            ipv6_address, pre_up, post_up, pre_down, post_down,
            private_key, public_key, pre_shared_key, expires_at,
            allowed_ips, server_allowed_ips, firewall_ips,
            persistent_keepalive, mtu, j_c, j_min, j_max, dns,
            server_endpoint, enabled"""
        conn.execute(
            f"""INSERT INTO clients_table ({client_columns})
            VALUES (1, 1, 'wg0', 'phone', '10.66.0.2',
                    'fd42:1234:5678:9abc::100', '', '', '', '',
                    ?, ?, ?, NULL, ?, '[]', NULL,
                    0, 1420, 7, 10, 1000, ?, NULL, 1)""",
            (
                keys.client1_private,
                keys.client1_public,
                keys.client1_psk,
                json.dumps(["10.66.0.0/24", "fd42:1234:5678:9abc::/64"]),
                json.dumps(["9.9.9.9"]),
            ),
        )
        conn.execute(
            f"""INSERT INTO clients_table ({client_columns})
            VALUES (2, 1, 'wg0', 'laptop', '10.66.0.3',
                    'fd42:1234:5678:9abc::101', '', '', '', '',
                    ?, ?, ?, NULL, NULL, '[]', NULL,
                    25, 1420, 7, 10, 1000, NULL, NULL, 0)""",
            (
                keys.client2_private,
                keys.client2_public,
                keys.client2_psk,
            ),
        )
        conn.commit()
    finally:
        conn.close()


class ImportV15Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BLOODWIRE.exists():
            raise AssertionError("bloodwire binary not found at ./bloodwire")
        if not TOOL.exists():
            raise AssertionError("tools/import_v15.py not found")
        cls.keys = generate_keys()

    def make_source(self, tmp_path, name="source.db"):
        directory = tmp_path / "source"
        directory.mkdir(mode=0o700, exist_ok=True)
        path = directory / name
        build_database(path, self.keys)
        os.chmod(path, 0o444)
        return directory, path

    def copy_and_mutate(self, source, destination, statements, keys=None):
        shutil.copyfile(source, destination)
        conn = sqlite3.connect(str(destination))
        try:
            for sql, parameters in statements:
                conn.execute(sql, parameters)
            conn.commit()
        finally:
            conn.close()

    def run_tool(self, db_path, new_dir):
        return subprocess.run(
            [sys.executable, str(TOOL), str(db_path), str(new_dir)],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )

    def run_bloodwire(self, *args):
        return subprocess.run(
            [str(BLOODWIRE), *map(str, args)],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )

    def assert_no_secret_output(self, result):
        output = (result.stdout or "") + "\n" + (result.stderr or "")
        leaked = [
            label for label, value in self.keys.secrets() if value and value in output
        ]
        if leaked:
            self.fail(
                "CLI output contained secret material (" + ", ".join(leaked) + ")"
            )

    def assert_secret_equal(self, actual, expected, label):
        if actual != expected:
            self.fail("state.json did not preserve " + label)

    def assert_state_matches(self, state):
        self.assertEqual(state["version"], 2)
        self.assertEqual(
            state["address"], "10.66.0.1/24,fd42:1234:5678:9abc::1/64"
        )
        self.assertEqual(state["endpoint"], "vpn.example.org:443")
        self.assertEqual(state["listen"], 51820)
        self.assertEqual(state["allowed"], "0.0.0.0/0,::/0")
        self.assertEqual(state["dns"], "1.1.1.1,2606:4700:4700::1111")
        self.assert_secret_equal(state["privateKey"], self.keys.server_private, "server private key")
        self.assert_secret_equal(state["publicKey"], self.keys.server_public, "server public key")
        peers = state["peers"]
        self.assertEqual(len(peers), 2)

        phone, laptop = peers
        self.assertEqual(phone["name"], "phone")
        self.assertEqual(
            phone["address"], "10.66.0.2,fd42:1234:5678:9abc::100"
        )
        self.assert_secret_equal(phone["privateKey"], self.keys.client1_private, "phone private key")
        self.assert_secret_equal(phone["publicKey"], self.keys.client1_public, "phone public key")
        self.assert_secret_equal(phone["preSharedKey"], self.keys.client1_psk, "phone preshared key")
        self.assertIs(phone["enabled"], True)
        self.assertEqual(
            phone["allowed"], "10.66.0.0/24,fd42:1234:5678:9abc::/64"
        )
        self.assertEqual(phone["dns"], "9.9.9.9")

        self.assertEqual(laptop["name"], "laptop")
        self.assertEqual(
            laptop["address"], "10.66.0.3,fd42:1234:5678:9abc::101"
        )
        self.assert_secret_equal(laptop["privateKey"], self.keys.client2_private, "laptop private key")
        self.assert_secret_equal(laptop["publicKey"], self.keys.client2_public, "laptop public key")
        self.assert_secret_equal(laptop["preSharedKey"], self.keys.client2_psk, "laptop preshared key")
        self.assertIs(laptop["enabled"], False)
        self.assertEqual(laptop["allowed"], "")
        self.assertEqual(laptop["dns"], "")

    def test_roundtrip_and_read_only_source(self):
        with tempfile.TemporaryDirectory(prefix="bloodwire-v15-") as tmp:
            tmp_path = Path(tmp)
            source_dir, source_db = self.make_source(tmp_path)
            before_entries = sorted(p.name for p in source_dir.iterdir())
            before_hash = hashlib.sha256(source_db.read_bytes()).hexdigest()
            target = tmp_path / "new-state"

            result = self.run_tool(source_db, target)
            self.assert_no_secret_output(result)
            if result.returncode != 0:
                self.fail("import_v15 exited with status %d" % result.returncode)
            self.assertEqual(result.stdout, "")

            after_entries = sorted(p.name for p in source_dir.iterdir())
            after_hash = hashlib.sha256(source_db.read_bytes()).hexdigest()
            self.assertEqual(before_entries, after_entries)
            self.assertEqual(before_hash, after_hash)
            self.assertEqual(stat.S_IMODE(source_db.stat().st_mode), 0o444)

            state_path = target / "state.json"
            self.assertTrue(state_path.is_file())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode) & 0o077, 0)
            self.assertEqual(stat.S_IMODE(state_path.stat().st_mode) & 0o077, 0)
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assert_state_matches(state)

            backup = tmp_path / "backup.json"
            backup_result = self.run_bloodwire("backup", target, backup)
            self.assert_no_secret_output(backup_result)
            self.assertEqual(backup_result.returncode, 0)
            exported = json.loads(backup.read_text(encoding="utf-8"))
            self.assert_state_matches(exported)

            restored_again = tmp_path / "restored-again"
            restore_result = self.run_bloodwire("restore", restored_again, backup)
            self.assert_no_secret_output(restore_result)
            self.assertEqual(restore_result.returncode, 0)
            second = json.loads(
                (restored_again / "state.json").read_text(encoding="utf-8")
            )
            self.assert_state_matches(second)

    def test_mapping_edge_cases(self):
        with tempfile.TemporaryDirectory(prefix="bloodwire-v15-edge-") as tmp:
            tmp_path = Path(tmp)
            source_dir, base = self.make_source(tmp_path)
            mutated = tmp_path / "edge.db"
            self.copy_and_mutate(
                base,
                mutated,
                [
                    (
                        "UPDATE user_configs_table SET host = ?, port = ?, default_dns = ?",
                        ("2001:db8::5", 8443, "[]"),
                    ),
                    (
                        "UPDATE clients_table SET dns = ?, ipv6_address = ? WHERE id = 1",
                        (
                            json.dumps(["9.9.9.9", "2620:119:35::35"]),
                            "FD42:1234:5678:9ABC:0:0:0:100",
                        ),
                    ),
                ],
            )
            target = tmp_path / "edge-state"
            result = self.run_tool(mutated, target)
            self.assert_no_secret_output(result)
            if result.returncode != 0:
                self.fail("edge conversion failed with status %d" % result.returncode)
            state = json.loads((target / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["endpoint"], "[2001:db8::5]:8443")
            self.assertEqual(state["listen"], 51820)
            self.assertEqual(state["dns"], "-")
            self.assertEqual(
                state["peers"][0]["address"],
                "10.66.0.2,fd42:1234:5678:9abc::100",
            )
            self.assertEqual(state["peers"][0]["dns"], "9.9.9.9,2620:119:35::35")

    def test_explicit_empty_dns_override(self):
        with tempfile.TemporaryDirectory(prefix="bloodwire-v15-dns-") as tmp:
            tmp_path = Path(tmp)
            source_dir, base = self.make_source(tmp_path)
            mutated = tmp_path / "empty-dns.db"
            self.copy_and_mutate(
                base,
                mutated,
                [("UPDATE clients_table SET dns = '[]' WHERE id = 1", ())],
            )
            target = tmp_path / "dns-state"
            result = self.run_tool(mutated, target)
            self.assert_no_secret_output(result)
            if result.returncode != 0:
                self.fail("empty DNS conversion failed with status %d" % result.returncode)
            state = json.loads((target / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["peers"][0]["dns"], "-")

    def test_invalid_databases_and_existing_target_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="bloodwire-v15-badsql-") as tmp:
            tmp_path = Path(tmp)
            source_dir, source_db = self.make_source(tmp_path)

            existing = tmp_path / "exists"
            existing.mkdir()
            result = self.run_tool(source_db, existing)
            self.assert_no_secret_output(result)
            self.assertNotEqual(result.returncode, 0)

            not_sqlite = tmp_path / "not-sqlite.db"
            not_sqlite.write_text("this is not sqlite\n", encoding="utf-8")
            result = self.run_tool(not_sqlite, tmp_path / "out-not-sqlite")
            self.assert_no_secret_output(result)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((tmp_path / "out-not-sqlite").exists())

            missing_table = tmp_path / "missing-table.db"
            self.copy_and_mutate(
                source_db, missing_table, [("DROP TABLE hooks_table", ())]
            )
            result = self.run_tool(missing_table, tmp_path / "out-missing-table")
            self.assert_no_secret_output(result)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((tmp_path / "out-missing-table").exists())

    def test_unsupported_fields_are_rejected_without_creating_target(self):
        with tempfile.TemporaryDirectory(prefix="bloodwire-v15-reject-") as tmp:
            tmp_path = Path(tmp)
            source_dir, base = self.make_source(tmp_path)
            cases = [
                ("expiry", "UPDATE clients_table SET expires_at = '2030-01-01T00:00:00.000Z' WHERE id = 1"),
                ("client hook", "UPDATE clients_table SET post_up = 'iptables -A FORWARD -j ACCEPT' WHERE id = 1"),
                ("server allowed ips", "UPDATE clients_table SET server_allowed_ips = '[\"192.168.0.0/16\"]' WHERE id = 1"),
                ("firewall ips", "UPDATE clients_table SET firewall_ips = '[\"10.0.0.0/8\"]' WHERE id = 1"),
                ("firewall enabled", "UPDATE interfaces_table SET firewall_enabled = 1"),
                ("interface mtu", "UPDATE interfaces_table SET mtu = 1380"),
                ("client mtu", "UPDATE clients_table SET mtu = 1380 WHERE id = 1"),
                ("routing table", "UPDATE interfaces_table SET routing_table = 'off'"),
                ("server hook", "UPDATE hooks_table SET pre_up = 'echo unsupported'"),
                ("amnezia interface", "UPDATE interfaces_table SET j_c = 8"),
                ("amnezia client", "UPDATE clients_table SET i1 = '<b 0x1234>' WHERE id = 1"),
                ("keepalive", "UPDATE clients_table SET persistent_keepalive = 30 WHERE id = 1"),
                ("server endpoint", "UPDATE clients_table SET server_endpoint = '192.0.2.1:1234' WHERE id = 1"),
                ("route host bits", "UPDATE clients_table SET allowed_ips = '[\"10.0.0.1/24\"]' WHERE id = 1"),
                ("empty route override", "UPDATE clients_table SET allowed_ips = '[]' WHERE id = 1"),
                ("dns hostname", "UPDATE clients_table SET dns = '[\"dns.example.org\"]' WHERE id = 1"),
                ("malformed JSON", "UPDATE clients_table SET allowed_ips = 'not json' WHERE id = 1"),
                ("one-time link", "INSERT INTO one_time_links_table (id, one_time_link, expires_at) VALUES (1, 'token', '2030-01-01')"),
                ("multiple users", "INSERT INTO users_table (id, username, name, role, totp_verified, enabled) VALUES (2, 'second', 'Second', 1, 0, 1)"),
                ("multiple interfaces", "INSERT INTO interfaces_table (name, device, port, private_key, public_key, ipv4_cidr, ipv6_cidr, mtu, enabled) VALUES ('wg1', 'eth1', 51821, 'sp', 'spub', '10.9.0.0/24', 'fd42:1::/64', 1420, 1)"),
                ("invalid name", "UPDATE clients_table SET name = 'bad name' WHERE id = 1"),
                ("duplicate name", "UPDATE clients_table SET name = 'phone' WHERE id = 2"),
                ("address outside pool", "UPDATE clients_table SET ipv4_address = '10.99.0.5' WHERE id = 1"),
                ("disabled interface", "UPDATE interfaces_table SET enabled = 0"),
                ("empty host", "UPDATE user_configs_table SET host = ''"),
                ("ipv6 prefix too broad", "UPDATE interfaces_table SET ipv6_cidr = 'fd42::/128'"),
                ("unknown column", "ALTER TABLE clients_table ADD COLUMN future_field TEXT"),
            ]
            for index, (label, sql) in enumerate(cases):
                with self.subTest(case=label):
                    mutated = tmp_path / ("case-%d.db" % index)
                    self.copy_and_mutate(base, mutated, [(sql, ())])
                    target = tmp_path / ("out-%d" % index)
                    result = self.run_tool(mutated, target)
                    self.assert_no_secret_output(result)
                    self.assertNotEqual(
                        result.returncode,
                        0,
                        "unsupported input was accepted: %s" % label,
                    )
                    self.assertFalse(
                        target.exists(),
                        "rejected input created destination: %s" % label,
                    )

            with self.subTest(case="mismatched key pair"):
                mutated = tmp_path / "bad-key.db"
                self.copy_and_mutate(
                    base,
                    mutated,
                    [
                        (
                            "UPDATE clients_table SET public_key = ? WHERE id = 1",
                            (self.keys.server_public,),
                        )
                    ],
                )
                target = tmp_path / "out-bad-key"
                result = self.run_tool(mutated, target)
                self.assert_no_secret_output(result)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
