#!/usr/bin/env python3
"""Independent compatibility tests for importing wg-easy v14 configs.

The fixture is synthetic and generated locally with WireGuard's key utilities.
No network access is used. Test output never includes generated key material.
"""

import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLOODWIRE = ROOT / "bloodwire"

SERVER_ADDRESS = "10.8.0.1"
CLIENT_ADDRESS = "10.8.0.2"
ENDPOINT = "example.org:51820"
ALLOWED_IPS = "10.8.0.0/24"
DNS = "1.1.1.1"


@dataclass(frozen=True)
class Keys:
    server_private: str
    server_public: str
    client_private: str
    client_public: str
    preshared: str

    def as_secret_map(self):
        return {
            "server private key": self.server_private,
            "server public key": self.server_public,
            "client private key": self.client_private,
            "client public key": self.client_public,
            "client preshared key": self.preshared,
        }


def _run_wg(args, stdin=None):
    return subprocess.check_output(
        ["wg"] + args,
        input=stdin,
        text=True,
        timeout=10,
    ).strip()


def generate_keys():
    """Generate independent server/client keys and a preshared key via wg."""
    server_private = _run_wg(["genkey"])
    server_public = _run_wg(["pubkey"], stdin=server_private + "\n")
    client_private = _run_wg(["genkey"])
    client_public = _run_wg(["pubkey"], stdin=client_private + "\n")
    preshared = _run_wg(["genpsk"])
    keys = Keys(
        server_private=server_private,
        server_public=server_public,
        client_private=client_private,
        client_public=client_public,
        preshared=preshared,
    )
    values = keys.as_secret_map()
    if len(set(values.values())) != len(values):
        raise RuntimeError("wg generated duplicate key material")
    for value in values.values():
        if not value:
            raise RuntimeError("wg returned empty key material")
    return keys


def build_fixture(keys=None):
    """Build a wg-easy v14 wg0.json object with one enabled client."""
    if keys is None:
        keys = generate_keys()
    client_id = str(uuid.uuid4())
    client = {
        "id": client_id,
        "name": "legacy-client",
        "address": CLIENT_ADDRESS,
        "privateKey": keys.client_private,
        "publicKey": keys.client_public,
        "preSharedKey": keys.preshared,
        "createdAt": "2024-01-01T00:00:00.000Z",
        "updatedAt": "2024-01-01T00:00:00.000Z",
        "enabled": True,
    }
    config = {
        "server": {
            "privateKey": keys.server_private,
            "publicKey": keys.server_public,
            "address": SERVER_ADDRESS,
        },
        "clients": {client_id: client},
    }
    return config, keys


def write_fixture(directory, keys=None, config=None):
    """Write a synthetic wg-easy v14 wg0.json fixture and return (path, keys)."""
    if config is None:
        config, keys = build_fixture(keys)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "wg0.json"
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return path, keys


class LegacyImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BLOODWIRE.exists():
            raise AssertionError("bloodwire binary not found at ./bloodwire")

    def run_import(self, target_dir, fixture_file, endpoint=ENDPOINT,
                   allowed=ALLOWED_IPS, dns=DNS):
        return subprocess.run(
            [
                "./bloodwire",
                "import",
                str(target_dir),
                str(fixture_file),
                endpoint,
                allowed,
                dns,
            ],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )

    def assert_no_secret_output(self, result, keys):
        output = (result.stdout or "") + "\n" + (result.stderr or "")
        leaked = [
            label
            for label, value in keys.as_secret_map().items()
            if value and value in output
        ]
        if leaked:
            self.fail(
                "CLI output contained secret material ("
                + ", ".join(leaked)
                + ")"
            )

    def test_import_wg_easy_v14_preserves_original_keys(self):
        with tempfile.TemporaryDirectory(prefix="bloodwire-legacy-") as tmp:
            tmp_path = Path(tmp)
            fixture_file, keys = write_fixture(tmp_path / "fixture")
            target_dir = tmp_path / "new-state"
            self.assertFalse(target_dir.exists())

            result = self.run_import(target_dir, fixture_file)
            self.assert_no_secret_output(result, keys)
            if result.returncode != 0:
                self.fail(
                    "import exited with status %d (CLI output suppressed "
                    "to avoid leaking secrets)" % result.returncode
                )

            state_file = target_dir / "state.json"
            self.assertTrue(state_file.is_file(), "DIR/state.json was not created")
            state_text = state_file.read_text(encoding="utf-8")
            try:
                json.loads(state_text)
            except ValueError as exc:
                self.fail("DIR/state.json is not valid JSON: %s" % exc)

            for label, value in keys.as_secret_map().items():
                self.assertIn(
                    value,
                    state_text,
                    "DIR/state.json does not contain the original %s" % label,
                )

    def test_invalid_inputs_are_rejected(self):
        base_config, base_keys = build_fixture()

        missing_keys = json.loads(json.dumps(base_config))
        client_id = next(iter(missing_keys["clients"]))
        del missing_keys["clients"][client_id]["privateKey"]

        bad_key = json.loads(json.dumps(base_config))
        bad_key["server"]["publicKey"] = "not-a-valid-wireguard-key"

        with tempfile.TemporaryDirectory(prefix="bloodwire-legacy-bad-") as tmp:
            tmp_path = Path(tmp)
            cases = []

            malformed = tmp_path / "malformed.json"
            malformed.write_text("{ this is not json", encoding="utf-8")
            cases.append(("malformed JSON fixture", malformed, ENDPOINT, ALLOWED_IPS, DNS))

            missing_path, _ = write_fixture(tmp_path / "missing", config=missing_keys)
            cases.append(("fixture missing client privateKey", missing_path, ENDPOINT, ALLOWED_IPS, DNS))

            bad_key_path, _ = write_fixture(tmp_path / "bad-key", config=bad_key)
            cases.append(("fixture with invalid server key", bad_key_path, ENDPOINT, ALLOWED_IPS, DNS))

            valid_path, _ = write_fixture(tmp_path / "valid", keys=base_keys)
            cases.append(("invalid endpoint", valid_path, "example.org", ALLOWED_IPS, DNS))
            cases.append(("invalid endpoint port", valid_path, "example.org:70000", ALLOWED_IPS, DNS))
            cases.append(("invalid allowed IPs", valid_path, ENDPOINT, "10.8.0.0/33", DNS))
            cases.append(("invalid allowed IPs text", valid_path, ENDPOINT, "not-a-cidr", DNS))
            cases.append(("invalid DNS", valid_path, ENDPOINT, ALLOWED_IPS, "not-an-ip"))

            for index, (label, fixture_file, endpoint, allowed, dns) in enumerate(cases):
                with self.subTest(case=label):
                    target_dir = tmp_path / ("rejected-%d" % index)
                    result = self.run_import(
                        target_dir, fixture_file, endpoint=endpoint,
                        allowed=allowed, dns=dns,
                    )
                    self.assert_no_secret_output(result, base_keys)
                    self.assertNotEqual(
                        result.returncode,
                        0,
                        "invalid input was accepted: %s" % label,
                    )
                    self.assertFalse(
                        (target_dir / "state.json").exists(),
                        "invalid input produced DIR/state.json: %s" % label,
                    )


if __name__ == "__main__":
    unittest.main()
