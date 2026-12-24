"""Tests for DevJailed offline TrustStore generation and verification."""
import hashlib
import importlib.util
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec

MODULE = Path(__file__).resolve().parents[1] / "djtrust.py"
SPEC = importlib.util.spec_from_file_location("djtrust", MODULE)
djtrust = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(djtrust)


class TrustStoreTests(unittest.TestCase):
    def make_envelope(self, key):
        body = {
            "format": 1,
            "version": 1,
            "keys": [{"name": "test", "publicKey": djtrust.raw_public_key(key.public_key())}],
            "revoked": [],
        }
        payload = plistlib.dumps(body, fmt=plistlib.FMT_BINARY, sort_keys=True)
        envelope = {
            "format": 1,
            "rootKey": hashlib.sha256(djtrust.raw_public_key(key.public_key())).digest(),
            "payload": payload,
            "signature": djtrust.sign_payload(payload, key),
        }
        return plistlib.dumps(envelope, fmt=plistlib.FMT_BINARY, sort_keys=True)

    def test_signed_envelope_round_trip(self):
        key = ec.generate_private_key(ec.SECP256R1())
        verified = djtrust.verify_envelope(self.make_envelope(key), key.public_key())
        self.assertEqual(verified["version"], 1)
        self.assertEqual(len(verified["keys"]), 1)

    def test_rejects_wrong_root_key(self):
        key = ec.generate_private_key(ec.SECP256R1())
        other = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(djtrust.TrustStoreError):
            djtrust.verify_envelope(self.make_envelope(key), other.public_key())

    def test_rejects_off_curve_signing_key(self):
        with self.assertRaisesRegex(djtrust.TrustStoreError, "not a valid point"):
            djtrust.validate_raw_public_key(bytes([4]) + bytes(64), "bad-key")

    def test_load_config_preserves_tss_keys(self):
        rom_key = ec.generate_private_key(ec.SECP256R1())
        tss_key = ec.generate_private_key(ec.SECP256R1())
        config = {
            "version": 2,
            "keys": [{"name": "ROM", "publicKey": djtrust.raw_public_key(rom_key.public_key()).hex()}],
            "tss": [{"name": "TSS", "publicKey": djtrust.raw_public_key(tss_key.public_key()).hex()}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            body = djtrust.load_config(path)
        self.assertEqual(len(body["tss"]), 1)
        self.assertEqual(body["tss"][0]["name"], "TSS")

    def test_generated_root_header_preserves_license_and_key(self):
        key = ec.generate_private_key(ec.SECP256R1())
        public = djtrust.raw_public_key(key.public_key())
        with tempfile.TemporaryDirectory() as directory:
            header = Path(directory) / "NXTrustStoreRootKeys.h"
            djtrust.write_root_header(public, header)
            generated = header.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: LicenseRef-EPSL-1.1", generated)
        self.assertIn("#define NX_TRUSTSTORE_ROOT_KEY_COUNT 1", generated)
        self.assertIn(", ".join(f"0x{byte:02x}" for byte in public), generated)

    def test_rejects_empty_signing_key_list(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store.json"
            path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
            with self.assertRaisesRegex(djtrust.TrustStoreError, "1..256 signing keys"):
                djtrust.load_config(path)

    def test_rejects_malformed_tss_key(self):
        rom_key = ec.generate_private_key(ec.SECP256R1())
        config = {
            "version": 1,
            "keys": [{"name": "ROM", "publicKey": djtrust.raw_public_key(rom_key.public_key()).hex()}],
            "tss": [{"name": "bad", "publicKey": (bytes([4]) + bytes(64)).hex()}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(djtrust.TrustStoreError, "not a valid point"):
                djtrust.load_config(path)


if __name__ == "__main__":
    unittest.main()
