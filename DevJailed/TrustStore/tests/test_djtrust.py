"""Tests for DevJailed offline TrustStore generation and verification."""
import hashlib
import importlib.util
import plistlib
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


if __name__ == "__main__":
    unittest.main()
