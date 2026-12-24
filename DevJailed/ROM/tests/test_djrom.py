#!/usr/bin/env python3
"""Unit tests for DevJailed ROM manifest validation."""
import importlib.util
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "djrom.py"
SPEC = importlib.util.spec_from_file_location("djrom", MODULE)
djrom = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(djrom)


def valid_manifest():
    return {
        "NXRomManifestVersion": 1,
        "NXRomIdentifier": "com.devjailed.rom",
        "NXRomName": "DevJailed ROM",
        "NXRomVersion": "0.1.0",
        "NXRomMinimumNyxianVersion": "0.1.0",
        "NXRomExecutable": "bin/rom-init",
        "NXRomSecurityVersion": 1,
        "NXRomMinimumLiveProcessABI": 0,
    }


class ROMManifestTests(unittest.TestCase):
    def test_valid_manifest(self):
        self.assertEqual(djrom.validate_manifest(valid_manifest(), {"bin/rom-init"}), [])

    def test_rejects_path_traversal(self):
        manifest = valid_manifest()
        manifest["NXRomExecutable"] = "../outside"
        self.assertTrue(djrom.validate_manifest(manifest))

    def test_rejects_backslash_path(self):
        manifest = valid_manifest()
        manifest["NXRomExecutable"] = "bin\\\\rom-init"
        self.assertTrue(djrom.validate_manifest(manifest))

    def test_rejects_missing_executable(self):
        self.assertTrue(djrom.validate_manifest(valid_manifest(), set()))

    def test_rejects_invalid_security_version(self):
        manifest = valid_manifest()
        manifest["NXRomSecurityVersion"] = True
        self.assertTrue(djrom.validate_manifest(manifest))

    def test_rejects_invalid_liveprocess_abi(self):
        manifest = valid_manifest()
        manifest["NXRomMinimumLiveProcessABI"] = -1
        self.assertTrue(djrom.validate_manifest(manifest))

    def test_accepts_valid_rom_zip(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "rom.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("DevJailed/manifest.plist", plistlib.dumps(valid_manifest()))
                archive.writestr("DevJailed/bin/rom-init", b"placeholder")
            manifest, paths = djrom.zip_manifest(archive_path)
            self.assertEqual(djrom.validate_manifest(manifest, paths), [])

    def test_rejects_zip_path_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "rom.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("DevJailed/manifest.plist", plistlib.dumps(valid_manifest()))
                archive.writestr("DevJailed/../outside", b"bad")
            with self.assertRaises(djrom.ManifestError):
                djrom.zip_manifest(archive_path)


if __name__ == "__main__":
    unittest.main()
