#!/usr/bin/env python3
"""DevJailed ROM manifest helper.

Creates and validates the manifest.plist consumed by the current Nyxian ROM
loader. This tool does not sign ROMs, change TrustStore policy, or bypass
boot-time verification. Signing remains a separate, trusted release step.
Works with Python 3's standard library (including on iOS Python runtimes).
"""
from __future__ import annotations

import argparse
import plistlib
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath

IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$")
REQUIRED_STRINGS = (
    "NXRomName",
    "NXRomVersion",
    "NXRomMinimumNyxianVersion",
    "NXRomExecutable",
)


class ManifestError(ValueError):
    pass


def valid_identifier(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 255 and bool(IDENTIFIER_RE.fullmatch(value))


def safe_relative_path(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\\\" in value or value.startswith("/"):
        return False
    parts = value.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def validate_manifest(manifest: object, available_paths: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest root must be a dictionary"]

    if type(manifest.get("NXRomManifestVersion")) is not int:
        errors.append("NXRomManifestVersion must be an integer")

    if not valid_identifier(manifest.get("NXRomIdentifier")):
        errors.append("NXRomIdentifier must be a reverse-DNS identifier, e.g. com.devjailed.rom")

    for key in REQUIRED_STRINGS:
        value = manifest.get(key)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{key} must be a non-empty string")

    security = manifest.get("NXRomSecurityVersion")
    if type(security) is not int or not 1 <= security < (1 << 63):
        errors.append("NXRomSecurityVersion must be a positive integer")

    minimum_abi = manifest.get("NXRomMinimumLiveProcessABI", 0)
    if type(minimum_abi) is not int or not 0 <= minimum_abi <= 0xFFFFFFFF:
        errors.append("NXRomMinimumLiveProcessABI must be a nonnegative 32-bit integer")

    for key in ("NXRomMaximumNyxianVersion", "NXRomInstaller", "NXRomUninstaller"):
        value = manifest.get(key)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            errors.append(f"{key} must be a non-empty string when present")

    executable = manifest.get("NXRomExecutable")
    if isinstance(executable, str):
        if not safe_relative_path(executable):
            errors.append("NXRomExecutable must be a safe relative path inside the ROM")
        elif available_paths is not None and executable not in available_paths:
            errors.append(f"NXRomExecutable does not exist in the ROM: {executable}")

    return errors


def folder_paths(root: Path) -> set[str]:
    result: set[str] = set()
    for path in root.rglob("*"):
        if path.is_file():
            result.add(path.relative_to(root).as_posix())
    return result


def zip_manifest(archive_path: Path) -> tuple[dict, set[str]]:
    try:
        with zipfile.ZipFile(archive_path) as archive:
            bad = archive.testzip()
            if bad is not None:
                raise ManifestError(f"ZIP CRC check failed at {bad}")
            names = [name for name in archive.namelist() if name and not name.startswith("__MACOSX/")]
            if not names:
                raise ManifestError("ROM ZIP is empty")
            tops = {name.split("/", 1)[0] for name in names}
            if len(tops) != 1:
                raise ManifestError("ROM ZIP must contain exactly one top-level directory")
            top = next(iter(tops))
            if not safe_relative_path(top):
                raise ManifestError("ROM ZIP has an unsafe top-level directory name")
            seen: set[str] = set()
            paths: set[str] = set()
            for name in names:
                if not name.startswith(top + "/"):
                    raise ManifestError(f"ZIP entry is outside the ROM directory: {name}")
                relative = name[len(top) + 1:].rstrip("/")
                if not relative:
                    continue
                if not safe_relative_path(relative):
                    raise ManifestError(f"unsafe path in ROM ZIP: {name}")
                if relative in seen:
                    raise ManifestError(f"duplicate path in ROM ZIP: {name}")
                seen.add(relative)
                if not name.endswith("/"):
                    paths.add(relative)
            manifest_name = f"{top}/manifest.plist"
            if manifest_name not in names:
                raise ManifestError(f"{manifest_name} is missing")
            raw = plistlib.loads(archive.read(manifest_name))
            return raw, paths
    except (OSError, zipfile.BadZipFile, plistlib.InvalidFileException) as exc:
        raise ManifestError(str(exc)) from exc


def load_folder_manifest(root: Path) -> tuple[dict, set[str]]:
    path = root / "manifest.plist"
    if not path.is_file():
        raise ManifestError(f"{path} is missing")
    try:
        manifest = plistlib.loads(path.read_bytes())
    except (OSError, plistlib.InvalidFileException) as exc:
        raise ManifestError(str(exc)) from exc
    return manifest, folder_paths(root)


def command_init(args: argparse.Namespace) -> int:
    root = Path(args.rom_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    manifest_path = root / "manifest.plist"
    if manifest_path.exists() and not args.force:
        raise ManifestError(f"{manifest_path} already exists (use --force to replace it)")
    manifest = {
        "NXRomManifestVersion": 1,
        "NXRomIdentifier": args.identifier,
        "NXRomName": args.name,
        "NXRomVersion": args.version,
        "NXRomMinimumNyxianVersion": args.minimum,
        "NXRomExecutable": args.executable,
        "NXRomSecurityVersion": args.security_version,
    }
    errors = validate_manifest(manifest)
    if errors:
        raise ManifestError("; ".join(errors))
    manifest_path.write_bytes(plistlib.dumps(manifest, fmt=plistlib.FMT_XML, sort_keys=True))
    print(f"Created {manifest_path}")
    print("Next: place the ROM executable at the NXRomExecutable path, then run check.")
    return 0


def command_check(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser()
    if target.is_dir():
        manifest, paths = load_folder_manifest(target)
    elif target.is_file() and zipfile.is_zipfile(target):
        manifest, paths = zip_manifest(target)
    else:
        raise ManifestError("target must be a ROM folder or ZIP archive")
    errors = validate_manifest(manifest, paths)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("Manifest: OK")
    print(f"ROM: {manifest['NXRomName']} ({manifest['NXRomIdentifier']})")
    print(f"Version: {manifest['NXRomVersion']} | Security version: {manifest['NXRomSecurityVersion']}")
    print(f"Executable: {manifest['NXRomExecutable']}")
    print("Note: this checks metadata and paths only; it does not verify ROM signatures or bootability.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="djrom", description="DevJailed ROM manifest helper")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a manifest.plist in a ROM directory")
    init.add_argument("rom_dir")
    init.add_argument("--identifier", default="com.devjailed.rom")
    init.add_argument("--name", default="DevJailed ROM")
    init.add_argument("--version", default="0.1.0")
    init.add_argument("--minimum", default="0.1.0")
    init.add_argument("--executable", default="bin/rom-init")
    init.add_argument("--security-version", type=int, default=1)
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=command_init)

    check = sub.add_parser("check", help="validate a ROM folder or ZIP manifest")
    check.add_argument("target")
    check.set_defaults(func=command_check)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except ManifestError as exc:
        print(f"djrom: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
