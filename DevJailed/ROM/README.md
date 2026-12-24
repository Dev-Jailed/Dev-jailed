# DevJailed ROM tooling

This directory is the first isolated DevJailed-owned layer in the private port.

## Current helper

`djrom.py` creates and checks the ROM `manifest.plist` using Python 3's standard library. It is intended to run from a Python environment on the iPhone as well as a desktop.

Create a ROM skeleton:

```sh
python3 DevJailed/ROM/djrom.py init ./MyROM --name "DevJailed ROM" --identifier com.devjailed.rom --executable bin/rom-init
```

Place the executable at `MyROM/bin/rom-init`, then validate:

```sh
python3 DevJailed/ROM/djrom.py check ./MyROM
```

The same `check` command accepts a ROM ZIP:

```sh
python3 DevJailed/ROM/djrom.py check ./MyROM.zip
```

## Important boundaries

- The manifest keeps the current NX ROM field names so it can be compared with the existing loader.
- This helper validates metadata, ZIP integrity, and executable paths only.
- It does not sign a ROM, add keys to a TrustStore, mint device tickets, change rollback state, or bypass signature checks.
- A valid manifest does **not** mean the ROM is trusted or bootable.
- The existing `RomGen.py` and bootloader remain the reference for the current signed-ROM format. The DevJailed-specific signing/trust design must be implemented and tested separately before any boot integration.

This folder is additive: it does not overwrite the upstream Nyxian files.
