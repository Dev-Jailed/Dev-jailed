# DevJailed TrustStore

This tool creates the independent ROM-signing trust root used by a DevJailed build. It implements the format consumed by the existing NXTrustStore parser: a format-1 binary plist envelope containing a binary-plist payload, the SHA-256 root-key identifier, and an ECDSA P-256 signature over SHA256("NXROM-TRUSTSTORE-v1\\0" + payload).

## Requirements
- Python 3
- cryptography (python3 -m pip install cryptography)

## 1. Generate the root once

Run this only on a trusted machine. Keep the private key offline and backed up securely:

    python3 DevJailed/TrustStore/djtrust.py genroot

This creates:
- ~/.config/devjailed/truststore/root.pem — private root key; never commit, upload, or share it.
- ~/.config/devjailed/truststore/root.pub.pem — public root key.
- Nyxian/LindChain/Utils/NXTrustStoreRootKeys.h — generated public key compiled into the app.

The command refuses to overwrite an existing private root key. The generated header contains only the public key. It also preserves the repository's EPSL 1.1 notice. Changing the root creates a new trust domain: the matching public header must be compiled into every app build that should accept stores signed by that root.

## 2. Add ROM signing keys

Create DevJailed/TrustStore/truststore.json using this shape. Replace the example public-key hex with the 65-byte uncompressed P-256 public key from your ROM signing-key workflow:

    {
      "version": 1,
      "keys": [
        {
          "name": "DevJailed ROM signing key",
          "publicKey": "REPLACE_WITH_130_HEX_CHARACTERS",
          "roms": ["com.devjailed.rom"],
          "tss": false
        }
      ],
      "revoked": []
    }

A key without roms is trusted for any ROM identifier. If roms is present, it must be a non-empty allowlist. Revocation entries use a 32-byte release digest as hex and may set boot: true to block boot.

The checked-in `truststore.example.json` intentionally has an empty `keys` list. It is a starter template, not a buildable TrustStore: `build` refuses to create a store until at least one real ROM signing public key has been added.

## 3. Build and verify

    python3 DevJailed/TrustStore/djtrust.py build DevJailed/TrustStore/truststore.json --key ~/.config/devjailed/truststore/root.pem --output build/truststore/truststore.plist

    python3 DevJailed/TrustStore/djtrust.py verify build/truststore/truststore.plist --public ~/.config/devjailed/truststore/root.pub.pem

The generated plist can then be bundled at Shared/TrustStore/truststore.plist. Do not bundle a store until its keys and policy have been reviewed.

## Important

Generating a root key does not register it on a device by itself. The public root must be compiled into the app, and the matching signed TrustStore must be bundled or installed through a supported update path. Never remove signature, rollback, file-integrity, or ticket checks to make an untrusted ROM boot.
