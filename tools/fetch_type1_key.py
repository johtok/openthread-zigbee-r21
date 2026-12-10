#!/usr/bin/env python3
"""Fetch and verify the public ConBee II Type-1 XTEA bootloader key.

Downloads Dresden Elektronik's pinned public `resultBTL.bin` bootloader ROM
(or reads a local copy via `--rom`), verifies its exact size and SHA-256,
extracts the 16-byte Type-1 XTEA key at offset 0x3F88, and validates it
against the `ConBee I` known-answer vector.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys
import urllib.request

BOOTLOADER_URL = (
    "https://raw.githubusercontent.com/dresden-elektronik/openthread-r21/"
    "f5de734b82714599ff69268a4370b7c35736182f/resultBTL.bin"
)
BOOTLOADER_SIZE = 20_480
BOOTLOADER_SHA256 = "b020e1c9091f01b7d15bcdea2103ccb2cbf407411ae4d4b7e13d9977574b9995"
KEY_OFFSET = 0x3F88
KEY_LENGTH = 16
KNOWN_PLAINTEXT = b"ConBee I"
KNOWN_CIPHERTEXT = bytes.fromhex("83535f6d22b5084f")


def _xtea_encrypt_block(block: bytes, key: bytes) -> bytes:
    v0, v1 = struct.unpack(">2I", block)
    k = struct.unpack(">4I", key)
    delta = 0x9E3779B9
    mask = 0xFFFFFFFF
    total = 0
    for _ in range(32):
        v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + k[total & 3]))) & mask
        total = (total + delta) & mask
        v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (total + k[(total >> 11) & 3]))) & mask
    return struct.pack(">2I", v0, v1)


def extract_and_verify_key(rom_bytes: bytes) -> bytes:
    """Verify pinned ROM size/SHA-256, extract the 16-byte Type-1 key, and check KAT."""
    if len(rom_bytes) != BOOTLOADER_SIZE:
        raise ValueError(
            f"unexpected bootloader ROM size: got {len(rom_bytes)}, expected {BOOTLOADER_SIZE}"
        )
    digest = hashlib.sha256(rom_bytes).hexdigest()
    if digest != BOOTLOADER_SHA256:
        raise ValueError(
            f"bootloader ROM SHA-256 mismatch: got {digest}, expected {BOOTLOADER_SHA256}"
        )
    key = rom_bytes[KEY_OFFSET : KEY_OFFSET + KEY_LENGTH]
    if len(key) != KEY_LENGTH:
        raise ValueError("extracted key truncated")
    if _xtea_encrypt_block(KNOWN_PLAINTEXT, key) != KNOWN_CIPHERTEXT:
        raise ValueError("extracted key failed ConBee I XTEA known-answer check")
    return key


def fetch_rom(url: str = BOOTLOADER_URL, timeout: float = 15.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "conbee2-dualproto-key-fetcher/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(BOOTLOADER_SIZE + 1)
    if len(data) > BOOTLOADER_SIZE:
        raise ValueError(f"remote ROM exceeded expected {BOOTLOADER_SIZE} bytes")
    return data


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Fetch and verify the public ConBee II Type-1 bootloader key."
    )
    ap.add_argument(
        "--rom",
        type=pathlib.Path,
        default=None,
        help="Read local resultBTL.bin instead of downloading from GitHub.",
    )
    ap.add_argument(
        "--url",
        default=BOOTLOADER_URL,
        help="Override download URL for resultBTL.bin.",
    )
    ap.add_argument(
        "--save-rom",
        type=pathlib.Path,
        default=None,
        help="Optional path to save the verified resultBTL.bin.",
    )
    ap.add_argument(
        "--output",
        "-o",
        type=pathlib.Path,
        default=None,
        help="Write the extracted key to a file (raw bytes if --format raw, else text).",
    )
    ap.add_argument(
        "--format",
        choices=("hex", "raw", "json"),
        default="hex",
        help="Output format (default: hex).",
    )
    ap.add_argument(
        "--verify-encoder",
        action="store_true",
        help="Also verify the extracted key matches tools/type1_encoder.py.",
    )
    args = ap.parse_args(argv)

    rom_bytes = args.rom.read_bytes() if args.rom is not None else fetch_rom(args.url)
    key = extract_and_verify_key(rom_bytes)

    if args.save_rom is not None:
        args.save_rom.parent.mkdir(parents=True, exist_ok=True)
        args.save_rom.write_bytes(rom_bytes)

    if args.verify_encoder:
        tools_dir = pathlib.Path(__file__).resolve().parent
        sys.path.insert(0, str(tools_dir))
        import type1_encoder  # type: ignore[import-not-found]

        if type1_encoder.KEY != key:
            raise SystemExit(
                f"ERROR: tools/type1_encoder.py KEY ({type1_encoder.KEY.hex()}) != extracted ({key.hex()})"
            )

    if args.format == "raw":
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_bytes(key)
        else:
            sys.stdout.buffer.write(key)
    elif args.format == "json":
        payload = json.dumps(
            {
                "key_hex": key.hex(),
                "offset": f"0x{KEY_OFFSET:04x}",
                "length": KEY_LENGTH,
                "rom_sha256": BOOTLOADER_SHA256,
                "rom_size": BOOTLOADER_SIZE,
                "source_url": args.url if args.rom is None else str(args.rom),
            },
            indent=2,
        ) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload, encoding="utf-8")
        else:
            sys.stdout.write(payload)
    else:
        text = key.hex() + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
