#!/usr/bin/env python3
"""Offline packer for the fixed ConBee bootloader type1 application format."""

import argparse
import os
import stat
import struct
import sys


MAGIC = 0xCAFEFEED
TYPE = 1
ADDRESS = 0x5000
MAX_LENGTH = 0x3EF00 - ADDRESS
# Public resultBTL.bin, commit f5de734b82714599ff69268a4370b7c35736182f,
# SHA256 b020e1c9091f01b7d15bcdea2103ccb2cbf407411ae4d4b7e13d9977574b9995;
# reset-copy table maps type1 slot 0x200000b4 to ROM offset 0x3f88.
KEY = bytes.fromhex("4335df8978198828ad2cf2446ffe01ae")
_KEY_WORDS = struct.unpack(">4I", KEY)
_MASK = 0xFFFFFFFF
_HEADER = struct.Struct("<IBIIB")


def _xtea(block, decrypt=False):
    if not isinstance(block, bytes) or len(block) != 8:
        raise ValueError("block must be exactly 8 bytes")
    v0, v1 = struct.unpack(">2I", block)
    delta = 0x9E3779B9
    if decrypt:
        total = (delta * 32) & _MASK
        for _ in range(32):
            v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (total + _KEY_WORDS[(total >> 11) & 3]))) & _MASK
            total = (total - delta) & _MASK
            v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + _KEY_WORDS[total & 3]))) & _MASK
    else:
        total = 0
        for _ in range(32):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + _KEY_WORDS[total & 3]))) & _MASK
            total = (total + delta) & _MASK
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (total + _KEY_WORDS[(total >> 11) & 3]))) & _MASK
    return struct.pack(">2I", v0, v1)


def encode_block(block):
    """Encrypt one complete block using the fixed public-ROM type1 key."""
    return _xtea(block)


def decode_block(block):
    """Decrypt one complete block using the fixed public-ROM type1 key."""
    return _xtea(block, decrypt=True)


def encode_payload(payload):
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    whole = len(payload) // 8 * 8
    output = bytearray(len(payload))
    for i in range(0, whole, 8):
        output[i:i + 8] = encode_block(payload[i:i + 8])
    output[whole:] = payload[whole:]
    return bytes(output)


def decode_payload(payload):
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    whole = len(payload) // 8 * 8
    output = bytearray(len(payload))
    for i in range(0, whole, 8):
        output[i:i + 8] = decode_block(payload[i:i + 8])
    output[whole:] = payload[whole:]
    return bytes(output)


def crc8(data):
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = ((value << 1) ^ 0x31) & 0xFF if value & 0x80 else (value << 1) & 0xFF
    return value


def _validate_application(raw):
    if not isinstance(raw, bytes):
        raise TypeError("application must be bytes")
    if not 8 <= len(raw) <= MAX_LENGTH:
        raise ValueError(f"application length must be 8..{MAX_LENGTH} bytes")
    if raw.startswith((b"\x7fELF",)):
        raise ValueError("ELF input is not a raw application image")
    if raw[:4] == b"\xed\xfe\xfe\xca":
        raise ValueError("GCF input is already wrapped")
    stack = int.from_bytes(raw[:4], "little")
    reset = int.from_bytes(raw[4:8], "little")
    if stack & 7 or not 0x20000000 < stack <= 0x20008000:
        raise ValueError("initial stack pointer is outside the application RAM range or unaligned")
    entry = reset & ~1
    if not reset & 1 or not ADDRESS <= entry < ADDRESS + len(raw):
        raise ValueError("reset vector must be Thumb and point inside this application")


def pack_type1(raw):
    _validate_application(raw)
    return _HEADER.pack(MAGIC, TYPE, ADDRESS, len(raw), crc8(raw)) + encode_payload(raw)


def decode_type1(package):
    if not isinstance(package, bytes) or len(package) < _HEADER.size:
        raise ValueError("type1 package is shorter than its 14-byte header")
    magic, package_type, address, length, checksum = _HEADER.unpack(package[:_HEADER.size])
    if magic != MAGIC or package_type != TYPE or address != ADDRESS:
        raise ValueError("type1 header has unsupported magic, type, or application address")
    if not 8 <= length <= MAX_LENGTH or len(package) != _HEADER.size + length:
        raise ValueError("type1 package length does not match its declared application length")
    raw = decode_payload(package[_HEADER.size:])
    if crc8(raw) != checksum:
        raise ValueError("decoded application CRC8 does not match the header")
    _validate_application(raw)
    return raw


def _read_input(path):
    try:
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("input must be a regular file, not a symlink or device")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError(f"cannot safely open input: {exc.strerror}") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("input changed or is not a regular file")
        chunks = []
        total = 0
        while total <= MAX_LENGTH:
            chunk = os.read(fd, min(65536, MAX_LENGTH + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_LENGTH:
            raise ValueError(f"input exceeds maximum application length of {MAX_LENGTH} bytes")
        return b"".join(chunks), opened
    finally:
        os.close(fd)


def _write_new(path, package, input_stat):
    fd = None
    created = False
    created_stat = None
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(parent):
            raise ValueError("output parent directory must already exist")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        created = True
        created_stat = os.fstat(fd)
        if not stat.S_ISREG(created_stat.st_mode):
            raise ValueError("output must be a new regular file")
        if (input_stat.st_dev, input_stat.st_ino) == (created_stat.st_dev, created_stat.st_ino):
            raise ValueError("input and output refer to the same file")
        view = memoryview(package)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
    except Exception as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if created:
            raise OSError(f"output failed; incomplete output may remain; no pathname cleanup attempted; requested output: {path}; cause: {exc}") from exc
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="raw application binary")
    parser.add_argument("--output", required=True, help="new type1 GCF path")
    args = parser.parse_args(argv)
    try:
        raw, input_stat = _read_input(args.input)
        package = pack_type1(raw)
        _write_new(args.output, package, input_stat)
    except (OSError, ValueError, TypeError) as exc:
        print(f"type1_encoder: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {len(package)} bytes to new type1 GCF {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
