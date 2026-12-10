#!/usr/bin/env python3
"""Flash ConBee II DualProto firmware (.type1.GCF) onto a ConBee II adapter."""

from __future__ import annotations

import argparse
import glob
import hashlib
import os
import pathlib
import pty
import select
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_IMAGE = ROOT / ".cache" / "release" / "builds" / "rust-dualproto-v0.1" / "conbee2-dualproto.type1.GCF"
LOCAL_UPLOADER = ROOT / ".cache" / "release" / "uploader" / "GCFFlasher"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_gcfflasher(override: str | None) -> str:
    candidates = [
        override,
        os.environ.get("GCFFLASHER_BIN"),
        str(LOCAL_UPLOADER) if LOCAL_UPLOADER.is_file() else None,
        shutil.which("GCFFlasher"),
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise SystemExit(
        "ERROR: GCFFlasher executable not found.\n"
        "Install Dresden Elektronik GCFFlasher in PATH, pass --gcfflasher /path/to/GCFFlasher,\n"
        "or build the pinned local uploader with: pixi run setup && pixi run build-uploader"
    )


def detect_conbee_device(override: str | None) -> pathlib.Path:
    if override:
        p = pathlib.Path(override)
        if not p.exists():
            raise SystemExit(f"ERROR: device path does not exist: {p}")
        return p

    matches = sorted(
        glob.glob("/dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_*-if00")
    )
    if not matches:
        raise SystemExit(
            "ERROR: No ConBee II adapter found under /dev/serial/by-id/*ConBee_II*-if00.\n"
            "Plug in your ConBee II or pass --device /dev/ttyACM0 explicitly."
        )
    if len(matches) > 1:
        listed = "\n  ".join(matches)
        raise SystemExit(
            f"ERROR: Multiple ConBee II adapters detected; pass --device explicitly:\n  {listed}"
        )
    return pathlib.Path(matches[0])


def run_gcfflasher_pty(gcfflasher: str, real_dev: str, image: pathlib.Path, timeout_s: int) -> int:
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [gcfflasher, "-d", real_dev, "-t", "60", "-f", str(image)],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
    )
    os.close(slave)
    buf = b""
    deadline = time.monotonic() + timeout_s
    try:
        while time.monotonic() < deadline:
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf or b"\r" in buf:
                    idx = min(i for i in (buf.find(b"\n"), buf.find(b"\r")) if i >= 0)
                    line = buf[:idx].decode("utf-8", "replace").strip()
                    buf = buf[idx + 1 :]
                    if line:
                        print(line, flush=True)
                    if line.startswith("UPLOAD_GATE_DEVICE:"):
                        os.write(master, b"Y")
            if proc.poll() is not None:
                break
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            print(f"ERROR: GCFFlasher timed out after {timeout_s}s", file=sys.stderr)
            return 124
        return int(proc.returncode or 0)
    finally:
        os.close(master)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Flash a ConBee II DualProto .type1.GCF firmware image via GCFFlasher."
    )
    ap.add_argument(
        "--image",
        "-f",
        type=pathlib.Path,
        default=DEFAULT_IMAGE,
        help=f"Path to .type1.GCF image (default: {DEFAULT_IMAGE.relative_to(ROOT)})",
    )
    ap.add_argument(
        "--device",
        "-d",
        default=None,
        help="Serial device path (default: auto-detect single /dev/serial/by-id/*ConBee_II*-if00).",
    )
    ap.add_argument(
        "--gcfflasher",
        default=None,
        help="Path to GCFFlasher binary (or set GCFFLASHER_BIN).",
    )
    ap.add_argument(
        "--timeout",
        type=int,
        default=35,
        help="Flash timeout in seconds (default: 35).",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify image, device, and uploader without flashing.",
    )
    args = ap.parse_args(argv)

    image = args.image.resolve()
    if not image.is_file():
        raise SystemExit(
            f"ERROR: firmware image not found: {image}\n"
            "Build it first with `pixi run build` or pass --image path/to/conbee2-dualproto.type1.GCF"
        )

    dev_link = detect_conbee_device(args.device)
    real_dev = str(dev_link.resolve())
    gcfflasher = find_gcfflasher(args.gcfflasher)
    digest = sha256_file(image)

    print("ConBee II DualProto Flash Plan:")
    print(f"  Uploader: {gcfflasher}")
    print(f"  Device:   {dev_link} -> {real_dev}")
    print(f"  Image:    {image} ({image.stat().st_size} bytes)")
    print(f"  SHA-256:  {digest}")
    print("  Note:     Stop Home Assistant / ZHA / OTBR before flashing.")

    if args.dry_run:
        print("Dry-run OK (no changes written).")
        return 0

    rc = run_gcfflasher_pty(gcfflasher, real_dev, image, args.timeout)
    if rc != 0:
        return rc

    print("\nWaiting for DualProto dual-CDC enumeration (-if00 Zigbee + -if02 Thread)...")
    for _ in range(40):
        if00 = sorted(glob.glob("/dev/serial/by-id/*ConBee_II_DualProto*-if00"))
        if02 = sorted(glob.glob("/dev/serial/by-id/*ConBee_II_DualProto*-if02"))
        if if00 and if02:
            print("Ready!")
            print(f"  Zigbee (ZHA / deCONZ): {if00[0]}")
            print(f"  Thread (OTBR Spinel):  {if02[0]}")
            return 0
        time.sleep(0.25)

    print("Flash succeeded; wait a few seconds or replug if DualProto ports have not yet appeared.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
