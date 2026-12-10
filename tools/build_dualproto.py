#!/usr/bin/env python3
"""Build ConBee II DualProto firmware and package a Type-1 .GCF image.

Works out-of-the-box inside `pixi run build` using conda-forge `rust` +
`rust-src` + `llvm-tools` (or a system `rustup` toolchain with
`thumbv6m-none-eabi` + `arm-none-eabi-objcopy` / `llvm-objcopy`).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIRMWARE_DIR = ROOT / "rust" / "firmware"
DEFAULT_OUT_DIR = ROOT / ".cache" / "release" / "builds" / "rust-dualproto-v0.1"
TARGET = "thumbv6m-none-eabi"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_tool(*names: str) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def has_prebuilt_target(target: str) -> bool:
    res = subprocess.run(
        ["rustc", "--print", "sysroot"],
        check=True,
        capture_output=True,
        text=True,
    )
    sysroot = pathlib.Path(res.stdout.strip())
    lib_dir = sysroot / "lib" / "rustlib" / target / "lib"
    return lib_dir.is_dir() and any(lib_dir.glob("libcore*.rlib"))


def has_rust_src() -> bool:
    res = subprocess.run(
        ["rustc", "--print", "sysroot"],
        check=True,
        capture_output=True,
        text=True,
    )
    sysroot = pathlib.Path(res.stdout.strip())
    return (sysroot / "lib" / "rustlib" / "src" / "rust" / "library" / "core").is_dir()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Build ConBee II DualProto Rust firmware into a flashable .type1.GCF image."
    )
    ap.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=DEFAULT_OUT_DIR,
        help=f"Output directory (default: {DEFAULT_OUT_DIR.relative_to(ROOT)})",
    )
    ap.add_argument(
        "--features",
        default="",
        help="Optional comma-separated Cargo features (e.g. early-rx).",
    )
    ap.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to cargo build.",
    )
    args = ap.parse_args(argv)

    objcopy = find_tool("llvm-objcopy", "arm-none-eabi-objcopy", "rust-objcopy")
    if not objcopy:
        raise SystemExit(
            "ERROR: neither llvm-objcopy nor arm-none-eabi-objcopy found. "
            "Run `pixi install` or install binutils-arm-none-eabi."
        )
    size_tool = find_tool("llvm-size", "arm-none-eabi-size")

    env = os.environ.copy()
    cmd = [
        "cargo",
        "build",
        "--release",
        "--target",
        TARGET,
        "--bin",
        "conbee2-firmware",
    ]
    if args.offline:
        cmd.append("--offline")
    if args.features:
        cmd.extend(["--features", args.features])

    if has_prebuilt_target(TARGET):
        cmd.append("--locked")
    elif has_rust_src():
        env["RUSTC_BOOTSTRAP"] = "1"
        cmd.extend(["-Z", "build-std=core"])
    else:
        raise SystemExit(
            f"ERROR: Rust target `{TARGET}` and `rust-src` are both missing.\n"
            "Run `pixi install` (recommended) or `rustup target add thumbv6m-none-eabi`."
        )

    print("Running:", " ".join(cmd))
    subprocess.run(cmd, cwd=FIRMWARE_DIR, env=env, check=True)

    elf_src = FIRMWARE_DIR / "target" / TARGET / "release" / "conbee2-firmware"
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    elf_out = out_dir / "conbee2-dualproto.elf"
    raw_out = out_dir / "conbee2-dualproto.raw.bin"
    gcf_out = out_dir / "conbee2-dualproto.type1.GCF"
    sums_out = out_dir / "SHA256SUMS.txt"

    shutil.copy2(elf_src, elf_out)
    subprocess.run([objcopy, "-O", "binary", str(elf_out), str(raw_out)], check=True)
    if size_tool:
        subprocess.run([size_tool, "-A", str(elf_out)], check=False)

    if gcf_out.exists():
        gcf_out.unlink()
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "type1_encoder.py"),
            "--input",
            str(raw_out),
            "--output",
            str(gcf_out),
        ],
        check=True,
    )

    lines = []
    for path in (gcf_out, raw_out, elf_out):
        lines.append(f"{sha256_file(path)}  {path.name}")
    sums_out.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\nBuild complete:")
    print(f"  GCF: {gcf_out} ({gcf_out.stat().st_size} bytes)")
    print(f"  BIN: {raw_out} ({raw_out.stat().st_size} bytes)")
    print(f"  ELF: {elf_out}")
    print("\nSHA-256:")
    for line in lines:
        print(f"  {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
