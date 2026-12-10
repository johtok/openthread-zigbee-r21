#!/usr/bin/env bash
set -euo pipefail

# Reproducible offline build of ConBee II DualProto v0.1 (Rust + RTIC v2)
# Outputs: conbee2-dualproto.elf, conbee2-dualproto.raw.bin, conbee2-dualproto.type1.GCF
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT_DIR=${1:-"${ROOT_DIR}/.cache/release/builds/rust-dualproto-v0.1"}
CARGO_CACHE="${ROOT_DIR}/.cache/rust-cargo-home"
FEATURES=${2:-} # optional comma-separated Cargo features (e.g. early-rx)

mkdir -p "$OUT_DIR" "$CARGO_CACHE"
rm -f "${OUT_DIR}/conbee2-dualproto.type1.GCF"

podman run --rm --network=none --userns=keep-id -e "FIRMWARE_FEATURES=$FEATURES" \
  -v "${ROOT_DIR}/rust:/work:Z" \
  -v "${CARGO_CACHE}:/cargo-home:Z" \
  -v "${OUT_DIR}:/out:Z" \
  -w /work/firmware \
  localhost/conbee2-rust-builder:v0.1 \
  sh -c '
    set -eu
    set --
    if [ -n "$FIRMWARE_FEATURES" ]; then set -- --features "$FIRMWARE_FEATURES"; fi
    cargo build --release --offline --locked --target thumbv6m-none-eabi --bin conbee2-firmware "$@"
    ELF=target/thumbv6m-none-eabi/release/conbee2-firmware
    cp "$ELF" /out/conbee2-dualproto.elf
    arm-none-eabi-objcopy -O binary "$ELF" /out/conbee2-dualproto.raw.bin
    arm-none-eabi-size -A "$ELF"
  '

python3 "${ROOT_DIR}/tools/type1_encoder.py" \
  --input "${OUT_DIR}/conbee2-dualproto.raw.bin" \
  --output "${OUT_DIR}/conbee2-dualproto.type1.GCF"

sha256sum \
  "${OUT_DIR}/conbee2-dualproto.elf" \
  "${OUT_DIR}/conbee2-dualproto.raw.bin" \
  "${OUT_DIR}/conbee2-dualproto.type1.GCF"
