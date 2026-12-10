# ConBee II DualProto — Simultaneous Zigbee 3.0 + Thread 1.4 (Matter) Firmware

Pure `no_std` Rust firmware (RTIC v2) for the **Dresden Elektronik ConBee II** (Microchip SAMR21E18A Cortex-M0+ + AT86RF233 2.4 GHz transceiver) that turns a single ConBee II into a simultaneous:

- **Zigbee 3.0 Coordinator NCP** (deCONZ serial protocol for Home Assistant **ZHA**) on USB CDC 0 (`...-if00`)
- **Thread 1.4 Spinel RCP** (HDLC-framed Spinel for **OpenThread Border Router / Matter-over-Thread**) on USB CDC 1 (`...-if02`)

Verified on real hardware with simultaneous Home Assistant ZHA (IKEA INSPELNING Zigbee 3.0 plug) and OTBR + Matter Server (IKEA KAJPLATS Matter-over-Thread bulb) sharing one ConBee II radio.

## Architecture

| Layer | Crate / Module | Responsibility |
|---|---|---|
| IEEE 802.15.4 MAC & Crypto | `rust/crates/ieee802154-mac` | Frame parsing/encoding, Imm-ACK & secured 2015 Enh-ACK, hardware-friendly AES-128 & CCM* |
| Dual-PAN Radio Arbiter | `rust/crates/dual-radio` | Independent Zigbee & Thread PAN filtering, source-match tables, round-robin TX fairness, adaptive dual-channel TDM |
| Thread 1.4 Spinel RCP | `rust/crates/spinel-rcp` | HDLC framing, Spinel control/data plane, Timed TX, CSL header IE injection, Link Metrics, vendor diag |
| Zigbee 3.0 Coordinator NCP | `rust/crates/zigbee-ncp` | deCONZ SLIP protocol, ZDO/APS/NWK routing, Rejoin/Leave, Source Routing, wear-leveled NV v2 persistence |
| SAMR21 + AT86RF233 Firmware | `rust/firmware` | RTIC v2 priority scheduler (Radio 3 > USB/Spinel 2 > Zigbee 1 > idle), AT86RF233 CCA Mode 3B (`CS AND ED`), USB composite CDC-ACM with Bulk IN ZLP, `0xFE`/`0xFD` telemetry |

### Flash Safety Invariants
- **Bootloader (`0x0000..0x4FFF`)** and boot flag (`0x4FFF`) are never modified.
- **Stock Zigbee PDS (`0x5100..0x90FF`)** is preserved untouched.
- Both USB CDC ports monitor the 13-byte `GCFFlasher` reset-to-bootloader sequence so the adapter can always be reflashed or restored to official Dresden Elektronik firmware.
- DualProto NV v2 state is wear-leveled in `0x3EF00..0x3FCFF` (14 × 256 B rows).

## Building & Testing

### Offline Protocol & Host Tests

```sh
# Rust MAC, arbiter, Spinel RCP, and Zigbee NCP tests
cargo test --manifest-path rust/Cargo.toml --locked

# Python release/encoder/probe unit tests (via Pixi or python3)
pixi run test

# Native C BootProbe ASan/UBSan tests (in rootless Podman)
pixi run test-native
```

### Build `.type1.GCF` Firmware Image

Using a local Rust toolchain (`thumbv6m-none-eabi` + `binutils-arm-none-eabi`):

```sh
cd rust/firmware
cargo build --release --locked --target thumbv6m-none-eabi --bin conbee2-firmware
arm-none-eabi-objcopy -O binary target/thumbv6m-none-eabi/release/conbee2-firmware conbee2-dualproto.raw.bin
python3 ../../tools/type1_encoder.py \
  --input conbee2-dualproto.raw.bin \
  --output conbee2-dualproto.type1.GCF
```

Or reproducibly offline using the rootless Podman builder image (`rust/Containerfile`):

```sh
bash rust/build-gcf.sh
```

Outputs `conbee2-dualproto.elf`, `conbee2-dualproto.raw.bin`, and `conbee2-dualproto.type1.GCF` under `.cache/release/builds/rust-dualproto-v0.1/`.

Prebuilt `.type1.GCF` images and SHA-256 checksums are also published automatically on every tagged release in **GitHub Releases**.

## Type-1 GCF Format & Public Bootloader Key

ConBee II `.GCF` firmware images use the vendor bootloader's Type-1 XTEA container format (`tools/type1_encoder.py`). The 16-byte Type-1 XTEA key (`4335df8978198828ad2cf2446ffe01ae`) is a **public bootloader parameter** (not a device-specific secret) published by Dresden Elektronik:

- **Upstream source:** [`dresden-elektronik/openthread-r21` — `resultBTL.bin`](https://github.com/dresden-elektronik/openthread-r21/blob/f5de734b82714599ff69268a4370b7c35736182f/resultBTL.bin) (commit `f5de734b82714599ff69268a4370b7c35736182f`, 20,480 bytes, SHA-256 `b020e1c9091f01b7d15bcdea2103ccb2cbf407411ae4d4b7e13d9977574b9995`)
- **ROM location:** 16 bytes at file offset `0x3F88` (copied by the bootloader reset table to SRAM slot `0x200000B4`)
- **In this repository:** `KEY` in [`tools/type1_encoder.py`](tools/type1_encoder.py), automatically extracted and cross-checked against the pinned ROM and known-answer vector by [`tools/release_workflow.py`](tools/release_workflow.py) (`pixi run setup`)
- **Fetch & verify automatically:**

```sh
python3 tools/fetch_type1_key.py --verify-encoder
# Or save raw 16-byte key / JSON metadata:
python3 tools/fetch_type1_key.py --format json
python3 tools/fetch_type1_key.py --format raw --output public-type1.key
```

## Flashing & Recovery

Flash `conbee2-dualproto.type1.GCF` with `GCFFlasher` (or this repo's guarded single-attempt uploader via `pixi run build-uploader`):

```sh
# Stop any service using the ConBee II first (e.g. Home Assistant / OTBR)
GCFFlasher -d /dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_*-if00 \
  -f conbee2-dualproto.type1.GCF
```

After flashing, the adapter re-enumerates as a dual-port composite USB CDC device:
- `.../usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_DualProto__Zigbee+Thread__<SERIAL>-if00` → **Zigbee (ZHA / deCONZ)**
- `.../usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_DualProto__Zigbee+Thread__<SERIAL>-if02` → **Thread (OTBR / Spinel)**

To revert to official Dresden Elektronik firmware at any time, flash any official ConBee II `.GCF` image onto `-if00` (or replug in bootloader mode).

## Home Assistant + OTBR Setup

1. **Physical placement:** Use a short **USB 2.0 extension cable** away from USB 3.0 hubs/drives and metal laptop/server chassis for best 2.4 GHz SNR.
2. **Optional udev symlinks:** Install `deploy/99-conbee2-dualproto.rules` to create `/dev/conbee2-zigbee` and `/dev/conbee2-thread`.
3. **Home Assistant ZHA:** Add the **Zigbee Home Automation** integration → Radio type **deCONZ** → serial path `...-if00` at `115200` baud (no flow control).
4. **OpenThread Border Router (`otbr-agent`):** Point `OT_RCP_DEVICE` at `spinel+hdlc+uart:///dev/serial/by-id/...-if02?uart-baudrate=115200` (see `deploy/otbr-dualproto-start.sh` and `deploy/otbr-dualproto.service`).
5. **Channel alignment:** Running Zigbee and Thread on the same 802.15.4 channel (e.g. Ch 15) eliminates TDM switching overhead; different channels are also supported via adaptive 20 ms TDM.

## Diagnostics & Documentation

- [RTIC performance & `0xFD`/`0xFC` telemetry](docs/rtic-perf.md)
- [Source provenance and licenses](docs/provenance-and-licenses.md)

## License

MIT — see [LICENSE](LICENSE) and [docs/provenance-and-licenses.md](docs/provenance-and-licenses.md).
