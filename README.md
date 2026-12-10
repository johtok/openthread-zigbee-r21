# ConBee II DualProto — Simultaneous Zigbee 3.0 + Thread 1.4 (Matter)

> This is an independent, unofficial firmware project. It is not affiliated with or endorsed by Dresden Elektronik, Phoscon, or the Connectivity Standards Alliance.

Pure `no_std` Rust + RTIC v2 firmware for the **Dresden Elektronik ConBee II** (SAMR21E18A + AT86RF233) that runs **Zigbee 3.0** and **Thread 1.4 / Matter** simultaneously on a single USB adapter:

| USB Interface | Symlink Suffix | Protocol | Use With |
|---|---|---|---|
| **CDC 0** | `...-if00` (or `/dev/conbee2-zigbee`) | deCONZ Zigbee 3.0 Coordinator NCP (`115200` baud) | Home Assistant **ZHA** |
| **CDC 1** | `...-if02` (or `/dev/conbee2-thread`) | OpenThread 1.4 Spinel RCP (`115200` baud) | **OTBR** + **Matter Server** |

Verified live on real hardware running Home Assistant ZHA (Zigbee 3.0 devices) and OpenThread Border Router + Matter Server (Matter-over-Thread devices) at the same time on one ConBee II.

---

## Quick Start (Recommended: Pixi)

Install [Pixi](https://pixi.sh), clone the repo, and let Pixi install the entire toolchain (`python`, `rust`, `rust-src`, and `llvm-tools` — no manual `rustup` or ARM GCC setup needed):

```sh
git clone https://github.com/johtok/openthread-zigbee-r21.git
cd openthread-zigbee-r21

# 1. Install Python, Rust, rust-src, and LLVM tools into the local Pixi environment
pixi install

# 2. (Optional) Fetch & verify Dresden Elektronik's public Type-1 bootloader key
pixi run get-key

# 3. Build the firmware and package conbee2-dualproto.type1.GCF
pixi run build

# 4. Run all Rust + Python unit tests
pixi run test

# 5. Stop Home Assistant / OTBR, then dry-run & flash your ConBee II
pixi run flash -- --dry-run
pixi run flash
```

### Don't want to build from source?

Download the prebuilt **`conbee2-dualproto-v*.type1.GCF`** and `SHA256SUMS.txt` directly from [**GitHub Releases**](https://github.com/johtok/openthread-zigbee-r21/releases), then flash it with `GCFFlasher` (or `pixi run flash -- --image path/to/conbee2-dualproto-v0.1.0.type1.GCF`):

```sh
# Stop any service holding the ConBee II serial port first
GCFFlasher -d /dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_*-if00 \
  -f conbee2-dualproto-v0.1.0.type1.GCF
```

---

## Command Cheat Sheet

| Command | What it does |
|---|---|
| `pixi install` | Installs `python`, `rust`, `rust-src`, and `llvm-tools` locally |
| `pixi run get-key` | Downloads pinned `resultBTL.bin`, verifies SHA-256 & KAT, prints the public Type-1 key and cross-checks `tools/type1_encoder.py` |
| `pixi run build` | Builds `conbee2-firmware` (`thumbv6m-none-eabi`), extracts `.raw.bin`, encodes `.type1.GCF`, and writes `SHA256SUMS.txt` under `.cache/release/builds/rust-dualproto-v0.1/` |
| `pixi run flash` | Auto-detects a single ConBee II (`-if00`), flashes the built `.type1.GCF` via `GCFFlasher`, and waits for DualProto `-if00`/`-if02` enumeration |
| `pixi run test` | Runs both Rust protocol/arbiter tests (`test-rust`) and Python encoder/workflow tests (`test-python`) |
| `pixi run setup && pixi run build-uploader` | Optional: downloads pinned upstream inputs and builds the patched single-attempt `GCFFlasher` binary locally in `.cache/release/uploader/GCFFlasher` (requires rootless Podman) |
| `bash rust/build-gcf.sh` | Optional: fully offline reproducible Podman container build (matches GitHub Releases bit-for-bit) |

### Useful flags

```sh
# Build with experimental early-rx feature or custom output directory:
pixi run build -- --out-dir ./dist
pixi run build -- --features early-rx

# Flash a specific device, image, or GCFFlasher binary:
pixi run flash -- --device /dev/ttyACM0 --image ./dist/conbee2-dualproto.type1.GCF --gcfflasher /path/to/GCFFlasher

# Inspect key metadata as JSON or save the raw 16-byte key:
pixi run get-key -- --format json
pixi run get-key -- --format raw --output public-type1.key
```

> **Need `GCFFlasher`?** `pixi run flash` automatically checks `--gcfflasher`, `$GCFFLASHER_BIN`, `.cache/release/uploader/GCFFlasher` (built via `pixi run setup && pixi run build-uploader`), and `GCFFlasher` in your `PATH`.

---

## Home Assistant Setup (Zigbee + Thread + Matter)

After flashing, list your two ConBee II DualProto USB serial ports:

```sh
ls -la /dev/serial/by-id/*ConBee_II_DualProto*
```

You will see two interfaces for the same adapter:
- **`...-if00`** → Zigbee (ZHA / deCONZ)
- **`...-if02`** → Thread (OpenThread Border Router / Spinel)

### 1. Physical placement & optional udev symlinks
- Plug the ConBee II into a **USB 2.0 port using a short USB 2.0 extension cable** (0.5–1 m) away from USB 3.0 hubs/drives and metal cases. USB 3.0 drives can raise the 2.4 GHz noise floor by ~25 dB, and metal enclosures attenuate 2.4 GHz signals by ~15 dB.
- Optional: create stable `/dev/conbee2-zigbee` and `/dev/conbee2-thread` symlinks on Linux:
  ```sh
  sudo cp deploy/99-conbee2-dualproto.rules /etc/udev/rules.d/
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```

### 2. Run OTBR + Matter Server

#### Option A: Docker Compose (Linux / Raspberry Pi / Home Assistant Container)
Copy-paste into a `compose.yaml` (or use [`deploy/compose.yaml`](deploy/compose.yaml) directly):

```yaml
services:
  otbr:
    image: openthread/otbr:latest
    container_name: otbr
    restart: unless-stopped
    network_mode: host
    privileged: true
    environment:
      OT_RCP_DEVICE: "spinel+hdlc+uart:///dev/ttyRCP?uart-baudrate=115200"
      OT_INFRA_IF: "${OT_INFRA_IF:-eth0}"   # change to your LAN interface (e.g. eth0, wlan0, enp0s3)
      OT_THREAD_IF: "wpan0"
      OT_REST_LISTEN_ADDR: "127.0.0.1"
      OT_REST_LISTEN_PORT: "8081"
    devices:
      - "${CONBEE2_THREAD_DEV:-/dev/conbee2-thread}:/dev/ttyRCP"
      - "/dev/net/tun:/dev/net/tun"
    volumes:
      - ./otbr-data:/var/lib/thread

  matter-server:
    image: ghcr.io/home-assistant-libs/python-matter-server:stable
    container_name: matter-server
    restart: unless-stopped
    network_mode: host
    security_opt:
      - apparmor=unconfined
    command:
      - --storage-path
      - /data
      - --primary-interface
      - "${OT_INFRA_IF:-eth0}"
    volumes:
      - ./matter-data:/data
      - /run/dbus:/run/dbus:ro
```

Start it (auto-detecting your `-if02` port):

```sh
export CONBEE2_THREAD_DEV="$(ls /dev/serial/by-id/*ConBee_II_DualProto*-if02 | head -n1)"
export OT_INFRA_IF="eth0"   # or wlan0 / your primary LAN interface
docker compose -f deploy/compose.yaml up -d
```

Verify Thread is up (optional):

```sh
docker exec otbr ot-ctl state          # should report "leader" or "router"
docker exec otbr ot-ctl channel        # e.g. 15
```

#### Option B: Home Assistant OS (HAOS) / Supervised Add-ons
1. Install the official **OpenThread Border Router** add-on and configure:
   ```yaml
   device: /dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_DualProto__Zigbee+Thread__<SERIAL>-if02
   baudrate: "115200"
   flow_control: false
   otbr_log_level: notice
   ```
2. Install and start the official **Matter Server** add-on.

### 3. Configure Integrations in Home Assistant UI
1. **Zigbee (ZHA):**
   - Go to **Settings → Devices & Services → Add Integration → Zigbee Home Automation (ZHA)**.
   - Serial Device Path: **`...-if00`** (or `/dev/conbee2-zigbee`)
   - Radio Type: **`deCONZ`** · Speed: **`115200`** · Data flow control: **`None`**
   - Form (or restore) your Zigbee network — e.g. on **Channel 15**.
2. **OpenThread Border Router & Thread:**
   - Go to **Settings → Devices & Services → Add Integration → OpenThread Border Router** → URL: `http://127.0.0.1:8081` (skip if auto-discovered on HAOS).
   - Open the **Thread** integration → **Configure** → select your OTBR network → **Make preferred network** (and **Use for Android/iOS credentials** if pairing from the Home Assistant mobile app).
3. **Matter:**
   - Go to **Settings → Devices & Services → Add Integration → Matter** → WebSocket URL: `ws://127.0.0.1:5580/ws` (skip if auto-discovered on HAOS).
   - Pair Zigbee devices under **ZHA** and Matter-over-Thread devices under **Matter** simultaneously.

### 4. Channel tip & optional container notes
- **Same channel = zero TDM overhead:** Keeping Zigbee and Thread on the **same 802.15.4 channel** (e.g. Ch 15) eliminates radio channel switching. Different channels also work automatically via 20 ms adaptive TDM.

<details>
<summary>Optional: passing both ports into a Proxmox LXC container</summary>

Add `/dev/net/tun` and both serial interfaces to `/etc/pve/lxc/<VMID>.conf` (stop the container before flashing and start it again after DualProto re-enumerates):

```ini
dev0: /dev/net/tun
dev1: /dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_DualProto__Zigbee+Thread__<SERIAL>-if00
dev2: /dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_DualProto__Zigbee+Thread__<SERIAL>-if02
```

</details>

---

## Type-1 GCF Format & Public Bootloader Key

ConBee II `.GCF` firmware images use the vendor bootloader's Type-1 XTEA container format (`tools/type1_encoder.py`). The 16-byte Type-1 XTEA key (`4335df8978198828ad2cf2446ffe01ae`) is a **public bootloader parameter** published by Dresden Elektronik — not a device-specific secret:

- **Upstream ROM:** [`dresden-elektronik/openthread-r21` — `resultBTL.bin`](https://github.com/dresden-elektronik/openthread-r21/blob/f5de734b82714599ff69268a4370b7c35736182f/resultBTL.bin)
  - Commit: `f5de734b82714599ff69268a4370b7c35736182f`
  - Size / SHA-256: `20,480` bytes / `b020e1c9091f01b7d15bcdea2103ccb2cbf407411ae4d4b7e13d9977574b9995`
  - Key location: 16 bytes at file offset `0x3F88` (copied to SRAM `0x200000B4` at boot)
- **Fetch & verify automatically:** Run `pixi run get-key` (uses `tools/fetch_type1_key.py`), which downloads `resultBTL.bin`, verifies exact size and SHA-256, extracts the 16 bytes at `0x3F88`, checks the `ConBee I` XTEA known-answer vector (`83535f6d22b5084f`), and verifies `tools/type1_encoder.py` matches.

---

## Flash Safety & Recovery

- **Vendor bootloader (`0x0000..0x4FFF`)** and boot flag (`0x4FFF`) are never written.
- **Stock Zigbee PDS (`0x5100..0x90FF`)** is preserved untouched.
- **DualProto NV v2 state** is wear-leveled in `0x3EF00..0x3FCFF` (14 × 256 B rows).
- **Always recoverable:** Both CDC 0 (`-if00`) and CDC 1 (`-if02`) monitor the 13-byte `GCFFlasher` bootloader reset sequence. To revert to official Dresden Elektronik Zigbee or Thread firmware at any time, simply flash the official `.GCF` file onto `-if00` with `GCFFlasher` (or `pixi run flash -- --image official.GCF`).

---

## Architecture & Reference Docs

| Crate / Path | Role |
|---|---|
| `rust/crates/ieee802154-mac` | IEEE 802.15.4 frame parser/builder, Imm-ACK & secured 2015 Enh-ACK, AES-128 & CCM* |
| `rust/crates/dual-radio` | Dual-PAN arbiter, source-match tables, round-robin TX queue, adaptive dual-channel TDM |
| `rust/crates/spinel-rcp` | Thread 1.4 HDLC/Spinel RCP, Timed TX, CSL header IE injection, Link Metrics |
| `rust/crates/zigbee-ncp` | Zigbee 3.0 Coordinator NCP (deCONZ SLIP), ZDO/APS/NWK routing, Rejoin/Leave, NV v2 |
| `rust/firmware` | SAMR21 + AT86RF233 RTIC v2 firmware (Radio 3 > USB/Spinel 2 > Zigbee 1 > idle), CCA Mode 3B (`CS AND ED`), USB Bulk IN ZLP, `0xFE`/`0xFD` telemetry |

- [RTIC performance & `0xFD`/`0xFC` telemetry](docs/rtic-perf.md)
- [Source provenance and licenses](docs/provenance-and-licenses.md)

## License

MIT — see [LICENSE](LICENSE) and [docs/provenance-and-licenses.md](docs/provenance-and-licenses.md).
