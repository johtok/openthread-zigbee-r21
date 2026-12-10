#!/usr/bin/env python3
"""Automated Hardware-in-the-Loop (HIL) regression suite for ConBee II DualProto.

Runs over SSH against a Raspberry Pi hosting ConBee II DualProto + otbr-dualproto
+ python-matter-server + paired IKEA INSPELNING (Zigbee) & KAJPLATS (Matter/Thread).

Usage:
  python3 tools/hil_dualproto_test.py --host pi
  python3 tools/hil_dualproto_test.py --host pi --flash .cache/release/builds/rust-dualproto-v0.1/conbee2-dualproto.type1.GCF
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import time


REMOTE_BENCH_PY = r'''
import asyncio, base64, json, os, statistics, struct, sys, time
from zigpy_deconz.zigbee.application import ControllerApplication
from zigpy.types import EUI64

dev = sys.argv[1]
plug_eui = EUI64.convert(sys.argv[2])
matter_node = int(sys.argv[3])
rounds = int(sys.argv[4])

class SimpleWS:
    def __init__(self, r, w):
        self.r, self.w = r, w

    @classmethod
    async def connect(cls, host, port, path):
        r, w = await asyncio.open_connection(host, port)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        w.write(req.encode())
        await w.drain()
        while (await r.readline()) not in (b"\r\n", b""):
            pass
        return cls(r, w)

    async def send(self, text: str):
        data = text.encode()
        mask = os.urandom(4)
        n = len(data)
        hdr = bytearray([0x81])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        hdr.extend(mask)
        self.w.write(bytes(hdr) + bytes(b ^ mask[i & 3] for i, b in enumerate(data)))
        await self.w.drain()

    async def recv(self) -> str:
        while True:
            b1, b2 = await self.r.readexactly(2)
            op = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", await self.r.readexactly(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", await self.r.readexactly(8))[0]
            mkey = await self.r.readexactly(4) if masked else None
            payload = await self.r.readexactly(n)
            if mkey:
                payload = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))
            if op == 1:
                return payload.decode()
            if op == 9:
                self.w.write(bytes([0x8A, 0x80]) + b"\x00\x00\x00\x00")
                await self.w.drain()

    async def close(self):
        self.w.close()
        await self.w.wait_closed()

async def matter_cmd(ws, mid, cmd_name):
    t0 = time.perf_counter()
    await ws.send(json.dumps({
        "message_id": str(mid),
        "command": "device_command",
        "args": {
            "node_id": matter_node,
            "endpoint_id": 1,
            "cluster_id": 6,
            "command_name": cmd_name,
            "payload": {},
        },
    }))
    while True:
        msg = json.loads(await ws.recv())
        if msg.get("message_id") == str(mid):
            if "error_code" in msg:
                raise RuntimeError(f"Matter error: {msg}")
            return (time.perf_counter() - t0) * 1000.0

async def zigbee_cmd(ep, cmd_name):
    t0 = time.perf_counter()
    if cmd_name == "on":
        await ep.on_off.on()
    else:
        await ep.on_off.off()
    return (time.perf_counter() - t0) * 1000.0

async def main():
    app = await ControllerApplication.new(
        config={"device": {"path": dev}, "database_path": "/tmp/zigbee_dualproto.db"},
        auto_form=False,
        start_radio=True,
    )
    plug = app.get_device(ieee=plug_eui)
    ep = plug.endpoints[1]
    ws = await SimpleWS.connect("127.0.0.1", 5580, "/ws")
    await ws.recv()

    w_m = await matter_cmd(ws, 1, "On")
    w_z = await zigbee_cmd(ep, "on")
    m_times, z_times = [], []
    for i in range(rounds):
        want_on = (i % 2 == 1)
        zm, mm = await asyncio.gather(
            zigbee_cmd(ep, "on" if want_on else "off"),
            matter_cmd(ws, 10 + i, "On" if want_on else "Off"),
        )
        z_times.append(zm)
        m_times.append(mm)
        await asyncio.sleep(0.15)

    t0 = time.perf_counter()
    r1, r2, r3 = await asyncio.gather(
        zigbee_cmd(ep, "off"),
        zigbee_cmd(ep, "on"),
        matter_cmd(ws, 99, "On"),
    )
    blast_ms = (time.perf_counter() - t0) * 1000.0
    await ws.close()
    await app.shutdown()

    print(json.dumps({
        "warmup_matter_ms": round(w_m, 1),
        "warmup_zigbee_ms": round(w_z, 1),
        "matter_avg_ms": round(statistics.mean(m_times), 1),
        "matter_min_ms": round(min(m_times), 1),
        "matter_max_ms": round(max(m_times), 1),
        "zigbee_avg_ms": round(statistics.mean(z_times), 1),
        "zigbee_min_ms": round(min(z_times), 1),
        "zigbee_max_ms": round(max(z_times), 1),
        "blast_zb1_ms": round(r1, 1),
        "blast_zb2_ms": round(r2, 1),
        "blast_matter_ms": round(r3, 1),
        "blast_wall_ms": round(blast_ms, 1),
    }))

asyncio.run(main())
'''


def ssh_run(host: str, cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["ssh", host, cmd],
        text=True,
        capture_output=True,
        check=check,
    )


def parse_ot_counters(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if ":" in line:
            k, v = line.split(":", 1)
            v = v.strip()
            if v.isdigit():
                out[k.strip()] = int(v)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("HIL_HOST", "pi"))
    ap.add_argument("--serial", default=os.environ.get("CONBEE2_SERIAL", ""))
    ap.add_argument("--flash", default=None, help="Optional .type1.GCF path to flash first")
    ap.add_argument("--gcfflasher", default=os.environ.get("GCFFLASHER_BIN", "GCFFlasher"))
    ap.add_argument("--plug-eui", default=os.environ.get("CONBEE2_PLUG_EUI", ""))
    ap.add_argument("--matter-node", type=int, default=int(os.environ.get("MATTER_NODE_ID", "4")))
    ap.add_argument("--bulb-rloc", default=os.environ.get("THREAD_TARGET_IPV6", ""))
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--soak", type=int, default=0, help="Extra rapid concurrent Zigbee+Matter soak cycles")
    ap.add_argument("--ping-count", type=int, default=5)
    ap.add_argument("--max-matter-avg-ms", type=float, default=60.0)
    ap.add_argument("--max-zigbee-avg-ms", type=float, default=140.0)
    ap.add_argument("--max-ping-avg-ms", type=float, default=260.0)
    args = ap.parse_args()

    if not args.serial or not args.plug_eui or not args.bulb_rloc:
        ap.error("--serial, --plug-eui, and --bulb-rloc (or CONBEE2_SERIAL / CONBEE2_PLUG_EUI / THREAD_TARGET_IPV6) are required")

    if args.flash:
        print(f"[1/5] Uploading & flashing {args.flash} to {args.host}...")
        subprocess.run(["scp", args.flash, f"{args.host}:/tmp/conbee2-hil.GCF"], check=True)
        flash_cmd = f"""set -euo pipefail
sudo docker rm -f otbr-dualproto 2>/dev/null || true
sleep 0.5
export DEV=$(readlink -f /dev/serial/by-id/*{args.serial}*-if00)
export GCFFLASHER_BIN={shlex.quote(args.gcfflasher)}
python3 - <<'PY'
import os, subprocess, sys
p = subprocess.Popen(
    ["timeout", "30", os.environ["GCFFLASHER_BIN"],
     "-d", os.environ["DEV"], "-t", "60", "-f", "/tmp/conbee2-hil.GCF"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
)
for line in p.stdout:
    sys.stdout.write(line)
    if "UPLOAD_GATE_DEVICE:" in line:
        p.stdin.write("Y\\n")
        p.stdin.flush()
sys.exit(p.wait())
PY
for i in $(seq 1 40); do
    ls /dev/serial/by-id/*DualProto*{args.serial}*-if02 >/dev/null 2>&1 && break
    sleep 0.25
done
IF00=$(readlink -f /dev/serial/by-id/*DualProto*{args.serial}*-if00)
python3 -c "import serial, time; s=serial.Serial('$IF00',115200,timeout=1); s.reset_input_buffer(); s.write(bytes.fromhex('c00d0100090000000000e9ffc0')); time.sleep(0.1); r=s.read(64); assert len(r)>=13, r; s.close()"
sudo /usr/local/bin/otbr-dualproto-start.sh
"""
        r = ssh_run(args.host, flash_cmd)
        print(r.stdout.strip().splitlines()[-1])

    print("[2/5] Checking DualProto USB enumeration, udev symlinks, & Thread state...")
    # Wait until OTBR reaches router/leader (settled steady-state) up to 45s
    state = "detached"
    for _ in range(45):
        r = ssh_run(args.host, "sudo docker exec otbr-dualproto ot-ctl state | head -n 1 | tr -d '\\r'", check=False)
        state = r.stdout.strip()
        if state in ("router", "leader"):
            break
        time.sleep(1.0)
    print(f"      OTBR Thread state: {state}")
    if args.flash:
        time.sleep(8.0)  # Let matter-server finish post-reconnect subscription burst before timing
    if state not in ("router", "leader", "child"):
        print(f"FAIL: unexpected OTBR state {state}", file=sys.stderr)
        return 1

    r_ver = ssh_run(
        args.host,
        f"""set -euo pipefail
IF00=$(readlink -f /dev/serial/by-id/*DualProto*{args.serial}*-if00)
python3 -c "import serial, time; s=serial.Serial('$IF00',115200,timeout=1); s.reset_input_buffer(); s.write(bytes.fromhex('c00d0100090000000000e9ffc0')); time.sleep(0.1); r=s.read(64); print(r.hex()); s.close()"
""",
    )
    print(f"      CMD_VERSION reply: {r_ver.stdout.strip()}")

    print(f"[3/5] Running {args.ping_count}x 1,008 B fragmented 6LoWPAN ping to {args.bulb_rloc}...")
    r_ping = ssh_run(
        args.host,
        f"sudo docker exec otbr-dualproto ot-ctl counters mac reset >/dev/null && "
        f"sudo docker exec otbr-dualproto ot-ctl ping {shlex.quote(args.bulb_rloc)} 1000 {args.ping_count} 0.5 && "
        f"echo '---MAC---' && sudo docker exec otbr-dualproto ot-ctl counters mac",
    )
    ping_out, mac_ping_out = r_ping.stdout.split("---MAC---", 1)
    ping_mac = parse_ot_counters(mac_ping_out)
    ping_avg = None
    ping_loss = 100.0
    for line in ping_out.splitlines():
        if "Packet loss" in line:
            print(f"      {line.strip()}")
            parts = line.split("Packet loss = ")[1].split("%")[0]
            ping_loss = float(parts)
            if "min/avg/max = " in line:
                rtt = line.split("min/avg/max = ")[1].split(" ms")[0]
                ping_avg = float(rtt.split("/")[1])
    print(
        f"      Ping MAC: TxAcked={ping_mac.get('TxAcked')}/{ping_mac.get('TxAckRequested')} "
        f"TxRetry={ping_mac.get('TxRetry')} RxTotal={ping_mac.get('RxTotal')} "
        f"RxDup={ping_mac.get('RxDuplicated')} RxErrSec={ping_mac.get('RxErrSec')}"
    )

    print(f"[4/5] Running {args.rounds}-round warm concurrent Zigbee + Matter benchmark + 3-way blast...")
    ssh_run(args.host, "sudo docker exec otbr-dualproto ot-ctl counters mac reset >/dev/null")
    bench_cmd = (
        f"IF00=$(readlink -f /dev/serial/by-id/*DualProto*{args.serial}*-if00) && "
        f"PYTHONPATH=/home/pi/conbee-zigbee-cli-test/stage/usr/lib/python3/dist-packages "
        f"python3 - \"$IF00\" {shlex.quote(args.plug_eui)} {args.matter_node} {args.rounds} <<'PY'\n"
        f"{REMOTE_BENCH_PY}\nPY"
    )
    r_bench = ssh_run(args.host, bench_cmd)
    metrics = json.loads(r_bench.stdout.strip().splitlines()[-1])
    r_cmac = ssh_run(args.host, "sudo docker exec otbr-dualproto ot-ctl counters mac")
    cmac = parse_ot_counters(r_cmac.stdout)

    print("[5/5] Evaluating HIL regression gates...")
    print(json.dumps({"benchmark": metrics, "concurrent_mac": {
        k: cmac.get(k, 0) for k in ("TxTotal", "TxAcked", "TxRetry", "RxTotal", "RxDuplicated", "RxErrSec", "RxErrFcs")
    }}, indent=2))

    failures = []
    if ping_loss > 0.0:
        failures.append(f"ping_loss={ping_loss}% > 0%")
    if ping_avg is None or ping_avg > args.max_ping_avg_ms:
        failures.append(f"ping_avg={ping_avg}ms > {args.max_ping_avg_ms}ms")
    if metrics["matter_avg_ms"] > args.max_matter_avg_ms:
        failures.append(f"matter_avg={metrics['matter_avg_ms']}ms > {args.max_matter_avg_ms}ms")
    if metrics["zigbee_avg_ms"] > args.max_zigbee_avg_ms:
        failures.append(f"zigbee_avg={metrics['zigbee_avg_ms']}ms > {args.max_zigbee_avg_ms}ms")
    if cmac.get("TxRetry", 0) > 1 or cmac.get("RxErrSec", 0) > 0 or cmac.get("RxErrFcs", 0) > 0:
        failures.append(f"MAC errors/retries detected: {cmac}")

    if failures:
        print("HIL REGRESSION GATE FAILED:", "; ".join(failures), file=sys.stderr)
        return 1

    if args.soak > 0:
        print(f"[SOAK] Running {args.soak}-cycle rapid concurrent Zigbee + Matter stress soak...")
        ssh_run(args.host, "sudo docker exec otbr-dualproto ot-ctl counters mac reset >/dev/null")
        soak_cmd = (
            f"IF00=$(readlink -f /dev/serial/by-id/*DualProto*{args.serial}*-if00) && "
            f"PYTHONPATH=/home/pi/conbee-zigbee-cli-test/stage/usr/lib/python3/dist-packages "
            f"python3 - \"$IF00\" {shlex.quote(args.plug_eui)} {args.matter_node} {args.soak} <<'PY'\n"
            f"{REMOTE_BENCH_PY}\nPY"
        )
        r_soak = ssh_run(args.host, soak_cmd)
        soak_metrics = json.loads(r_soak.stdout.strip().splitlines()[-1])
        r_smac = ssh_run(args.host, "sudo docker exec otbr-dualproto ot-ctl counters mac")
        smac = parse_ot_counters(r_smac.stdout)
        print(json.dumps({"soak": soak_metrics, "soak_mac": {
            k: smac.get(k, 0) for k in ("TxTotal", "TxAcked", "TxRetry", "RxTotal", "RxDuplicated", "RxErrSec", "RxErrFcs")
        }}, indent=2))
        if smac.get("RxErrSec", 0) > 0 or smac.get("RxErrFcs", 0) > 0:
            print(f"SOAK GATE FAILED: MAC errors {smac}", file=sys.stderr)
            return 1

    # Read live firmware health & stack telemetry via deCONZ PARAM_DIAG (0xFE)
    r_diag = ssh_run(
        args.host,
        f"""set -euo pipefail
IF00=$(readlink -f /dev/serial/by-id/*DualProto*{args.serial}*-if00)
python3 - "$IF00" <<'PY'
import serial, struct, sys, time, json
def slip_encode(payload):
    crc = (-sum(payload)) & 0xFFFF
    raw = payload + struct.pack("<H", crc)
    out = bytearray([0xC0])
    for b in raw:
        if b == 0xC0: out.extend([0xDB, 0xDC])
        elif b == 0xDB: out.extend([0xDB, 0xDD])
        else: out.append(b)
    out.append(0xC0)
    return bytes(out)
def slip_decode(data):
    frames, cur, esc = [], bytearray(), False
    for b in data:
        if b == 0xC0:
            if len(cur) >= 3: frames.append(bytes(cur[:-2]))
            cur.clear(); esc = False
        elif esc:
            cur.append(0xC0 if b == 0xDC else 0xDB); esc = False
        elif b == 0xDB: esc = True
        else: cur.append(b)
    return frames
s = serial.Serial(sys.argv[1], 115200, timeout=0.5)
s.reset_input_buffer()
# CMD_READ_PARAMETER(0x0A), seq=0x55, status=0, len=8, plen=1, param=0xFE
s.write(slip_encode(bytes([0x0A, 0x55, 0x00, 0x08, 0x00, 0x01, 0x00, 0xFE])))
time.sleep(0.08)
raw = s.read(256)
s.close()
for f in slip_decode(raw):
    if len(f) >= 56 and f[0] == 0x0A and f[7] == 0xFE:
        vals = struct.unpack("<12I", f[8:56])
        keys = ["eic_irqs","usb_irqs","wfi_sleeps","zlp_sent","stack_free_bytes",
                "panic_count","rx_zigbee","rx_thread","ack_imm","ack_enh","tx_zigbee","tx_thread"]
        print(json.dumps(dict(zip(keys, vals))))
        sys.exit(0)
print(json.dumps({{"error": "no diag reply", "raw_hex": raw.hex()}}))
PY
""",
        check=False,
    )
    if r_diag.stdout.strip():
        print("[DIAG] Live ConBee II firmware telemetry:", r_diag.stdout.strip())

    print("ALL HIL REGRESSION GATES PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
