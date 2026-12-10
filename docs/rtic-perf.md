# ConBee II RTIC diagnostics

The low-priority Zigbee transport can read deCONZ `CMD_READ_PARAMETER` (`0x0A`)
with parameter `0xFD`. The payload after the echoed parameter is 15 little-endian
`u32` words. The existing 48-byte `0xFE` health response is unchanged.

| Word | Meaning |
|---:|---|
| 0 | Schema version (`1`) |
| 1–2 | Max measured lower-priority radio-lock body (µs); lock acquisitions |
| 3 | Max measured NVM program/erase IRQ-off body (µs) |
| 4 | CDC0 RX / CDC0 TX high water (bytes, low / high 16 bits) |
| 5 | CDC1 TX high water (bytes) / Zigbee staging TX high water (requests, high 16 bits) |
| 6–8 | CDC0 RX, CDC0 TX, CDC1 TX rejected pushes |
| 9 | Radio ingress high water by byte: Zigbee RX, Thread RX, Zigbee TX done, Thread TX done |
| 10–12 | Radio event queue, arbiter TX queue, and Zigbee staging TX queue drops |
| 13–14 | TC5 TDM compare IRQs; actual TDM channel switches |

Counters are cumulative since boot. The two timing maxima use TC5's 16-bit count
and therefore wrap at 65.536 ms. They exclude the lock entry/exit instructions and
aren't measurements of RF ACK turnaround. A zero NVM maximum means no measurable
program/erase operation was observed, not that flash is preemptible. A snapshot
can mix adjacent events when read under concurrent load.

TC5 CC0 schedules the 20 ms cross-channel dwell without resetting or replacing
the free-running radio clock. Returning to a shared channel disables CC0 IRQs.
A compare while TX/ACK/scan is in progress defers the switch until a radio-ready
edge; TC5 overflow is only a fallback if the compare could not be programmed.

## Hardware check

On the Pi test adapter, 1,600 Spinel queries per condition compared the previous
RTIC build and the follow-up. Idle p99 was 0.598 → 0.566 ms; with concurrent
read-only CDC0 traffic it was 1.087 → 1.321 ms. Live stack margin grew from
4,464 to 6,068 bytes. The event-driven follow-up reduced instrumented radio locks
from 47,497 to 3,191 versus its polling prototype, but did not recover the loaded
p99 regression against the previous RTIC build.

Both CDC ports passed explicit 64-byte termination tests: five exact Zigbee
bursts and six exact Thread bursts each queued one ZLP; the 65-byte Zigbee
control queued none. Channels 15/16 produced 12 compare IRQs and 11 channel
switches in 245 ms, then zero further compare IRQs after aligning the channels.
Observed maxima were 42 µs for a radio-lock body and 1,632 µs for an NVM IRQ-off
body. OTBR attached as a router and a Thread endpoint replied to all three pings.
This was not a Zigbee join or an over-the-air ACK timing test.

## Experimental early RX (`early-rx`)

```sh
bash rust/build-gcf.sh "$PWD/.cache/rtic-early-rx/experimental" early-rx
```

On RX_START, read PHR by SRAM address without unlocking the frame buffer. For
48–127-byte PSDUs, TC5 CC1 schedules a late live FIFO transfer. A prefix known
to have arrived is read in bulk; the tail follows the Frame Buffer Empty pin
with a bounded wait. The FIFO transaction is closed before returning from the
IRQ. The fast path requires a matching PHR, software FCS, the hardware CRC-valid
status, and TRX_END without an ambiguous coalesced RX_START. All accepted frames
use the existing MAC/ACK decision. Early ACK frames are loaded in advance and
strobed via TC4 around the 192 µs turnaround target, using nominal RF startup
compensation; that estimate must be calibrated on air. Short, late, and failed
reads fall back to EIC. CC0 remains reserved for TDM. Flash scheduling is unchanged.

Parameter `0xFC` returns 16 little-endian `u32` words. The first six are plans
armed, FIFO starts, valid early reads, attempted-plan fallbacks, maximum estimated
lead at FIFO start (µs), and maximum estimated PHY-end-to-accepted-read time (µs).
Words 6–13 count failed prechecks, late starts, PHR timeouts, PHR mismatches,
tail timeouts, hardware CRC failures, software CRC failures, and ambiguous/missing
end IRQs. Word 14 contains the last PHR mismatch (expected / actual octet in
bits 8–15 / 0–7), or (bit 31 set) the last timed-out PSDU length / octet index.
Word 15 holds the last ambiguous IRQ status. Cancellations before the timer are
not counted as fallbacks. Four consecutive FIFO failures disable overlap until
reboot. The estimates use the RX_START IRQ time and 32 µs per PSDU byte; they do
not measure airborne ACK timing. Default builds return zeroes and do not enable
RX_START or CC1.

Before enabling by default: exercise short and 127-byte frames, valid/invalid
FCS, back-to-back frames, and secured enhanced ACKs under simultaneous CDC load.
Use a sniffer or analyzer to verify timing from end of received PSDU to ACK on
air; confirm the regular RX fallback, frame contents and link metrics, and no
repeat delivery or buffer-related drops.

### Live Thread smoke test (no second radio)

Both the regular build and the corrected early-RX build answered 24/24 (32 B),
32/32 (112 B) and 48/48 (1,000 B, fragmented) Thread pings. The initial prototype
answered 0/32 and 0/48 at the two larger sizes; diagnostics isolated FIFO tail
waits. Replacing the counted delay loop with a fixed-cycle FBE settle and applying
the deadline only while waiting resolved the loss in this test. The corrected
build accepted 460/515 live reads during the workload (362/407 in the fragmented
phase); 55 fell back after a non-valid hardware CRC status on the early read.
There were zero OTBR TxRetry, RxErrFcs, RxErrSec and firmware panics in both runs,
but received duplicate counts in the fragmented phase were 1 vs 6. The mean
fragmented ping RTT was 192.854 vs 194.937 ms. No enhanced ACK was exercised.
The worst accepted-read estimate was 194 µs past the estimated PHY end, *before*
ACK preparation and transmit. Do not treat this as deadline compliance or a
latency win. The adapter was restored to `16d9087` and passed 3/3 recovery pings.
