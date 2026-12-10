#!/usr/bin/env bash
set -euo pipefail

# Idempotent starter for otbr-dualproto on ConBee II DualProto USB CDC 1 (-if02).
# Preserves active Thread dataset TLV and enables SRP server for Matter-over-Thread.

# Optional active Thread dataset TLV hex; if unset, preserves existing dataset in
# /var/lib/otbr-dualproto or initializes a new Thread 1.4 dataset automatically.
DATASET_HEX="${OTBR_ACTIVE_DATASET:-}"
INFRA_IF="${OTBR_INFRA_IF:-eth0}"
THREAD_IF="${OTBR_THREAD_IF:-wpan0}"

for _ in $(seq 1 40); do
    if [ -e /dev/conbee2-thread ]; then
        DEV2="$(readlink -f /dev/conbee2-thread)"
        break
    fi
    if ls /dev/serial/by-id/*DualProto*-if02 >/dev/null 2>&1; then
        DEV2="$(readlink -f /dev/serial/by-id/*DualProto*-if02 | head -n 1)"
        break
    fi
    sleep 0.25
done

if [ -z "${DEV2:-}" ] || [ ! -c "$DEV2" ]; then
    echo "ERROR: ConBee II DualProto CDC 1 (-if02) not found" >&2
    exit 1
fi

mkdir -p /var/lib/otbr-dualproto
docker rm -f otbr-dualproto 2>/dev/null || true
docker run -d --name otbr-dualproto --restart unless-stopped \
    --network host --privileged \
    -v /var/lib/otbr-dualproto:/var/lib/thread \
    --device "${DEV2}:/dev/ttyRCP" \
    --entrypoint /bin/sh \
    openthread/otbr:latest \
    -c "mkdir -p /run/dbus /var/run/dbus && rm -f /run/dbus/pid && dbus-daemon --system && exec /usr/sbin/otbr-agent -I ${THREAD_IF} -B ${INFRA_IF} -d6 -v \"spinel+hdlc+uart:///dev/ttyRCP?uart-baudrate=115200\""

for _ in $(seq 1 40); do
    if docker exec otbr-dualproto ot-ctl state >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done

if [ -n "${DATASET_HEX}" ]; then
    docker exec otbr-dualproto ot-ctl dataset set active "${DATASET_HEX}"
elif ! docker exec otbr-dualproto ot-ctl dataset active >/dev/null 2>&1; then
    docker exec otbr-dualproto ot-ctl dataset init new
    docker exec otbr-dualproto ot-ctl dataset channel 15
    docker exec otbr-dualproto ot-ctl dataset commit active
fi
docker exec otbr-dualproto ot-ctl ifconfig up
docker exec otbr-dualproto ot-ctl thread start
docker exec otbr-dualproto ot-ctl srp server enable
echo "otbr-dualproto started on ${DEV2}"
