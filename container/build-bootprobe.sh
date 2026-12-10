#!/bin/bash
set -euo pipefail
export SOURCE_DATE_EPOCH=1767225600 TZ=UTC LC_ALL=C
mkdir -p /work/src /work/build
cp -a /src/. /work/src/
rm -rf /work/src/.git /work/src/openthread/.git /work/src/third_party/tinyusb/.git
git -C /work/src apply --check /patch/bootprobe-source.diff
git -C /work/src apply /patch/bootprobe-source.diff
ln -s /toolchain /work/src/gcc-arm-none-eabi
OT_CMAKE_BUILD_DIR=/work/build bash /work/src/script/buildBootProbeConbee2.sh \
	-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cp /work/build/ot-boot-probe.raw.bin /out/ot-boot-probe.raw.bin
cp /work/build/bin/ot-boot-probe /out/ot-boot-probe.elf
sha256sum /out/ot-boot-probe.raw.bin /out/ot-boot-probe.elf
