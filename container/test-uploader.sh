#!/bin/bash
set -euo pipefail

mkdir -p /work/src
cp -a /src/. /work/src/
rm -rf /work/src/.git
git -C /work/src apply --check /patch/gcfflasher-single-attempt.patch
git -C /work/src apply /patch/gcfflasher-single-attempt.patch

gcc -std=gnu99 -Wall -Wextra -DPL_LINUX=1 \
	-ffunction-sections -fdata-sections -I/work/src \
	/tests/gate.c -Wl,--gc-sections -o /out/uploader-gate
sha256sum /out/uploader-gate
/out/uploader-gate

cmake -S /work/src -B /work/build -GNinja \
	-DCMAKE_BUILD_TYPE=Release -DUSE_SNIFF=ON -DUSE_NET=OFF
cmake --build /work/build --target GCFFlasher
install -m 0755 /work/build/GCFFlasher /out/GCFFlasher-test
sha256sum /out/GCFFlasher-test
python3 /tests/occupied_pty.py /out/GCFFlasher-test /fixture.GCF
