#!/bin/bash
set -euo pipefail
mkdir -p /work/src /work/build
cp -a /src/. /work/src/
rm -rf /work/src/.git
git -C /work/src apply --check /patch/gcfflasher-single-attempt.patch
git -C /work/src apply /patch/gcfflasher-single-attempt.patch
cmake -S /work/src -B /work/build -GNinja \
	-DCMAKE_BUILD_TYPE=Release -DUSE_SNIFF=ON -DUSE_NET=OFF
cmake --build /work/build --target GCFFlasher
install -m 0755 /work/build/GCFFlasher /out/GCFFlasher
sha256sum /out/GCFFlasher
