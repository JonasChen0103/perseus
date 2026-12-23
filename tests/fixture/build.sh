#!/bin/sh
# Builds the benign fixtures into /out (the inbox volume). Runs in the fixture builder image.
set -eu
cd /tmp

python3 /src/gen.py 0xdeadbeef > a.c     # folds to key 0x22, like stock Mirai
python3 /src/gen.py 0x11223354 > b.c     # folds to key 0x54, like a fork with a changed key

musl-gcc -static -Os -o fixture-x64 a.c
strip -s fixture-x64
arm-linux-gnueabi-gcc -static -Os -o fixture-arm a.c
arm-linux-gnueabi-strip -s fixture-arm
mips-linux-gnu-gcc -static -Os -o fixture-mips-key54 b.c
mips-linux-gnu-strip -s fixture-mips-key54

upx -q -9 -o fixture-arm-upx fixture-arm > /dev/null
python3 /src/tamper.py fixture-arm-upx fixture-arm-upx-tampered
sha256sum fixture-*

cp fixture-* /out/
chmod 0444 /out/fixture-*
chown 10001:10001 /out /out/fixture-*
