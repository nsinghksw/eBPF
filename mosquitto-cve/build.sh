#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Nishant Singh <nsinghksw@gmail.com>
# Companion file for the paper on eBPF runtime memory-leak detection.
# Builds Mosquitto 2.0.15 (vulnerable) and 2.0.16 (fixed), each plain and LSan.
set -e
ROOT=${ROOT:-$(cd "$(dirname "$0")" && pwd)}
cd "$ROOT"
for v in 2.0.15 2.0.16; do
  rm -rf b$v
  git -C src worktree add -q ../b$v v$v 2>&1 | tail -1 || git -C src worktree add -q --force ../b$v v$v
done

build_one() {
  v=$1; kind=$2
  dir=$ROOT/${kind}${v}
  rm -rf "$dir"; cp -r $ROOT/b$v "$dir"
  F="-g -O1 -fno-omit-frame-pointer"
  L=""
  if [ "$kind" = "lsan" ]; then F="$F -fsanitize=leak"; L="-fsanitize=leak"; fi
  make -C "$dir" -j2 binary \
    WITH_TLS=no WITH_CJSON=no WITH_DOCS=no WITH_WEBSOCKETS=no \
    WITH_SRV=no WITH_STATIC_LIBRARIES=no WITH_APPS=no WITH_PLUGINS=no \
    CFLAGS="$F" LDFLAGS="$L" > "$dir/build.log" 2>&1
  echo "$kind $v rc=$? -> $(ls -la $dir/src/mosquitto 2>&1 | awk '{print $5,$NF}')"
}

for v in 2.0.15 2.0.16; do
  for kind in plain lsan; do
    build_one $v $kind || { echo "FAIL $kind $v"; tail -5 $ROOT/${kind}${v}/build.log; }
  done
done
