#!/usr/bin/env bash
# BitmaskShield XDP — build.sh
# Compile bitmask_gate.c to BPF object file.
# Requires: clang, llvm, linux-headers, libbpf-dev

set -euo pipefail

ARCH=$(uname -m)
KERNEL_HEADERS="/usr/include/${ARCH}-linux-gnu"
SRC="kernel/bitmask_gate.c"
OUT="kernel/bitmask_gate.o"

echo "BitmaskShield XDP — Build"
echo "  Arch:    $ARCH"
echo "  Headers: $KERNEL_HEADERS"
echo "  Source:  $SRC"
echo "  Output:  $OUT"

if ! command -v clang &>/dev/null; then
    echo "[ERROR] clang not found. Install: apt install clang llvm"
    exit 1
fi

clang -O2 -g -target bpf \
    -D__TARGET_ARCH_${ARCH} \
    -I"$KERNEL_HEADERS" \
    -c "$SRC" -o "$OUT"

echo "  Build OK → $OUT"
echo "  Load with: ./scripts/load.sh [interface]"
