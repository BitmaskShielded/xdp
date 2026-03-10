#!/usr/bin/env bash
# BitmaskShield XDP — unload.sh
# Detach XDP program and clean BPF pin directory.
# Usage: ./scripts/unload.sh [interface]

set -euo pipefail
IFACE="${1:-eth0}"
PIN_DIR="/sys/fs/bpf/bitmaskshield"

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root."
    exit 1
fi

echo "BitmaskShield XDP — Unload"
ip link set dev "$IFACE" xdp off && echo "  XDP detached from $IFACE" || true
rm -rf "$PIN_DIR" && echo "  BPF pin dir removed: $PIN_DIR" || true
echo "  Done."
