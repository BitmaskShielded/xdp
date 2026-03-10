#!/usr/bin/env bash
# BitmaskShield XDP — load.sh
# Load the XDP program onto a network interface.
# Usage: ./scripts/load.sh [interface]   (default: eth0)

set -euo pipefail

IFACE="${1:-eth0}"
OBJ="kernel/bitmask_gate.o"
PIN_DIR="/sys/fs/bpf/bitmaskshield"

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root: sudo ./scripts/load.sh $IFACE"
    exit 1
fi

if [[ ! -f "$OBJ" ]]; then
    echo "[ERROR] $OBJ not found. Run ./scripts/build.sh first."
    exit 1
fi

echo "BitmaskShield XDP — Load"
echo "  Interface: $IFACE"
echo "  Object:    $OBJ"
echo "  Pin dir:   $PIN_DIR"

# Create BPF pin directory
mkdir -p "$PIN_DIR"

# Detach any existing XDP program first
ip link set dev "$IFACE" xdp off 2>/dev/null || true

# Load XDP program (generic/SKB mode — works on all NICs)
ip link set dev "$IFACE" xdp obj "$OBJ" sec xdp

echo "  XDP program loaded on $IFACE"

# Pin maps for userspace access
echo "  Pinning BPF maps to $PIN_DIR..."
for MAP in threat_map bitmask_state gate_stats; do
    MAP_ID=$(bpftool prog show pinned /sys/fs/bpf/bitmaskshield 2>/dev/null | \
             grep -oP "(?<=map_ids )[\d,]+" | head -1 || echo "")
    if bpftool map show name "$MAP" &>/dev/null; then
        MAP_ID=$(bpftool map show name "$MAP" | awk '{print $1}' | tr -d ':')
        bpftool map pin id "$MAP_ID" "$PIN_DIR/$MAP" 2>/dev/null || true
        echo "    Pinned: $PIN_DIR/$MAP"
    fi
done

echo "  Load complete. Start gate manager:"
echo "    python3 userspace/gate_manager.py"
