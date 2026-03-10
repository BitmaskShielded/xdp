#!/usr/bin/env python3
"""
BitmaskShield XDP — gate_manager.py v1.0.0

Orchestrates the full gate pipeline:
  - Bitmask engine (Redis rotation)
  - DNA chain (forward-secret rotating key)
  - BPF map updates (pushes window bits + DNA slot into kernel)
  - Health/status HTTP API (port 7200)

The manager is the single source of truth for the kernel gate.
Every rotation — bitmask or DNA — is atomically written to the
bitmask_state BPF map, which the XDP program reads per-packet.

BPF map write (via bpftool or ctypes/libbpf):
  key=0, value=bitmask_window struct {
    bits:         current window bits (16-bit)
    dna_slot:     current DNA slot index (8-bit)
    dna_grace:    previous DNA slot (8-bit, grace period)
    rotate_count: total bitmask rotations (32-bit)
    updated_ns:   update timestamp (64-bit)
  }

Usage:
  python3 userspace/gate_manager.py [--interface eth0] [--dry-run]

Requires:
  redis-py, bpftool in PATH (for BPF map updates)
  Pinned maps at /sys/fs/bpf/bitmaskshield/
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Optional

import redis

from dna_chain    import DnaChain, load_master_secret
from bitmask_engine import (
    seed_windows, gate_check, get_active_window, get_all_windows,
    force_rotate, DEFAULT_WINDOWS, DEFAULT_ROTATE_SEC, POISON_BIT,
)

# ── Config ────────────────────────────────────────────────────────────────────
REDIS_HOST         = os.getenv("REDIS_HOST",  "127.0.0.1")
REDIS_PORT         = int(os.getenv("REDIS_PORT", "6379"))
REDIS_DB           = int(os.getenv("REDIS_DB",   "0"))
BITMASK_ROTATE_SEC = int(os.getenv("BITMASK_ROTATE_SEC", str(DEFAULT_ROTATE_SEC)))
DNA_ROTATE_SEC     = int(os.getenv("DNA_ROTATE_SEC", "3600"))
MANAGER_PORT       = int(os.getenv("MANAGER_PORT", "7200"))
BPF_MAP_PIN_DIR    = os.getenv("BPF_MAP_PIN_DIR", "/sys/fs/bpf/bitmaskshield")
DRY_RUN            = os.getenv("DRY_RUN", "0") == "1"

# ── BPF map struct layout (matches kernel bitmask_window) ────────────────────
# struct bitmask_window { u16 bits; u8 dna_slot; u8 dna_grace;
#                         u32 rotate_count; u64 updated_ns; }
BPF_STRUCT_FMT  = "=HBBIQ"   # little-endian, packed
BPF_STRUCT_SIZE = struct.calcsize(BPF_STRUCT_FMT)

# ── BPF map update ────────────────────────────────────────────────────────────

def push_to_bpf_map(bits: int, dna_slot: int, dna_grace: int, rotate_count: int) -> bool:
    """
    Push current gate state into the bitmask_state BPF map.
    Uses bpftool map update — requires bpftool in PATH and pinned map.
    Returns True on success.
    """
    if DRY_RUN:
        print(f"  [DRY-RUN] BPF update: bits={bits:016b} dna_slot={dna_slot} grace={dna_grace}")
        return True

    map_path = f"{BPF_MAP_PIN_DIR}/bitmask_state"
    if not os.path.exists(map_path):
        print(f"  [WARN] BPF map not found at {map_path} — kernel gate not updated")
        return False

    # Encode struct value as hex for bpftool
    value_bytes = struct.pack(
        BPF_STRUCT_FMT,
        bits & 0xFFFF,                    # u16 bits
        dna_slot & 0xFF,                  # u8  dna_slot
        dna_grace & 0xFF,                 # u8  dna_grace
        rotate_count & 0xFFFFFFFF,        # u32 rotate_count
        time.time_ns(),                   # u64 updated_ns
    )
    key_hex   = "0x00 0x00 0x00 0x00"
    value_hex = " ".join(f"0x{b:02x}" for b in value_bytes)

    try:
        subprocess.run(
            ["bpftool", "map", "update", "pinned", map_path,
             "key", *key_hex.split(), "value", *value_hex.split()],
            check=True, capture_output=True,
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"  [WARN] bpftool update failed: {e}")
        return False

# ── GateManager ───────────────────────────────────────────────────────────────

class GateManager:
    def __init__(self):
        self.r           = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB)
        self.dna         = DnaChain(interval_sec=DNA_ROTATE_SEC)
        self.rotate_count = 0
        self.bpf_ok      = False
        self._lock       = threading.Lock()

    def start(self):
        """Initialize state, seed Redis, push initial BPF state."""
        print("BitmaskShield XDP Gate Manager v1.0.0")
        print(f"  Redis:   {REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}")
        print(f"  Bitmask: rotate every {BITMASK_ROTATE_SEC}s")
        print(f"  DNA:     rotate every {DNA_ROTATE_SEC}s")
        print(f"  API:     port {MANAGER_PORT}")
        print(f"  BPF:     {BPF_MAP_PIN_DIR}")
        print(f"  DryRun:  {DRY_RUN}")

        # Seed bitmask windows (idempotent — only seeds if list is empty)
        existing = self.r.llen("bitmaskshield:windows")
        if existing == 0:
            seed_windows(self.r, DEFAULT_WINDOWS, BITMASK_ROTATE_SEC)
            print(f"  Seeded {len(DEFAULT_WINDOWS)} default bitmask windows")
        else:
            print(f"  Found {existing} existing bitmask windows in Redis")

        # Init DNA chain
        self.dna.init()
        print(f"  DNA chain initialized — slot {self.dna.current_slot}")

        # Push initial state to BPF map
        self._sync_bpf()
        print("  Initial BPF map sync complete")

    def _sync_bpf(self):
        """Read current bitmask + DNA state and push to BPF map."""
        with self._lock:
            window = get_active_window(self.r, BITMASK_ROTATE_SEC)
            bits   = window[1] if window else 0
            self.bpf_ok = push_to_bpf_map(
                bits, self.dna.current_slot, self.dna.grace_slot, self.rotate_count
            )

    def tick(self):
        """
        Main rotation loop tick. Call every second.
        Handles both bitmask and DNA rotation on their independent clocks.
        BPF map is updated atomically after any rotation.
        """
        bitmask_rotated = False
        dna_rotated     = False

        # Bitmask rotation (lazy — rotate_if_due checks Redis meta timestamp)
        from bitmask_engine import rotate_if_due
        if rotate_if_due(self.r, BITMASK_ROTATE_SEC):
            self.rotate_count += 1
            bitmask_rotated = True
            window = get_active_window(self.r, BITMASK_ROTATE_SEC)
            print(f"  [BITMASK] rotated → {window[0] if window else 'unknown'} "
                  f"(total: {self.rotate_count})")

        # DNA rotation (independent clock)
        if self.dna.rotate_if_due():
            dna_rotated = True
            print(f"  [DNA] rotated → slot {self.dna.current_slot} "
                  f"(total: {self.dna.rotate_count})")

        # Sync BPF map if anything changed
        if bitmask_rotated or dna_rotated:
            self._sync_bpf()

    def status(self) -> dict:
        """Full system status for health API."""
        window  = get_active_window(self.r, BITMASK_ROTATE_SEC)
        windows = get_all_windows(self.r)
        return {
            "version":  "1.0.0",
            "bitmask": {
                "current_window":  window[0] if window else None,
                "current_bits":    f"{window[1] & 0xFFFF:016b}" if window else None,
                "poisoned":        bool(window[1] & POISON_BIT) if window else False,
                "window_count":    len(windows),
                "windows":         windows,
                "rotate_count":    self.rotate_count,
                "interval_sec":    BITMASK_ROTATE_SEC,
            },
            "dna":     self.dna.status(),
            "bpf_ok":  self.bpf_ok,
            "dry_run": DRY_RUN,
        }

# ── HTTP Status API ───────────────────────────────────────────────────────────

_manager_ref: Optional[GateManager] = None

class StatusHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass   # suppress access logs

    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"status": "ok", "version": "1.0.0"}).encode()
        elif self.path == "/status":
            body = json.dumps(_manager_ref.status() if _manager_ref else {}).encode()
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not _manager_ref:
            self.send_response(503); self.end_headers(); return
        if self.path == "/rotate/bitmask":
            force_rotate(_manager_ref.r, BITMASK_ROTATE_SEC)
            _manager_ref.rotate_count += 1
            _manager_ref._sync_bpf()
            body = json.dumps({"rotated": "bitmask"}).encode()
        elif self.path == "/rotate/dna":
            _manager_ref.dna.rotate()
            _manager_ref._sync_bpf()
            body = json.dumps({"rotated": "dna",
                               "slot": _manager_ref.dna.current_slot}).encode()
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    global _manager_ref

    parser = argparse.ArgumentParser(description="BitmaskShield XDP Gate Manager")
    parser.add_argument("--dry-run", action="store_true",
                        help="Skip actual BPF map writes (for testing)")
    args = parser.parse_args()

    if args.dry_run:
        os.environ["DRY_RUN"] = "1"

    manager = GateManager()
    _manager_ref = manager

    try:
        manager.start()
    except Exception as e:
        print(f"[ERROR] Startup failed: {e}")
        sys.exit(1)

    # Start HTTP status API in background thread
    api_server = HTTPServer(("0.0.0.0", MANAGER_PORT), StatusHandler)
    api_thread = threading.Thread(target=api_server.serve_forever, daemon=True)
    api_thread.start()
    print(f"  Status API: http://0.0.0.0:{MANAGER_PORT}/status")

    print("\nGate manager running. Ctrl+C to stop.\n")

    try:
        while True:
            manager.tick()
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down gate manager.")
        api_server.shutdown()


if __name__ == "__main__":
    main()
