# BitmaskShield XDP

**Linux kernel-level replay attack prevention via eBPF/XDP.**  
Two-stage in-kernel gate: threat signature blocklist + rotating bitmask.  
Decision at the NIC — before packets enter the kernel network stack.

> Companion to **BitmaskShield CF** (Cloudflare Workers) — same 9-byte header, same DNA slot protocol, two independent enforcement points.

---

## Why XDP

Cloudflare Workers fires at the CDN edge — before your origin.  
XDP fires at the **NIC** — before the kernel TCP stack.

Running both gives you:

```
Internet → XDP gate (NIC, ~100ns) → kernel stack → CF BitmaskShield (CDN edge) → origin
```

Same rotating bitmask. Same DNA slot index. Shared cryptographic state, two kill points.  
A bot that somehow gets past one hits the other.

---

## Two-Stage Gate Pipeline

```
Packet arrives at NIC
  │
  ├─ Stage 1: Threat map lookup (64-bit packet signature)
  │     HIT  → XDP_DROP  (known bad signature, botnet IP pattern)
  │     MISS → continue
  │
  ├─ Parse 9-byte BitmaskShield header from TCP payload
  │     No header → XDP_PASS (non-shielded traffic passes through)
  │
  ├─ Bypass check (KILL_SWITCH / LOCKDOWN / HEALTH_BEACON)
  │     Bypass op/pt → XDP_PASS
  │
  ├─ Stage 2a: DNA slot validation
  │     dna_slot ≠ current AND ≠ grace_slot → XDP_DROP
  │
  ├─ Stage 2b: Poison guard
  │     bit 15 set on active window → XDP_DROP (emergency lockdown)
  │
  ├─ Stage 2c: Bitmask permission gate
  │     (window_bits AND client_token) == 0 → XDP_DROP
  │
  └─ XDP_PASS
```

---

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                        Linux Host                            │
│                                                              │
│  NIC → XDP (bitmask_gate.o) ← bitmask_state BPF map         │
│             ↕ reads per-packet (~100ns)                      │
│                                                              │
│  Userspace layer (choose one):                               │
│                                                              │
│  A) Rust daemon  (daemon/)           — production            │
│       shield-daemon                                          │
│         ├─ BitmaskEngine  (engine.rs)  rotating windows      │
│         ├─ DnaChain       (dna.rs)     forward-secret chain  │
│         ├─ BpfMap         (bpf_map.rs) kernel map sync       │
│         └─ HTTP API       (api.rs)     :7200                 │
│                                                              │
│  B) Python manager  (userspace/)     — dev / embedded        │
│       gate_manager.py                                        │
│         ├─ bitmask_engine.py  (Redis LIST rotation)          │
│         ├─ dna_chain.py       (forward-secret key chain)     │
│         └─ push_to_bpf_map()  (bpftool → kernel map update) │
│                                                              │
│  Two independent rotation clocks:                            │
│    Bitmask windows: every 5 min  (BITMASK_ROTATE_SEC)        │
│    DNA key chain:   every 1 hour (DNA_ROTATE_SEC)            │
│                                                              │
│  Status API: http://localhost:7200/status                    │
└──────────────────────────────────────────────────────────────┘
```

Every rotation (bitmask or DNA) triggers an atomic write to the `bitmask_state` BPF map.  
The XDP program reads current window bits + DNA slot index per-packet from this map.  
No userspace roundtrip per packet. Pure kernel-speed decision.

---

## The 9-Byte Header

Identical to BitmaskShield CF. Same layout, same field meanings.

```
[client_token:16][reserved:16][op:8][pt:8][pri_seq:8][hop:8][dna_slot:8]
```

| Field | Bytes | Description |
|-------|-------|-------------|
| `client_token` | 0-1 | 16-bit permission mask — must overlap active bitmask window |
| `reserved` | 2-3 | Ignored |
| `op_code` | 4 | KILL_SWITCH(0x29) / LOCKDOWN(0x2A) / DNA_EXPIRED(0x62) bypass bitmask |
| `payload_type` | 5 | HEALTH_BEACON(0x11) bypasses bitmask |
| `pri_seq` | 6 | Priority (upper nibble) + sequence (lower nibble) |
| `hop_count` | 7 | TTL — max 32 |
| `dna_slot` | 8 | DNA key chain slot index — must match current or grace slot |

---

## Quick Start

### Option A — Rust Daemon (recommended for production)

**1. Install dependencies**
```bash
# Debian/Ubuntu
apt install clang llvm libbpf-dev linux-headers-$(uname -r) bpftool

# Rust (if not installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

**2. Set master secret**
```bash
export BITMASKSHIELD_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
```

**3. Build the XDP kernel program**
```bash
./scripts/build.sh
```

**4. Load onto interface (requires root)**
```bash
sudo ./scripts/load.sh eth0      # or wlan0, ens3, etc.
```

**5. Build and run the Rust daemon**
```bash
cd daemon
cargo build --release
DRY_RUN=1 ./target/release/shield-daemon   # dry-run (no BPF writes)
./target/release/shield-daemon             # live
```

**6. Check status**
```bash
curl http://localhost:7200/status | python3 -m json.tool
```

**7. Unload**
```bash
sudo ./scripts/unload.sh eth0
```

---

### Option B — Python Manager (dev / Pi / embedded)

**1. Install dependencies**
```bash
apt install clang llvm libbpf-dev linux-headers-$(uname -r) bpftool redis-server
pip install -r requirements.txt
```

**2. Set master secret + build + load** (same as steps 2–4 above)

**3. Start Python gate manager**
```bash
python3 userspace/gate_manager.py
# Dry-run (no BPF writes):
python3 userspace/gate_manager.py --dry-run
```

---

## Running Tests

### Rust — unit tests + integration + benchmarks
```bash
bash run_tests.sh
# or manually:
cd daemon
cargo test -- --nocapture       # full test battery
cargo bench                     # Criterion throughput benchmarks
```

### Python — full pipeline stress suite (no root / BPF / Redis required)
```bash
python3 test/xdp_stress_suite.py
```

The Python suite validates all 5 layers end-to-end and runs stress tiers up to 10M decisions:

```
  ╔══════════════════════════════════════════════════════╗
  ║    BITMASKSHIELD XDP — PIPELINE VERIFICATION CERT   ║
  ╠══════════════════════════════════════════════════════╣
  ║  Layers validated:                                   ║
  ║    L0 DNA   — init · derive · secrecy · grace        ║
  ║    L1 Mask  — seed · RPOPLPUSH · poison · 64-cycle   ║
  ║    L2 XDP   — threat · bypass · DNA · bitmask · TTL  ║
  ║    L3 BPF   — struct encode / decode roundtrip       ║
  ║    L4 Mgr   — end-to-end rotation + BPF sync         ║
  ╠══════════════════════════════════════════════════════╣
  ║  Stress tiers:                                       ║
  ║    100K  — full code-path coverage                   ║
  ║    100K  — DNA-slot enforcement                      ║
  ║    100K  — SHA-256 fingerprint throughput            ║
  ║    1K×100 — rotation stability                       ║
  ║    256   — full forward-secret DNA chain             ║
  ║    1M    — inline hot-path throughput                ║
  ║    10M   — sustained load / GC pressure              ║
  ║    1M    — rotation-under-load integrity             ║
  ╚══════════════════════════════════════════════════════╝
```

---

## BPF Maps

Three maps pinned to `/sys/fs/bpf/bitmaskshield/`:

| Map | Type | Description |
|-----|------|-------------|
| `threat_map` | HASH | 64-bit packet signatures → drop flag. Up to 1M entries. |
| `bitmask_state` | ARRAY | Current window bits + DNA slot. Written on every rotation. |
| `gate_stats` | ARRAY | Counters: total, threat_drops, bitmask_drops, dna_drops, passes. |

**Read stats:**
```bash
bpftool map dump pinned /sys/fs/bpf/bitmaskshield/gate_stats
```

---

## Gate Manager API

Both the Rust daemon and Python manager expose the same API on port 7200.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Liveness probe |
| `GET` | `/status` | Full bitmask + DNA state |
| `POST` | `/rotate/bitmask` | Force immediate bitmask rotation |
| `POST` | `/rotate/dna` | Force immediate DNA rotation |

---

## DNA Chain — Forward Secrecy

```
DNA_0  = HMAC-SHA256(master_secret, "slot:0")
DNA_1  = SHA-256(DNA_0_hex | "1")
DNA_n  = SHA-256(DNA_{n-1}_hex | str(n))
```

Compromise of slot N reveals nothing about slots 0..N-1.  
Grace window: current slot AND one previous slot are both valid.  
Prevents drops during the rotation transition window.

The `dna_slot` byte in the packet header must match the kernel's current or grace slot.  
Both values are pushed to the BPF map on every DNA rotation.

---

## Configuration

Copy `.env.example` to `.env` (Python) or set environment variables (Rust daemon):

| Variable | Default | Description |
|----------|---------|-------------|
| `BITMASKSHIELD_SECRET` | — | **Required.** Master secret for DNA chain derivation. |
| `BITMASK_ROTATE_SEC` | 300 | Bitmask window rotation interval (seconds). |
| `DNA_ROTATE_SEC` | 3600 | DNA chain rotation interval (seconds). |
| `MANAGER_PORT` | 7200 | HTTP status API port. |
| `BPF_MAP_PIN_DIR` | `/sys/fs/bpf/bitmaskshield` | BPF map pin directory. |
| `DRY_RUN` | 0 | Set to `1` to skip BPF writes (testing without root). |
| `REDIS_HOST` | 127.0.0.1 | Redis host (Python manager only). |
| `REDIS_PORT` | 6379 | Redis port (Python manager only). |

---

## File Structure

```
xdp_bit_gate/
  kernel/
    bitmask_gate.c        XDP BPF program — 2-stage gate (threat map + bitmask)
  daemon/
    src/
      main.rs             Tokio async daemon — rotation loops + BPF sync
      engine.rs           BitmaskEngine — RPOPLPUSH rotating window (VecDeque)
      dna.rs              DnaChain — forward-secret HMAC-SHA256 key chain
      bpf_map.rs          BitmaskState struct + push_state() BPF map writer
      gate.rs             GateState — shared state for daemon + API + tests
      api.rs              Axum HTTP API (:7200)
      lib.rs              Crate root + shared constants
    benches/
      gate_bench.rs       Criterion benchmarks (1M gate checks, DNA derive, etc.)
    tests/
      integration.rs      Full Rust integration + stress test battery
    Cargo.toml
  userspace/
    dna_chain.py          Forward-secret rotating DNA key chain
    bitmask_engine.py     Redis LIST rotation engine
    gate_manager.py       Orchestrator — rotations + BPF map sync + HTTP API
  test/
    xdp_stress_suite.py   Full pipeline stress suite v2.0.0 (109 tests, 10M decisions)
  scripts/
    build.sh              clang BPF compile → kernel/bitmask_gate.o
    load.sh               ip link xdp attach + map pin
    unload.sh             xdp detach + map cleanup
  run_tests.sh            Rust build + test + bench runner
  .env.example            Config reference
  requirements.txt        Python deps (redis-py — userspace manager only)
  README.md
  LICENSE
```

---

## Tested On

| Platform | Kernel | Notes |
|----------|--------|-------|
| Ubuntu 24.04 x86_64 | 6.8+ | Primary development target |
| Ubuntu 22.04 x86_64 | 6.1+ | XDP generic/SKB mode |
| Raspberry Pi 5 aarch64 | 6.1+ | XDP generic/SKB mode |

**Runtime requirements:**
- Linux kernel 6.1+ (XDP generic/SKB mode — works on any NIC)
- Rust 1.83+ / Cargo (daemon — install via rustup, not apt)
- Python 3.11+ (userspace manager + stress suite)
- clang 14+ / llvm (kernel BPF compile)
- bpftool (BPF map management)
- Redis 7+ (Python manager only)

---

## License

MIT — see [LICENSE](LICENSE)

---

*Released by independent security researchers. Use responsibly.*
