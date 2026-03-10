# Security Policy — BitmaskShield XDP

## Scope

This policy covers the BitmaskShield XDP package (`xdp_bit_gate`):
- `kernel/bitmask_gate.c` — eBPF/XDP kernel program
- `daemon/src/` — Rust userspace daemon (all modules)
- `userspace/` — Python gate manager
- `test/` and `daemon/tests/` — test suites (out of scope for vulnerabilities)

---

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.x (current) | ✅ Yes |
| < 1.0 | ❌ No |

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report privately via [GitHub Security Advisories](../../security/advisories/new) on this repository.

Include in your report:
- Description of the vulnerability and affected component (`kernel/`, `daemon/`, or `userspace/`)
- Steps to reproduce or proof-of-concept (if available)
- Potential impact assessment — especially for kernel-space issues
- Suggested fix (optional)

**Response timeline:**
- Acknowledgement within **72 hours**
- Initial assessment within **7 days**
- Fix or mitigation timeline communicated within **14 days**

Kernel-space vulnerabilities (eBPF verifier bypass, BPF map corruption, XDP_DROP misclassification) are treated as **critical** and escalated immediately.

---

## Security Model

BitmaskShield XDP runs inside the Linux kernel at the XDP hook — before packets enter the kernel network stack. This gives it significant power and a correspondingly narrow threat model.

### What it protects against

- **Replay attacks at the NIC** — same header protocol as BitmaskShield CF, enforced at the packet level before any userspace code runs
- **Known-bad traffic patterns** — threat map drops packets matching 64-bit signatures before any BitmaskShield header parsing
- **Volumetric attacks** — XDP_DROP at line rate (~100ns), does not load the kernel network stack
- **Bitmask-gated abuse** — packets without valid token overlap are dropped in eBPF, never reaching the kernel socket layer

### What it does NOT protect against

- **Attacks on the userspace daemon itself** — the daemon writes to BPF maps but does not inspect packet content. A compromised daemon can write malicious state to the `bitmask_state` map (e.g., set all bits to `0`, blocking all traffic; or set poison bit, triggering lockdown). Protect the daemon process.
- **BPF map tampering by privileged local users** — any process with `CAP_BPF` or `CAP_SYS_ADMIN` can modify the BPF maps directly. This is a Linux privilege boundary, not a BitmaskShield boundary.
- **XDP bypass via non-TCP traffic** — the gate only inspects TCP packets. UDP, ICMP, and other protocols pass through (`XDP_PASS`) after the threat map stage. If your threat model requires full protocol coverage, this is a known gap.
- **Attacks that arrive post-XDP** — XDP fires at the NIC. Traffic arriving via loopback, between containers on the same host, or via paths that bypass the physical NIC may not pass through the XDP hook depending on your network configuration.
- **Application-layer vulnerabilities** — the gate operates at the packet header level only.

### Cryptographic primitives

| Primitive | Usage | Implementation |
|-----------|-------|----------------|
| HMAC-SHA256 | DNA slot 0 derivation from master secret | `hmac` crate (Rust), `hmac` stdlib (Python) |
| SHA-256 | DNA chain forward derivation | `sha2` crate (Rust), `hashlib` (Python) |
| CSPRNG | Not used in kernel program | — |

No crypto runs in the eBPF kernel program. All cryptographic operations are in the userspace daemon. The kernel program reads only the derived slot index and window bits from the BPF map.

### Master secret handling

The `BITMASKSHIELD_SECRET` environment variable seeds the DNA chain. It is:
- **Loaded once at daemon startup**, then used only to derive slot 0 via HMAC-SHA256
- **Zeroized from memory on drop** via the `zeroize` crate (`ZeroizeOnDrop` on `MasterSecret` struct in `dna.rs`)
- **Never written to disk** by the daemon — the derived chain slots are held in memory only
- **Never transmitted** — only the current slot *index* (a small integer) is written to the BPF map

Store the secret securely: environment variable, systemd `EnvironmentFile` with `chmod 600`, or a secrets manager. Do not commit it to source.

### Known design decisions

**Fail-open when no BPF map is loaded:** If the `bitmask_state` map lookup returns null (no map seeded), the kernel program issues `XDP_PASS`. This is intentional operational safety — an unloaded gate should not black-hole your network.

**Grace period on DNA rotation:** Current and one previous slot are both valid in the kernel gate (`win->dna_slot` and `win->dna_grace`). This is a one-slot window written atomically to the BPF map on every DNA rotation.

**No IP binding in XDP:** The kernel gate does not perform IP-bound session fingerprinting (that is the CF layer's job). The XDP gate enforces token + DNA slot + threat map only.

**Generic/SKB mode default:** The load script attaches in generic XDP mode by default, which works on all NICs but processes packets after the SKB is allocated (slightly later in the stack, ~microseconds vs ~100ns for native XDP). Native XDP mode is faster but requires a supported NIC driver.

---

## Privilege Requirements

Loading the XDP program and writing to BPF maps requires **root** (`CAP_SYS_ADMIN` or `CAP_NET_ADMIN` + `CAP_BPF`). The daemon should be run with the minimum required capabilities in production. A systemd unit with `AmbientCapabilities=CAP_NET_ADMIN CAP_BPF` is recommended over running as root.

---

## Dependency Security

### Rust daemon

Run `cargo audit` to check for known vulnerabilities:
```bash
cd daemon
cargo audit
```

Key runtime dependencies and their roles:

| Crate | Version | Purpose |
|-------|---------|---------|
| `sha2` | 0.10 | DNA chain derivation |
| `hmac` | 0.12 | Slot 0 master derivation |
| `zeroize` | 1.7 | Wipe master secret from RAM |
| `tokio` | 1 | Async runtime for rotation loops |
| `axum` | 0.7 | HTTP status API |
| `redis` | 0.25 | Bitmask rotation (Python compat layer) |

### Python manager

```bash
pip install --upgrade redis
```

The Python manager uses only stdlib crypto (`hashlib`, `hmac`) — no third-party crypto dependencies.

---

## eBPF Verifier

The kernel BPF program (`bitmask_gate.c`) is verified by the Linux eBPF verifier at load time. All memory accesses are bounds-checked. The program:
- Makes no unbounded loops
- Makes no heap allocations
- Accesses only explicitly declared BPF maps
- Has no pointer arithmetic outside of bounds-checked packet data

If the verifier rejects the program on your kernel version, check `dmesg` for the verifier error and open an issue (public) with the kernel version and verifier output.

---

*BitmaskShield XDP is released under the MIT License by independent security researchers.*
