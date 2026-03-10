// SPDX-License-Identifier: GPL-2.0
/*
 * BitmaskShield XDP Gate — bitmask_gate.c v1.0.0
 *
 * Two-stage in-kernel gate:
 *   Stage 1 — Threat map:    known-bad signature → XDP_DROP
 *   Stage 2 — Bitmask gate:  (packet_token AND active_window_bits) == 0 → XDP_DROP
 *
 * The active window bits are written by userspace (gate_manager.py)
 * via bpf_map_update_elem on the bitmask_state map.
 * Rotation is driven entirely by userspace — kernel just reads current bits.
 *
 * Header layout (first 9 bytes of TCP payload):
 *   [0-1]  client_token   (16-bit big-endian permission mask)
 *   [2-3]  reserved
 *   [4]    op_code
 *   [5]    payload_type
 *   [6]    pri_seq        (priority << 4 | sequence)
 *   [7]    hop_count
 *   [8]    dna_slot       (current DNA slot index, 0-255)
 *
 * Maps pinned to /sys/fs/bpf/bitmaskshield/:
 *   threat_map      — BPF_MAP_TYPE_HASH, key=__u64 sig, val=__u8
 *   bitmask_state   — BPF_MAP_TYPE_ARRAY, key=__u32 0, val=bitmask_window
 *   gate_stats      — BPF_MAP_TYPE_ARRAY, key=__u32 0, val=gate_counters
 *
 * Build:
 *   clang -O2 -g -target bpf \
 *     -I/usr/include/$(uname -m)-linux-gnu \
 *     -c kernel/bitmask_gate.c -o kernel/bitmask_gate.o
 *
 * Load (generic/SKB mode — works on any NIC including Pi 5):
 *   ip link set dev eth0 xdp obj kernel/bitmask_gate.o sec xdp
 *
 * Unload:
 *   ip link set dev eth0 xdp off
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* ── Constants ──────────────────────────────────────────────────────────────── */
#define POISON_BIT        (1U << 15)   /* Bit 15 set on window = emergency lockdown */
#define BYPASS_OP_KILL    0x29         /* KILL_SWITCH — bypass bitmask check        */
#define BYPASS_OP_LOCK    0x2A         /* LOCKDOWN                                  */
#define BYPASS_OP_DNA_EXP 0x62         /* DNA_EXPIRED                               */
#define BYPASS_PT_HEALTH  0x11         /* HEALTH_BEACON — bypass bitmask check      */
#define HEADER_SIZE       9            /* 9-byte packet header                      */

/* ── Map structs ─────────────────────────────────────────────────────────────── */

struct bitmask_window {
    __u16 bits;          /* 16-bit permission mask. Bit 15 = poison/lockdown flag */
    __u8  dna_slot;      /* Current DNA slot index (0-255). Must match packet.    */
    __u8  dna_grace;     /* Previous valid DNA slot (grace period for rotation).  */
    __u32 rotate_count;  /* Total rotations — for userspace audit only.           */
    __u64 updated_ns;    /* Last update timestamp (bpf_ktime_get_ns).             */
};

struct gate_counters {
    __u64 total_packets;
    __u64 threat_drops;
    __u64 bitmask_drops;
    __u64 dna_drops;
    __u64 passes;
    __u64 bypasses;
};

/* ── BPF Maps ────────────────────────────────────────────────────────────────── */

/* Stage 1: Known-bad signature blocklist. Key = 64-bit packet signature. */
struct {
    __uint(type,        BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1000000);
    __type(key,         __u64);
    __type(value,       __u8);
} threat_map SEC(".maps");

/* Stage 2: Current bitmask window state. Single-element array (key=0). */
struct {
    __uint(type,        BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key,         __u32);
    __type(value,       struct bitmask_window);
} bitmask_state SEC(".maps");

/* Counters for userspace monitoring. */
struct {
    __uint(type,        BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key,         __u32);
    __type(value,       struct gate_counters);
} gate_stats SEC(".maps");

/* ── Signature extraction ─────────────────────────────────────────────────────
 * 64-bit packet signature for threat map lookup.
 * Encodes: protocol(8) | src_port(16) | dst_port(16) | payload[0:2](24)
 * Sufficient to fingerprint known bot patterns without storing full IPs.
 */
static __always_inline __u64 extract_sig(struct iphdr *ip, void *data_end)
{
    __u64 sig = (__u64)ip->protocol << 56;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
        if ((void *)(tcp + 1) > data_end) return 0;
        sig |= (__u64)bpf_ntohs(tcp->source) << 40;
        sig |= (__u64)bpf_ntohs(tcp->dest)   << 24;
        __u8 *payload = (__u8 *)tcp + (tcp->doff * 4);
        if ((void *)(payload + 3) <= data_end) {
            sig |= (__u64)payload[0] << 16;
            sig |= (__u64)payload[1] << 8;
            sig |= (__u64)payload[2];
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + (ip->ihl * 4);
        if ((void *)(udp + 1) > data_end) return 0;
        sig |= (__u64)bpf_ntohs(udp->source) << 40;
        sig |= (__u64)bpf_ntohs(udp->dest)   << 24;
    }
    return sig;
}

/* ── Header extraction ────────────────────────────────────────────────────────
 * Reads client_token and op/pt/dna_slot from the 9-byte BitmaskShield header
 * at the start of the TCP payload. Returns 0 if header not accessible.
 */
static __always_inline int extract_header(
    struct tcphdr *tcp, void *data_end,
    __u16 *client_token, __u8 *op_code,
    __u8 *payload_type,  __u8 *dna_slot)
{
    __u8 *payload = (__u8 *)tcp + (tcp->doff * 4);
    if ((void *)(payload + HEADER_SIZE) > data_end)
        return 0;

    *client_token = ((__u16)payload[0] << 8) | payload[1];
    *op_code      = payload[4];
    *payload_type = payload[5];
    *dna_slot     = payload[8];
    return 1;
}

/* ── XDP Main ─────────────────────────────────────────────────────────────────
 * Decision pipeline (matches BitmaskShield CF v1.1.0 logic):
 *   1. Parse Ethernet → IP headers
 *   2. Extract 64-bit packet signature
 *   3. Stage 1: threat_map lookup — HIT = XDP_DROP
 *   4. Parse TCP header + 9-byte BitmaskShield payload header
 *   5. Bypass check: KILL_SWITCH / LOCKDOWN / DNA_EXPIRED / HEALTH_BEACON = XDP_PASS
 *   6. Stage 2a: DNA slot check — not current or grace slot = XDP_DROP
 *   7. Stage 2b: Bitmask gate — (bits AND token) == 0 OR poison bit set = XDP_DROP
 *   8. XDP_PASS
 */
SEC("xdp")
int bitmask_gate(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;
    __u32 key      = 0;

    /* ── Parse Ethernet ─────────────────────────────────────────────────────── */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    /* ── Parse IP ───────────────────────────────────────────────────────────── */
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;

    /* ── Update counters ────────────────────────────────────────────────────── */
    struct gate_counters *cnt = bpf_map_lookup_elem(&gate_stats, &key);
    if (cnt) __sync_fetch_and_add(&cnt->total_packets, 1);

    /* ── Stage 1: Threat map ────────────────────────────────────────────────── */
    __u64 sig = extract_sig(ip, data_end);
    if (sig != 0) {
        __u8 *threat = bpf_map_lookup_elem(&threat_map, &sig);
        if (threat && *threat > 0) {
            if (cnt) __sync_fetch_and_add(&cnt->threat_drops, 1);
            return XDP_DROP;
        }
    }

    /* ── Non-TCP: pass (bitmask gate is TCP-only) ───────────────────────────── */
    if (ip->protocol != IPPROTO_TCP) {
        if (cnt) __sync_fetch_and_add(&cnt->passes, 1);
        return XDP_PASS;
    }

    struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
    if ((void *)(tcp + 1) > data_end) return XDP_PASS;

    /* ── Extract BitmaskShield header ───────────────────────────────────────── */
    __u16 client_token = 0;
    __u8  op_code = 0, payload_type = 0, dna_slot = 0;
    int has_header = extract_header(tcp, data_end,
                        &client_token, &op_code, &payload_type, &dna_slot);

    if (!has_header) {
        /* No shield header — pass to userspace for further handling */
        if (cnt) __sync_fetch_and_add(&cnt->passes, 1);
        return XDP_PASS;
    }

    /* ── Bypass check ───────────────────────────────────────────────────────── */
    if (op_code == BYPASS_OP_KILL || op_code == BYPASS_OP_LOCK ||
        op_code == BYPASS_OP_DNA_EXP || payload_type == BYPASS_PT_HEALTH) {
        if (cnt) __sync_fetch_and_add(&cnt->bypasses, 1);
        return XDP_PASS;
    }

    /* ── Read current bitmask window ────────────────────────────────────────── */
    struct bitmask_window *win = bpf_map_lookup_elem(&bitmask_state, &key);
    if (!win) {
        /* No window seeded — fail-open (operational safety) */
        if (cnt) __sync_fetch_and_add(&cnt->passes, 1);
        return XDP_PASS;
    }

    /* ── Stage 2a: DNA slot validation ─────────────────────────────────────── */
    if (dna_slot != win->dna_slot && dna_slot != win->dna_grace) {
        if (cnt) __sync_fetch_and_add(&cnt->dna_drops, 1);
        return XDP_DROP;
    }

    /* ── Stage 2b: Poison guard ─────────────────────────────────────────────── */
    if (win->bits & POISON_BIT) {
        if (cnt) __sync_fetch_and_add(&cnt->bitmask_drops, 1);
        return XDP_DROP;
    }

    /* ── Stage 2c: Bitmask permission gate ──────────────────────────────────── */
    if ((win->bits & client_token) == 0) {
        if (cnt) __sync_fetch_and_add(&cnt->bitmask_drops, 1);
        return XDP_DROP;
    }

    if (cnt) __sync_fetch_and_add(&cnt->passes, 1);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
