//! BitmaskShield XDP — userspace daemon
//!
//! Modules:
//!   dna       — forward-secret SHA-256 key chain (zeroize on drop)
//!   engine    — rotating bitmask window engine
//!   bpf_map   — BPF map state struct + write path
//!   gate      — shared GateState used by daemon + tests

pub mod dna;
pub mod engine;
pub mod bpf_map;
pub mod gate;

pub use dna::{DnaChain, DnaSlot};
pub use engine::{BitmaskEngine, BitmaskWindow, GateDecision, DropReason};
pub use bpf_map::BitmaskState;
pub use gate::GateState;

pub const POISON_BIT:    u16    = 1 << 15;
pub const MAX_HOP_COUNT: u8     = 32;
pub const MAX_CHAIN_LEN: usize  = 256;
pub const BYPASS_OPS:    &[u8]  = &[0x29, 0x2A, 0x62];
pub const BYPASS_PT:     &[u8]  = &[0x11];
