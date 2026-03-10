//! BitmaskShield XDP — gate.rs
//! Shared GateState struct — used by daemon main loop, API, and tests.

use crate::{BitmaskEngine, DnaChain};

pub struct GateState {
    pub engine:  BitmaskEngine,
    pub dna:     DnaChain,
    pub bpf_ok:  bool,
    pub dry_run: bool,
    pub secret:  String,
}
