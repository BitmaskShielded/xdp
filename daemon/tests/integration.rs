use bitmaskshield_xdp::{
    bpf_map::BitmaskState,
    engine::{BitmaskEngine, BitmaskWindow, GateDecision, DropReason, default_windows},
    DnaChain, POISON_BIT,
};
use std::time::Duration;

fn chain() -> DnaChain { DnaChain::new(b"test-master-secret".to_vec(), Duration::from_secs(3600)) }
fn engine() -> BitmaskEngine { BitmaskEngine::with_defaults() }
fn open_engine() -> BitmaskEngine {
    BitmaskEngine::new(vec![BitmaskWindow { label: "open".into(), bits: 0b0111_1111_1111_1111 }])
}

#[test] fn dna_init_slot_zero() {
    let dna = chain();
    assert_eq!(dna.current_slot(), 0); assert_eq!(dna.chain_len(), 1);
    assert_eq!(dna.current_key().len(), 32); assert_eq!(dna.grace_slot(), None);
    assert!(dna.is_valid_slot(0)); assert!(!dna.is_valid_slot(1));
}

#[test] fn dna_forward_derivation() {
    let k0_a = *DnaChain::new(b"sec-a".to_vec(), Duration::from_secs(1)).current_key();
    let k0_b = *DnaChain::new(b"sec-a".to_vec(), Duration::from_secs(1)).current_key();
    let k0_c = *DnaChain::new(b"sec-b".to_vec(), Duration::from_secs(1)).current_key();
    assert_eq!(k0_a, k0_b); assert_ne!(k0_a, k0_c);
    let k1 = DnaChain::derive_next(&k0_a, 1);
    let k2 = DnaChain::derive_next(&k1, 2);
    assert_ne!(k1, k0_a); assert_ne!(k2, k1); assert_ne!(k2, k0_a);
    assert_eq!(k1, DnaChain::derive_next(&k0_a, 1));
}

#[test] fn dna_forward_secrecy() {
    let k0   = *DnaChain::new(b"fwd-sec".to_vec(), Duration::from_secs(1)).current_key();
    let k1   = DnaChain::derive_next(&k0, 1);
    let fake = DnaChain::derive_next(&k1, 0);
    assert_ne!(fake, k0);
}

#[test] fn dna_grace_window() {
    let mut dna = chain();
    assert_eq!(dna.grace_slot(), None);
    dna.rotate();
    assert_eq!(dna.current_slot(), 1); assert_eq!(dna.grace_slot(), Some(0));
    assert!(dna.is_valid_slot(0)); assert!(dna.is_valid_slot(1));
    dna.rotate();
    assert!(!dna.is_valid_slot(0)); assert!(dna.is_valid_slot(1)); assert!(dna.is_valid_slot(2));
}

#[test] fn dna_session_fingerprint() {
    let s1 = DnaChain::session_id("192.0.2.1", 0x10, 0, 0, "secret");
    let s2 = DnaChain::session_id("192.0.2.1", 0x10, 0, 0, "secret");
    let s3 = DnaChain::session_id("10.0.0.1",  0x10, 0, 0, "secret");
    let s4 = DnaChain::session_id("192.0.2.1", 0x10, 0, 1, "secret");
    let s5 = DnaChain::session_id("192.0.2.1", 0x10, 0, 0, "other");
    assert_eq!(s1, s2); assert_eq!(s1.len(), 32);
    assert_ne!(s1, s3); assert_ne!(s1, s4); assert_ne!(s1, s5);
}

#[test] fn dna_full_256_chain() {
    let mut dna = chain();
    for _ in 0..255 { dna.rotate(); }
    assert_eq!(dna.current_slot(), 255); assert_eq!(dna.chain_len(), 256);
    assert_eq!(dna.rotate_count, 255); assert!(dna.key_for_slot(0).is_some());
}

#[test] fn engine_seed_and_gate() {
    let bm = engine();
    assert_eq!(bm.len(), 4); assert_eq!(bm.current().unwrap().label, "window_alpha");
    assert_eq!(bm.check(0b0000_0011_0000_0011).0, GateDecision::Allow);
    assert_eq!(bm.check(0b1100_0000_1100_0000).0, GateDecision::Drop(DropReason::BitmaskGated));
}

#[test] fn engine_rpoplpush_rotation() {
    let mut bm = engine();
    let orig_head = bm.current().unwrap().label.clone();
    let orig_tail = bm.windows().last().unwrap().label.clone();
    bm.rotate();
    assert_eq!(bm.current().unwrap().label, orig_tail); assert_eq!(bm.rotate_count, 1);
    for _ in 0..3 { bm.rotate(); }
    assert_eq!(bm.current().unwrap().label, orig_head); assert_eq!(bm.rotate_count, 4);
}

#[test] fn engine_poison_unpoison() {
    let mut bm = open_engine();
    assert_eq!(bm.check(0x7FFF).0, GateDecision::Allow);
    bm.poison(0);
    let (d, w) = bm.check(0x7FFF);
    assert_eq!(d, GateDecision::Drop(DropReason::WindowPoisoned));
    assert!(w.unwrap().is_poisoned());
    bm.unpoison(0);
    let (d3, w3) = bm.check(0x7FFF);
    assert_eq!(d3, GateDecision::Allow);
    assert!(!w3.unwrap().is_poisoned());
    assert_eq!(w3.unwrap().bits & 0x7FFF, 0b0111_1111_1111_1111);
}

#[test] fn engine_fail_open_empty() {
    let mut bm = engine(); bm.seed(vec![]);
    let (d, w) = bm.check(0);
    assert_eq!(d, GateDecision::Allow); assert!(w.is_none());
}

#[test] fn engine_single_window_no_rotate() {
    let mut bm = BitmaskEngine::new(vec![BitmaskWindow { label: "solo".into(), bits: 0b1010 }]);
    bm.rotate();
    assert_eq!(bm.rotate_count, 0); assert_eq!(bm.current().unwrap().label, "solo");
}

#[test] fn engine_64_window_full_cycle() {
    let wins: Vec<BitmaskWindow> = (0..64).map(|i| BitmaskWindow {
        label: format!("node_{}", i), bits: (0x7FFF >> (i % 15)) as u16 & 0x7FFF,
    }).collect();
    let mut bm = BitmaskEngine::new(wins);
    let orig = bm.current().unwrap().label.clone();
    for _ in 0..64 { bm.rotate(); }
    assert_eq!(bm.current().unwrap().label, orig);
    assert_eq!(bm.rotate_count, 64); assert_eq!(bm.len(), 64);
}

#[test] fn bpf_state_roundtrip() {
    let decoded = BitmaskState::from_bytes(&BitmaskState::new(0b1010_1010_0101_0101, 7, Some(6), 42).to_bytes());
    assert_eq!(decoded.bits, 0b1010_1010_0101_0101);
    assert_eq!(decoded.dna_slot, 7); assert_eq!(decoded.dna_grace, 6); assert_eq!(decoded.rotate_count, 42);
}

#[test] fn bpf_state_no_grace() {
    let decoded = BitmaskState::from_bytes(&BitmaskState::new(0xFF, 0, None, 0).to_bytes());
    assert_eq!(decoded.dna_grace, 0xFF);
}

#[test] fn poison_bit_isolation() {
    let mut bm = BitmaskEngine::new(vec![BitmaskWindow { label: "w".into(), bits: 0b0101_0101_0101_0101 }]);
    let orig = bm.current().unwrap().bits;
    bm.poison(0); assert_eq!(bm.current().unwrap().bits & 0x7FFF, orig & 0x7FFF);
    bm.unpoison(0); assert_eq!(bm.current().unwrap().bits, orig);
}

#[test] fn replay_detection() {
    let legit  = DnaChain::session_id("10.0.0.1", 0x10, 0, 0, "secret");
    let replay = DnaChain::session_id("10.0.0.2", 0x10, 0, 0, "secret");
    assert_ne!(legit, replay);
    assert_eq!(legit, DnaChain::session_id("10.0.0.1", 0x10, 0, 0, "secret"));
}

#[test] fn bpf_sync_after_rotation() {
    let mut bm = engine(); let mut dna = chain();
    let s0 = BitmaskState::new(bm.current().unwrap().bits, dna.current_slot(), dna.grace_slot(), bm.rotate_count);
    assert_eq!(s0.dna_slot, 0); assert_eq!(s0.dna_grace, 0xFF);
    bm.rotate(); dna.rotate();
    let s1 = BitmaskState::new(bm.current().unwrap().bits, dna.current_slot(), dna.grace_slot(), bm.rotate_count);
    assert_eq!(s1.dna_slot, 1); assert_eq!(s1.dna_grace, 0);
    assert_eq!(s1.rotate_count, 1); assert_ne!(s1.bits, s0.bits);
}

#[test] fn stress_1m_gate_checks() {
    let bm = open_engine();
    let (mut allow, mut drop) = (0u64, 0u64);
    for i in 0u64..1_000_000 {
        match bm.check(if i%2==0 {0x7FFF} else {0}).0 {
            GateDecision::Allow   => allow += 1,
            GateDecision::Drop(_) => drop  += 1,
        }
    }
    assert_eq!(allow, 500_000); assert_eq!(drop, 500_000);
}

#[test] fn stress_rotation_stability() {
    let mut bm = BitmaskEngine::new((0..16).map(|i| BitmaskWindow {
        label: format!("node_{}", i), bits: (0x7FFF >> (i % 15)) as u16 & 0x7FFF,
    }).collect());
    for _ in 0..1_000 { bm.rotate(); for _ in 0..100 { let _ = bm.check(0b0001); } }
    assert_eq!(bm.rotate_count, 1_000); assert_eq!(bm.len(), 16);
    assert!(bm.windows().all(|w| w.bits <= 0xFFFF));
}

#[test] fn stress_dna_256_unique_keys() {
    let mut dna = chain();
    for _ in 0..255 { dna.rotate(); }
    let keys: Vec<String> = (0u32..=255).filter_map(|i| dna.key_for_slot(i)).map(hex::encode).collect();
    let unique: std::collections::HashSet<_> = keys.iter().collect();
    assert_eq!(unique.len(), 256);
}

#[test] fn stress_1m_session_fingerprints() {
    use std::collections::HashSet;
    let mut seen = HashSet::new();
    for i in 0..1_000_000usize {
        let sid = DnaChain::session_id(&format!("192.0.2.{}", i%256), 0x10, 0, (i%8) as u32, "bench");
        assert_eq!(sid.len(), 32);
        if i < 256 { seen.insert(sid); }
    }
    assert_eq!(seen.len(), 256);
}
