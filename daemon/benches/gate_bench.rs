use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use bitmaskshield_xdp::{BitmaskEngine, DnaChain, bpf_map::BitmaskState, GateDecision};
use std::time::Duration;

fn bench_gate_check(c: &mut Criterion) {
    let engine = BitmaskEngine::with_defaults();
    c.bench_function("gate_check_allow", |b| b.iter(|| engine.check(black_box(0b0000_0011_0000_0011u16))));
    c.bench_function("gate_check_drop",  |b| b.iter(|| engine.check(black_box(0b1100_0000_1100_0000u16))));
}

fn bench_dna_derive(c: &mut Criterion) {
    let key = [0xABu8; 32];
    c.bench_function("dna_derive_next", |b| b.iter(||
        DnaChain::derive_next(black_box(&key), black_box(42u32))
    ));
}

fn bench_session_id(c: &mut Criterion) {
    c.bench_function("session_fingerprint", |b| b.iter(||
        DnaChain::session_id(black_box("192.0.2.1"), black_box(0x10u8),
            black_box(0u8), black_box(7u32), black_box("secret"))
    ));
}

fn bench_bitmask_rotate(c: &mut Criterion) {
    let mut engine = BitmaskEngine::with_defaults();
    c.bench_function("bitmask_rotate", |b| b.iter(|| engine.rotate()));
}

fn bench_bpf_encode(c: &mut Criterion) {
    c.bench_function("bpf_state_encode", |b| b.iter(||
        black_box(BitmaskState::new(black_box(0xAAAAu16), black_box(7u32),
            black_box(Some(6u32)), black_box(42u64)).to_bytes())
    ));
}

fn bench_throughput(c: &mut Criterion) {
    let mut g = c.benchmark_group("throughput");
    g.throughput(Throughput::Elements(1_000_000));
    let engine = BitmaskEngine::with_defaults();
    g.bench_function("1M_gate_checks", |b| b.iter(|| {
        let mut allow = 0u64;
        for i in 0u32..1_000_000 {
            if matches!(engine.check(if i%2==0 {0x0003} else {0}).0, GateDecision::Allow) { allow+=1; }
        }
        black_box(allow)
    }));
    g.bench_function("1M_session_ids", |b| b.iter(|| {
        for i in 0u32..1_000_000 {
            black_box(DnaChain::session_id(
                &format!("192.0.2.{}", i%256), 0x10, 0, i%8, "bench"));
        }
    }));
    g.finish();
}

criterion_group!(benches, bench_gate_check, bench_dna_derive, bench_session_id, bench_bitmask_rotate, bench_bpf_encode, bench_throughput);
criterion_main!(benches);
