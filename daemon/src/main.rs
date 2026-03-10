//! BitmaskShield XDP — shield-daemon
//! Tokio async daemon: bitmask + DNA rotation → BPF sync + HTTP API.

use bitmaskshield_xdp::{
    bpf_map::{push_state, BitmaskState},
    engine::default_windows,
    DnaChain, GateState,
};
use std::{env, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::RwLock;
use tracing::{info, warn};

mod api;
use api::SharedState;

fn load_config() -> (Duration, Duration, u16, bool, String) {
    let _ = dotenvy::dotenv();
    (
        Duration::from_secs(env::var("BITMASK_ROTATE_SEC").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(300)),
        Duration::from_secs(env::var("DNA_ROTATE_SEC").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(3600)),
        env::var("MANAGER_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(7200),
        env::var("DRY_RUN").unwrap_or_default() == "1",
        env::var("BITMASKSHIELD_SECRET").unwrap_or_else(|_| "dev-secret-replace-me".into()),
    )
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env()
            .add_directive("shield_daemon=info".parse().unwrap()))
        .init();

    let (bitmask_iv, dna_iv, port, dry_run, secret) = load_config();
    info!("BitmaskShield XDP Daemon v1.0.0");
    info!("  Bitmask {}s | DNA {}s | port {} | dry_run {}",
        bitmask_iv.as_secs(), dna_iv.as_secs(), port, dry_run);

    let state: SharedState = Arc::new(RwLock::new(GateState {
        engine:  bitmaskshield_xdp::BitmaskEngine::new(default_windows()),
        dna:     DnaChain::new(secret.as_bytes().to_vec(), dna_iv),
        bpf_ok:  false,
        dry_run,
        secret,
    }));

    sync_bpf(&state, dry_run).await;
    info!("  Initial BPF map sync complete");

    // ── Bitmask rotation loop ─────────────────────────────────────────────────
    let s1 = Arc::clone(&state);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(bitmask_iv);
        t.tick().await;
        loop {
            t.tick().await;
            let (label, count, dry) = {
                let mut s = s1.write().await;
                s.engine.rotate();
                (
                    s.engine.current().map(|w| w.label.clone()).unwrap_or_default(),
                    s.engine.rotate_count,
                    s.dry_run,
                )
            };
            info!("[BITMASK] → {} (total {})", label, count);
            sync_bpf(&s1, dry).await;
        }
    });

    // ── DNA rotation loop ─────────────────────────────────────────────────────
    let s2 = Arc::clone(&state);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(1));
        loop {
            t.tick().await;
            let rotated = { s2.write().await.dna.rotate_if_due() };
            if rotated {
                let (slot, count, dry) = {
                    let s = s2.read().await;
                    (s.dna.current_slot(), s.dna.rotate_count, s.dry_run)
                };
                info!("[DNA] → slot {} (total {})", slot, count);
                sync_bpf(&s2, dry).await;
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([0,0,0,0], port)))
        .await.expect("bind failed");
    info!("  API ready → http://0.0.0.0:{}/status", port);
    axum::serve(listener, api::router(Arc::clone(&state)))
        .await.expect("API server error");
}

async fn sync_bpf(state: &SharedState, dry_run: bool) {
    let bs = {
        let s = state.read().await;
        BitmaskState::new(
            s.engine.current().map(|w| w.bits).unwrap_or(0),
            s.dna.current_slot(),
            s.dna.grace_slot(),
            s.engine.rotate_count,
        )
    };
    match push_state(&bs, dry_run) {
        Ok(_)  => state.write().await.bpf_ok = true,
        Err(e) => { warn!("BPF sync: {}", e); state.write().await.bpf_ok = false; }
    }
}
