//! BitmaskShield XDP — api.rs
//! Axum HTTP status API for the gate daemon.

use axum::{extract::State, routing::{get, post}, Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;
use bitmaskshield_xdp::GateState;

pub type SharedState = Arc<RwLock<GateState>>;

pub fn router(state: SharedState) -> Router {
    Router::new()
        .route("/health",         get(health))
        .route("/status",         get(status))
        .route("/rotate/bitmask", post(rotate_bitmask))
        .route("/rotate/dna",     post(rotate_dna))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "version": "1.0.0"}))
}

async fn status(State(state): State<SharedState>) -> Json<Value> {
    let s = state.read().await;
    let current = s.engine.current().map(|w| json!({
        "label":    w.label,
        "bits":     w.bits_str(),
        "poisoned": w.is_poisoned(),
    }));
    Json(json!({
        "version": "1.0.0",
        "bitmask": {
            "current_window": current,
            "window_count":   s.engine.len(),
            "rotate_count":   s.engine.rotate_count,
        },
        "dna": {
            "current_slot":  s.dna.current_slot(),
            "grace_slot":    s.dna.grace_slot(),
            "chain_length":  s.dna.chain_len(),
            "rotate_count":  s.dna.rotate_count,
            "due_in_sec":    s.dna.due_in().as_secs(),
        },
        "bpf_ok":  s.bpf_ok,
        "dry_run": s.dry_run,
    }))
}

async fn rotate_bitmask(State(state): State<SharedState>) -> Json<Value> {
    let mut s = state.write().await;
    s.engine.rotate();
    Json(json!({"rotated": "bitmask", "count": s.engine.rotate_count}))
}

async fn rotate_dna(State(state): State<SharedState>) -> Json<Value> {
    let mut s = state.write().await;
    s.dna.rotate();
    Json(json!({"rotated": "dna", "slot": s.dna.current_slot()}))
}
