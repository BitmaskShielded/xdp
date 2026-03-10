#!/usr/bin/env bash
# BitmaskShield XDP — run_tests.sh
# Run from WSL: bash run_tests.sh
# Requires: cargo (rustup)

set -euo pipefail
DAEMON_DIR="$(cd "$(dirname "$0")/daemon" && pwd)"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  BitmaskShield XDP — Rust Pipeline Test Suite"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Dir: $DAEMON_DIR"
echo ""

cd "$DAEMON_DIR"

# Build check
echo "[BUILD]"
cargo build 2>&1
echo ""

# Full test battery
echo "[TESTS]"
cargo test -- --nocapture 2>&1
echo ""

# Bench (quick sample run — 10 iterations per bench)
echo "[BENCH]"
cargo bench -- --sample-size 10 2>&1

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  DONE"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
