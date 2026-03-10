#!/usr/bin/env python3
"""
BitmaskShield XDP — bitmask_engine.py v1.0.0

Rotating bitmask window engine backed by Redis LIST.
Mirrors the Durable Object rotation logic from BitmaskShield CF.

Rotation algorithm: RPOPLPUSH (tail → head) — atomic in Redis.
  Before: [window_alpha, window_beta, window_gamma, window_delta]
  After:  [window_delta, window_alpha, window_beta, window_gamma]

State:
  Redis LIST key:  bitmaskshield:windows
  Redis meta key:  bitmaskshield:meta
  Meta format:     "{last_rotate_ts}|{interval_sec}"

Entry format in list: "label|{16-bit binary string}"
  e.g. "window_alpha|0000001100000011"

Gate check:
  (current_window_bits AND client_token) != 0 → ALLOW
  Bit 15 (MSB) set on window → DROP (poison/lockdown)

No external deps beyond redis-py.
"""

import os
import time
from typing import Optional

REDIS_KEY      = "bitmaskshield:windows"
REDIS_META_KEY = "bitmaskshield:meta"
POISON_BIT     = 1 << 15
DEFAULT_ROTATE_SEC = int(os.getenv("BITMASK_ROTATE_SEC", "300"))  # 5 min

# ── Default windows (safe dev defaults, bit 15 = 0) ───────────────────────────
DEFAULT_WINDOWS = [
    ("window_alpha", 0b0000_0011_0000_0011),
    ("window_beta",  0b0000_1100_0000_1100),
    ("window_gamma", 0b0011_0000_0011_0000),
    ("window_delta", 0b0000_0000_1111_0000),
]

# ── Serialization ─────────────────────────────────────────────────────────────

def encode_window(label: str, bits: int) -> str:
    return f"{label}|{bits & 0xFFFF:016b}"

def decode_window(raw: str) -> tuple[str, int]:
    if isinstance(raw, bytes):
        raw = raw.decode()
    parts = raw.split("|", 1)
    if len(parts) != 2:
        raise ValueError(f"malformed window entry: {raw!r}")
    label, bits_str = parts
    if len(bits_str) != 16 or not all(c in "01" for c in bits_str):
        raise ValueError(f"invalid bits string: {bits_str!r}")
    return label, int(bits_str, 2)

# ── Seed ──────────────────────────────────────────────────────────────────────

def seed_windows(r, windows: list[tuple[str, int]], interval_sec: int = DEFAULT_ROTATE_SEC):
    """
    Seed the rotation list. Existing list is cleared first.
    Call once at startup or when reconfiguring windows.
    """
    pipe = r.pipeline()
    pipe.delete(REDIS_KEY)
    for label, bits in windows:
        pipe.lpush(REDIS_KEY, encode_window(label, bits))
    pipe.set(REDIS_META_KEY, f"{int(time.time())}|{interval_sec}")
    pipe.execute()

# ── Rotation ──────────────────────────────────────────────────────────────────

def _stamp_meta(r, interval_sec: int):
    r.set(REDIS_META_KEY, f"{int(time.time())}|{interval_sec}")

def rotate_if_due(r, interval_sec: int = DEFAULT_ROTATE_SEC) -> bool:
    """
    Lazy rotation: check schedule, RPOPLPUSH tail → head if interval elapsed.
    Returns True if rotation was performed. Atomic in Redis.
    """
    meta = r.get(REDIS_META_KEY)
    if meta:
        try:
            if isinstance(meta, bytes):
                meta = meta.decode()
            last_ts, stored_interval = (int(x) for x in meta.split("|"))
            interval_sec = stored_interval
            if (int(time.time()) - last_ts) < interval_sec:
                return False
        except (ValueError, AttributeError):
            pass  # corrupt meta → rotate unconditionally
    r.rpoplpush(REDIS_KEY, REDIS_KEY)
    _stamp_meta(r, interval_sec)
    return True

def force_rotate(r, interval_sec: int = DEFAULT_ROTATE_SEC):
    """Manual/forced rotation regardless of schedule."""
    r.rpoplpush(REDIS_KEY, REDIS_KEY)
    _stamp_meta(r, interval_sec)

# ── Read current window ───────────────────────────────────────────────────────

def get_active_window(r, interval_sec: int = DEFAULT_ROTATE_SEC) -> Optional[tuple[str, int]]:
    """
    Returns (label, bits) for current head after rotate_if_due.
    Returns None if list is empty or corrupt.
    """
    rotate_if_due(r, interval_sec)
    raw = r.lindex(REDIS_KEY, 0)
    if raw is None:
        return None
    try:
        return decode_window(raw)
    except ValueError:
        # Corrupt head — skip via emergency rotate
        force_rotate(r, interval_sec)
        raw2 = r.lindex(REDIS_KEY, 0)
        if raw2 is None:
            return None
        try:
            return decode_window(raw2)
        except ValueError:
            return None

# ── Gate check ────────────────────────────────────────────────────────────────

def gate_check(r, client_token: int, interval_sec: int = DEFAULT_ROTATE_SEC) -> dict:
    """
    Returns gate decision dict:
      {allowed, reason, window_label, window_bits}

    allowed=True  → (current_window_bits AND client_token) != 0 AND not poisoned
    allowed=False → caller should DROP the request
    """
    window = get_active_window(r, interval_sec)

    if window is None:
        return {"allowed": True, "reason": "no_windows_fail_open",
                "window_label": None, "window_bits": None}

    label, bits = window

    if bits & POISON_BIT:
        return {"allowed": False, "reason": "window_poisoned",
                "window_label": label, "window_bits": bits}

    allowed = bool(bits & client_token)
    return {
        "allowed":      allowed,
        "reason":       "gate_open" if allowed else "bitmask_gated",
        "window_label": label,
        "window_bits":  bits,
    }

# ── Poison controls ───────────────────────────────────────────────────────────

def poison_window(r, index: int = 0):
    """Set bit 15 on window at list index. Emergency lockdown."""
    raw = r.lindex(REDIS_KEY, index)
    if raw is None:
        raise IndexError(f"No window at index {index}")
    label, bits = decode_window(raw)
    r.lset(REDIS_KEY, index, encode_window(label, bits | POISON_BIT))

def unpoison_window(r, index: int = 0):
    """Clear bit 15 on window at list index."""
    raw = r.lindex(REDIS_KEY, index)
    if raw is None:
        raise IndexError(f"No window at index {index}")
    label, bits = decode_window(raw)
    r.lset(REDIS_KEY, index, encode_window(label, bits & ~POISON_BIT))

def get_all_windows(r) -> list[dict]:
    """Return all windows in rotation order."""
    raws = r.lrange(REDIS_KEY, 0, -1)
    result = []
    for i, raw in enumerate(raws):
        try:
            label, bits = decode_window(raw)
            result.append({"index": i, "label": label, "bits": bits,
                           "bits_str": f"{bits & 0xFFFF:016b}",
                           "poisoned": bool(bits & POISON_BIT)})
        except ValueError:
            result.append({"index": i, "error": "corrupt", "raw": str(raw)})
    return result
