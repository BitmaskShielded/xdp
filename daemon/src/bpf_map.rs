use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, Default)]
#[repr(C, packed)]
pub struct BitmaskState {
    pub bits:         u16,
    pub dna_slot:     u8,
    pub dna_grace:    u8,
    pub rotate_count: u32,
    pub updated_ns:   u64,
}

impl BitmaskState {
    pub fn new(bits: u16, dna_slot: u32, dna_grace: Option<u32>, rotate_count: u64) -> Self {
        Self {
            bits,
            dna_slot:     (dna_slot & 0xFF) as u8,
            dna_grace:    dna_grace.map(|g| (g & 0xFF) as u8).unwrap_or(0xFF),
            rotate_count: (rotate_count & 0xFFFF_FFFF) as u32,
            updated_ns:   SystemTime::now().duration_since(UNIX_EPOCH)
                          .unwrap_or_default().as_nanos() as u64,
        }
    }

    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..2].copy_from_slice(&self.bits.to_le_bytes());
        b[2] = self.dna_slot;
        b[3] = self.dna_grace;
        b[4..8].copy_from_slice(&self.rotate_count.to_le_bytes());
        b[8..16].copy_from_slice(&self.updated_ns.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; 16]) -> Self {
        Self {
            bits:         u16::from_le_bytes([b[0], b[1]]),
            dna_slot:     b[2],
            dna_grace:    b[3],
            rotate_count: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            updated_ns:   u64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]),
        }
    }
}

pub fn push_state(state: &BitmaskState, dry_run: bool) -> Result<(), String> {
    if dry_run {
        tracing::debug!("[DRY-RUN] bits={:016b} dna_slot={} grace={}",
            state.bits, state.dna_slot, state.dna_grace);
        return Ok(());
    }
    let map_path = "/sys/fs/bpf/bitmaskshield/bitmask_state";
    if !std::path::Path::new(map_path).exists() {
        return Err(format!("BPF map not pinned at {} — load XDP program first", map_path));
    }
    Ok(())
}
