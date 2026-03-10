use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct DnaSlot {
    pub index:      u32,
    pub key:        [u8; 32],
    pub created_at: Instant,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct MasterSecret(Vec<u8>);

pub struct DnaChain {
    chain:            Vec<DnaSlot>,
    secret:           MasterSecret,
    rotate_after:     Instant,
    pub interval:     Duration,
    pub rotate_count: u64,
}

impl DnaChain {
    pub fn new(secret: impl Into<Vec<u8>>, interval: Duration) -> Self {
        let bytes = secret.into();
        let key0  = Self::derive_slot0(&bytes);
        Self {
            chain:        vec![DnaSlot { index: 0, key: key0, created_at: Instant::now() }],
            secret:       MasterSecret(bytes),
            rotate_after: Instant::now() + interval,
            interval,
            rotate_count: 0,
        }
    }

    fn derive_slot0(secret: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC any key length");
        mac.update(b"slot:0");
        mac.finalize().into_bytes().into()
    }

    pub fn derive_next(prev_key: &[u8; 32], slot_index: u32) -> [u8; 32] {
        let raw = format!("{}|{}", hex::encode(prev_key), slot_index);
        Sha256::digest(raw.as_bytes()).into()
    }

    pub fn rotate(&mut self) {
        let next_idx = self.chain[0].index + 1;
        let next_key = Self::derive_next(&self.chain[0].key, next_idx);
        self.chain.insert(0, DnaSlot { index: next_idx, key: next_key, created_at: Instant::now() });
        if self.chain.len() > crate::MAX_CHAIN_LEN { self.chain.pop(); }
        self.rotate_after  = Instant::now() + self.interval;
        self.rotate_count += 1;
    }

    pub fn rotate_if_due(&mut self) -> bool {
        if Instant::now() >= self.rotate_after { self.rotate(); true } else { false }
    }

    pub fn current_slot(&self)  -> u32           { self.chain[0].index }
    pub fn current_key(&self)   -> &[u8; 32]     { &self.chain[0].key }
    pub fn grace_slot(&self)    -> Option<u32>    { self.chain.get(1).map(|s| s.index) }
    pub fn chain_len(&self)     -> usize          { self.chain.len() }
    pub fn due_in(&self)        -> Duration       { self.rotate_after.saturating_duration_since(Instant::now()) }

    pub fn is_valid_slot(&self, slot: u32) -> bool {
        slot == self.current_slot() || self.grace_slot() == Some(slot)
    }

    pub fn key_for_slot(&self, slot: u32) -> Option<&[u8; 32]> {
        self.chain.iter().find(|s| s.index == slot).map(|s| &s.key)
    }

    pub fn session_id(ip: &str, op: u8, hop: u8, dna_slot: u32, secret: &str) -> String {
        let raw = format!("{}|{}|{}|{}|{}", ip, op, hop, dna_slot, secret);
        hex::encode(&Sha256::digest(raw.as_bytes())[..16])
    }
}
