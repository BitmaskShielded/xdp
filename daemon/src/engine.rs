use crate::POISON_BIT;
use std::collections::VecDeque;

#[derive(Debug, Clone)]
pub struct BitmaskWindow {
    pub label: String,
    pub bits:  u16,
}
impl BitmaskWindow {
    pub fn is_poisoned(&self) -> bool { self.bits & POISON_BIT != 0 }
    pub fn bits_str(&self)    -> String { format!("{:016b}", self.bits) }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GateDecision { Allow, Drop(DropReason) }

#[derive(Debug, Clone, PartialEq)]
pub enum DropReason { WindowPoisoned, BitmaskGated, NoWindows }

pub fn default_windows() -> Vec<BitmaskWindow> {
    vec![
        BitmaskWindow { label: "window_alpha".into(), bits: 0b0000_0011_0000_0011 },
        BitmaskWindow { label: "window_beta".into(),  bits: 0b0000_1100_0000_1100 },
        BitmaskWindow { label: "window_gamma".into(), bits: 0b0011_0000_0011_0000 },
        BitmaskWindow { label: "window_delta".into(), bits: 0b0000_0000_1111_0000 },
    ]
}

pub struct BitmaskEngine {
    windows:          VecDeque<BitmaskWindow>,
    pub rotate_count: u64,
}

impl BitmaskEngine {
    pub fn new(windows: Vec<BitmaskWindow>) -> Self {
        Self { windows: VecDeque::from(windows), rotate_count: 0 }
    }
    pub fn with_defaults() -> Self { Self::new(default_windows()) }

    pub fn rotate(&mut self) {
        if self.windows.len() <= 1 { return; }
        if let Some(tail) = self.windows.pop_back() {
            self.windows.push_front(tail);
            self.rotate_count += 1;
        }
    }

    pub fn check(&self, token: u16) -> (GateDecision, Option<&BitmaskWindow>) {
        match self.windows.front() {
            None    => (GateDecision::Allow, None),
            Some(w) => {
                if w.is_poisoned() { return (GateDecision::Drop(DropReason::WindowPoisoned), Some(w)); }
                if w.bits & token != 0 { (GateDecision::Allow, Some(w)) }
                else { (GateDecision::Drop(DropReason::BitmaskGated), Some(w)) }
            }
        }
    }

    pub fn poison(&mut self, idx: usize) -> bool {
        self.windows.get_mut(idx).map(|w| { w.bits |= POISON_BIT; }).is_some()
    }
    pub fn unpoison(&mut self, idx: usize) -> bool {
        self.windows.get_mut(idx).map(|w| { w.bits &= !POISON_BIT; }).is_some()
    }
    pub fn current(&self)  -> Option<&BitmaskWindow> { self.windows.front() }
    pub fn len(&self)      -> usize { self.windows.len() }
    pub fn windows(&self)  -> impl Iterator<Item = &BitmaskWindow> { self.windows.iter() }
    pub fn seed(&mut self, windows: Vec<BitmaskWindow>) {
        self.windows = VecDeque::from(windows);
        self.rotate_count = 0;
    }
}
