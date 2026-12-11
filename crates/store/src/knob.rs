//! Runtime switches for A/B timing of one change at a time (env STORE_KNOBS, comma list).

use std::sync::OnceLock;

pub fn on(name: &str) -> bool {
    static K: OnceLock<Vec<String>> = OnceLock::new();
    K.get_or_init(|| std::env::var("STORE_KNOBS").unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .iter()
        .any(|k| k == name)
}

/// Profiling counters (knob "prof"): 1 deep tries ns, 2 shallow tries ns, 3 account trie ns,
/// 4 epoch end ns, 5 deep tries, 6 shallow tries, 7 shallow trie slots rehashed.
pub static PROF: [std::sync::atomic::AtomicU64; 8] = [const { std::sync::atomic::AtomicU64::new(0) }; 8];

pub fn add(i: usize, v: u64) {
    PROF[i].fetch_add(v, std::sync::atomic::Ordering::Relaxed);
}
