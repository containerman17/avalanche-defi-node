//! Receive stamps: CLOCK_REALTIME (comparable with the buddy's and the
//! proxy's Go `time.Now().UnixNano()` on the same machine) and
//! CLOCK_MONOTONIC (local intervals, immune to NTP steps).

fn get(c: libc::clockid_t) -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(c, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

pub fn wall_ns() -> u64 {
    get(libc::CLOCK_REALTIME)
}

pub fn mono_ns() -> u64 {
    get(libc::CLOCK_MONOTONIC)
}

/// p50 / p99 / max of a sample (sorted in place), as (n, p50, p99, max).
pub fn quantiles(v: &mut [i64]) -> (usize, i64, i64, i64) {
    if v.is_empty() {
        return (0, 0, 0, 0);
    }
    v.sort_unstable();
    let q = |p: f64| v[((p * v.len() as f64) as usize).min(v.len() - 1)];
    (v.len(), q(0.5), q(0.99), v[v.len() - 1])
}
