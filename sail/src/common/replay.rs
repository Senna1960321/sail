//! Sharded bounded LRU replay cache for fixed-size 32-byte tokens (REALITY
//! session IDs, ShadowTLS client randoms, and legacy Shadowsocks TCP salts).
//!
//! Entries are partitioned across 64 independent shards to avoid lock
//! contention under high concurrency. Each shard evicts its least-recently-used
//! entry once full rather than failing closed, bounding memory while ensuring
//! traffic spikes cannot deny service to new connections.

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use lru::LruCache;
use parking_lot::Mutex;

const SHARDS: usize = 64;
const SHARD_CAPACITY: usize = 2048;

/// Total capacity across all shards (`64 * 2,048 = 131,072` entries).
pub const TOTAL_CAPACITY: usize = SHARDS * SHARD_CAPACITY;

type Shard = Mutex<LruCache<[u8; 32], Instant>>;

pub struct ReplayCache {
    shards: Box<[Shard; SHARDS]>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        let cap = NonZeroUsize::new(SHARD_CAPACITY).expect("non-zero shard capacity");
        let shards: Vec<Shard> = (0..SHARDS)
            .map(|_| Mutex::new(LruCache::new(cap)))
            .collect();
        let shards: Box<[Shard; SHARDS]> = shards
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact shard count"));
        Self { shards }
    }

    /// Checks whether `key` is already present (and unexpired under `ttl`) and
    /// records it at `Instant::now()` if fresh.
    ///
    /// Returns `true` if `key` was fresh and has been recorded, or `false` if
    /// `key` was seen recently (a replay).
    pub fn check_and_insert(&self, key: [u8; 32], ttl: Option<Duration>) -> bool {
        self.check_and_insert_at(key, Instant::now(), ttl)
    }

    pub fn check_and_insert_at(&self, key: [u8; 32], now: Instant, ttl: Option<Duration>) -> bool {
        let mut shard = self.shards[shard_index(&key)].lock();
        if let Some(&seen_at) = shard.peek(&key) {
            let expired = ttl.is_some_and(|ttl| now.saturating_duration_since(seen_at) > ttl);
            if !expired {
                return false;
            }
        }
        shard.put(key, now);
        true
    }
}

/// Mixes all 32 bytes so tokens with fixed prefixes (e.g. Outline salt
/// prefixes or zero-padded 16-byte salts) still spread uniformly across all
/// 64 shards.
fn shard_index(key: &[u8; 32]) -> usize {
    let mut h = 0u64;
    for chunk in key.as_chunks::<8>().0 {
        let word = u64::from_le_bytes(*chunk);
        h = h.wrapping_mul(0x517cc1b727220a95) ^ word;
    }
    ((h ^ (h >> 32)) as usize) & (SHARDS - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_replay_and_honors_optional_ttl() {
        let cache = ReplayCache::new();
        let t0 = Instant::now();
        let key = [0x42; 32];

        assert!(cache.check_and_insert_at(key, t0, None));
        assert!(!cache.check_and_insert_at(key, t0 + Duration::from_secs(300), None));

        let ttl = Some(Duration::from_secs(60));
        let timed = [0x99; 32];
        assert!(cache.check_and_insert_at(timed, t0, ttl));
        assert!(!cache.check_and_insert_at(timed, t0 + Duration::from_secs(60), ttl));
        assert!(cache.check_and_insert_at(timed, t0 + Duration::from_secs(61), ttl));
        assert!(!cache.check_and_insert_at(timed, t0 + Duration::from_secs(90), ttl));
    }

    #[test]
    fn evicts_oldest_without_failing_closed_and_spreads_prefixed_keys() {
        let cache = ReplayCache::new();
        let mut shards_used = [false; SHARDS];
        for i in 0..(SHARD_CAPACITY * 4) as u64 {
            let mut key = [0u8; 32];
            // Fixed 16-byte prefix + 8-byte counter + 8 zero bytes.
            key[..16].copy_from_slice(b"PRI * HTTP/2.0\r\n");
            key[16..24].copy_from_slice(&i.to_le_bytes());
            shards_used[shard_index(&key)] = true;
            assert!(cache.check_and_insert(key, None));
        }
        assert!(
            shards_used.iter().filter(|&&used| used).count() == SHARDS,
            "prefixed keys did not distribute across all 64 shards"
        );

        // Overflow a single shard past SHARD_CAPACITY and verify fresh keys
        // continue to succeed while the oldest key in that shard is evicted.
        let target_shard = 0;
        let mut in_shard = Vec::with_capacity(SHARD_CAPACITY + 1);
        let mut candidate = 0u64;
        while in_shard.len() <= SHARD_CAPACITY {
            let mut key = [0xAB; 32];
            key[..8].copy_from_slice(&candidate.to_le_bytes());
            candidate += 1;
            if shard_index(&key) == target_shard {
                in_shard.push(key);
            }
        }
        for &k in &in_shard {
            assert!(cache.check_and_insert(k, None));
        }
        // Most recent key is still rejected as a replay.
        assert!(!cache.check_and_insert(*in_shard.last().unwrap(), None));
        // Oldest key was evicted by the (SHARD_CAPACITY + 1)-th insertion.
        assert!(cache.check_and_insert(in_shard[0], None));
    }
}
