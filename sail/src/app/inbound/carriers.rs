//! Per-instance registry of live inbound multiplexed carriers (AnyTLS, Sail/1)
//! for host inspection (`Instance::carriers`) and gentle idle rotation
//! (`Instance::retire_idle_carriers`).

use std::net::SocketAddr;
use std::time::Duration;

#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
use std::collections::HashMap;
#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
use std::sync::atomic::Ordering;
#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
use std::sync::{Arc, Mutex, Weak};

#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
use portable_atomic::AtomicU64;

#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
use crate::transport::muxcore::{CloseIfIdle, SessionRef};

/// Point-in-time information about one live inbound multiplexed carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CarrierInfo {
    /// Instance-unique, monotonically increasing carrier id.
    pub id: u64,
    pub inbound: String,
    pub protocol: &'static str,
    pub user: Option<String>,
    pub source: SocketAddr,
    pub age: Duration,
    pub streams: usize,
    /// How long the carrier has had zero active streams (`None` while busy).
    pub idle_for: Option<Duration>,
    pub queued_send_bytes: usize,
}

/// Selection criteria for `Instance::retire_idle_carriers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetireIdle {
    /// Only carriers at least this old are eligible.
    pub min_age: Duration,
    /// Only carriers idle for at least this long are eligible.
    pub min_idle: Duration,
    /// Maximum number of carriers to retire in this call (oldest first).
    pub max: usize,
}

impl RetireIdle {
    pub fn new(min_age: Duration, min_idle: Duration, max: usize) -> Self {
        Self {
            min_age,
            min_idle,
            max,
        }
    }
}

impl Default for RetireIdle {
    fn default() -> Self {
        Self {
            min_age: Duration::ZERO,
            min_idle: Duration::ZERO,
            max: usize::MAX,
        }
    }
}

/// Result of one `Instance::retire_idle_carriers` pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetireReport {
    /// Carriers retired in this call.
    pub retired: usize,
    /// Total idle candidates matching `min_age` and `min_idle`.
    pub candidates: usize,
    /// Selected candidates that became busy before atomic retirement and were
    /// left untouched.
    pub skipped_busy: usize,
}

#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
struct Entry {
    id: u64,
    inbound: String,
    protocol: &'static str,
    user: Option<String>,
    source: SocketAddr,
    session: SessionRef,
}

/// Per-instance registry of inbound muxcore carriers.
#[derive(Default)]
pub struct InboundCarriers {
    #[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
    next_id: AtomicU64,
    #[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
    entries: Mutex<HashMap<u64, Entry>>,
}

impl std::fmt::Debug for InboundCarriers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboundCarriers")
    }
}

/// Automatically unregisters a carrier when dropped.
#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
pub(crate) struct CarrierGuard {
    id: u64,
    registry: Weak<InboundCarriers>,
}

#[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
impl Drop for CarrierGuard {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.id);
        }
    }
}

impl InboundCarriers {
    #[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
    pub(crate) fn register(
        self: &Arc<Self>,
        inbound: &str,
        protocol: &'static str,
        user: Option<&str>,
        source: SocketAddr,
        session: SessionRef,
    ) -> CarrierGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let entry = Entry {
            id,
            inbound: inbound.to_owned(),
            protocol,
            user: user.map(str::to_owned),
            source,
            session,
        };
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, entry);
        CarrierGuard {
            id,
            registry: Arc::downgrade(self),
        }
    }

    /// Lists live carriers belonging to `inbound_tag`.
    pub fn list(&self, inbound_tag: &str) -> Vec<CarrierInfo> {
        #[cfg(not(any(feature = "inbound-anytls", feature = "inbound-sail")))]
        {
            let _ = inbound_tag;
            Vec::new()
        }
        #[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
        {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let mut dead = Vec::new();
            let mut result = Vec::new();
            for (&id, entry) in entries.iter() {
                let Some(snap) = entry.session.snapshot() else {
                    dead.push(id);
                    continue;
                };
                if entry.inbound != inbound_tag {
                    continue;
                }
                result.push(CarrierInfo {
                    id: entry.id,
                    inbound: entry.inbound.clone(),
                    protocol: entry.protocol,
                    user: entry.user.clone(),
                    source: entry.source,
                    age: snap.age,
                    streams: snap.streams,
                    idle_for: snap.idle_for,
                    queued_send_bytes: snap.queued_send_bytes,
                });
            }
            for id in dead {
                entries.remove(&id);
            }
            result.sort_by_key(|c| c.id);
            result
        }
    }

    /// Gently retires up to `opts.max` idle carriers of `inbound_tag` that
    /// satisfy `min_age` and `min_idle`, oldest first.
    pub fn retire_idle(&self, inbound_tag: &str, opts: RetireIdle) -> RetireReport {
        #[cfg(not(any(feature = "inbound-anytls", feature = "inbound-sail")))]
        {
            let _ = (inbound_tag, opts);
            RetireReport::default()
        }
        #[cfg(any(feature = "inbound-anytls", feature = "inbound-sail"))]
        {
            let mut eligible = Vec::new();
            {
                let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                let mut dead = Vec::new();
                for (&id, entry) in entries.iter() {
                    let Some(snap) = entry.session.snapshot() else {
                        dead.push(id);
                        continue;
                    };
                    if entry.inbound != inbound_tag {
                        continue;
                    }
                    if snap.streams == 0
                        && snap.age >= opts.min_age
                        && snap.idle_for.is_some_and(|idle| idle >= opts.min_idle)
                    {
                        eligible.push((snap.created_at, entry.id, entry.session.clone()));
                    }
                }
                for id in dead {
                    entries.remove(&id);
                }
            }
            let candidates = eligible.len();
            eligible.sort_by_key(|(created_at, id, _)| (*created_at, *id));
            let mut retired = 0;
            let mut skipped_busy = 0;
            for (_, _, session) in eligible.into_iter().take(opts.max) {
                match session.close_if_idle() {
                    CloseIfIdle::Retired => retired += 1,
                    CloseIfIdle::Busy => skipped_busy += 1,
                    CloseIfIdle::Gone => {}
                }
            }
            RetireReport {
                retired,
                candidates,
                skipped_busy,
            }
        }
    }
}
