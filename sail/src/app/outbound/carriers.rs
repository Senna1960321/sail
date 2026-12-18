//! Per-instance registry of live outbound multiplexed carrier pools
//! (AnyTLS, Sail/1) for host inspection (`Instance::outbound_carriers`).

use std::sync::{Mutex, Weak};
use std::time::Duration;

/// Point-in-time information about one live outbound multiplexed carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutboundCarrierInfo {
    pub outbound: String,
    pub protocol: &'static str,
    pub age: Duration,
    pub streams: usize,
    /// How long the carrier has had zero active streams (`None` while busy).
    pub idle_for: Option<Duration>,
    pub last_recv_ago: Duration,
    pub srtt: Option<Duration>,
    pub min_rtt: Option<Duration>,
    pub ping_unanswered_for: Option<Duration>,
    pub queued_send_bytes: usize,
    pub blocked_writers: usize,
    pub received_total: u64,
}

/// An outbound pool that can report its live multiplexed carriers.
pub(crate) trait OutboundCarrierSource: Send + Sync + 'static {
    fn snapshot_carriers(&self, out: &mut Vec<OutboundCarrierInfo>);
}

/// Per-instance registry of outbound carrier pools.
#[derive(Default)]
pub struct OutboundCarriers {
    sources: Mutex<Vec<(String, Weak<dyn OutboundCarrierSource>)>>,
}

impl std::fmt::Debug for OutboundCarriers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OutboundCarriers")
    }
}

impl OutboundCarriers {
    #[allow(dead_code)] // Called by outbound-anytls and outbound-sail.
    pub(crate) fn register(&self, tag: String, source: Weak<dyn OutboundCarrierSource>) {
        let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        sources.retain(|(_, weak)| weak.strong_count() > 0);
        sources.push((tag, source));
    }

    /// Lists live outbound carriers across all pools, or for `outbound_tag`
    /// alone when given.
    pub fn list(&self, outbound_tag: Option<&str>) -> Vec<OutboundCarrierInfo> {
        let live: Vec<_> = {
            let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
            let mut live = Vec::new();
            sources.retain(|(tag, weak)| match weak.upgrade() {
                Some(source) => {
                    if outbound_tag.is_none_or(|want| want == tag) {
                        live.push(source);
                    }
                    true
                }
                None => false,
            });
            live
        };
        let mut out = Vec::new();
        for source in live {
            source.snapshot_carriers(&mut out);
        }
        out
    }
}
