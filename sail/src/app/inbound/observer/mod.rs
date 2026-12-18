//! What a host is told of the TCP connections sail's inbounds accept
//! (`embed::Options::inbound_tcp_observer`): how each handshake ended, and
//! samples of the kernel's view of the connection (`TCP_INFO`) while it
//! carries data.

use std::io;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use portable_atomic::AtomicU64;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod probe;

/// How an inbound TCP connection's handshake ended.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeOutcome {
    /// It authenticated: the connection is carried.
    Ok,
    /// It did not finish within `inbound.handshake_timeout`.
    Timeout,
    /// Its credential is no user's, or the protocol refused it.
    AuthFailed,
    /// It failed to authenticate and was relayed to the inbound's fallback
    /// (or REALITY's or ShadowTLS's handshake server).
    FallbackRelayed,
    /// Its credential is a user's that `user_limits` shuts out (over its
    /// quota, expired, taken out of the inbound), whether or not it was
    /// then relayed to a fallback.
    UserShutOut,
    /// Closed in its handshake under memory pressure
    /// (`inbound.memory_reserve`).
    Evicted,
    /// Closed in its handshake because its inbound was removed or the
    /// instance stopped.
    Closed,
    /// The connection failed otherwise, of this kind.
    IoError(io::ErrorKind),
}

/// One inbound TCP connection's handshake ending.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct InboundHandshakeEvent<'a> {
    /// The connection's number, unique in the instance and increasing;
    /// its samples carry the same.
    pub conn_id: u64,
    pub inbound_tag: &'a str,
    pub source: SocketAddr,
    pub local_addr: SocketAddr,
    pub outcome: HandshakeOutcome,
    /// From its accept to the outcome.
    pub elapsed: Duration,
    /// The user it authenticated as: only with `Ok`, and only where the
    /// protocol carries one connection a session (not for those that
    /// multiplex, whose sessions each carry their user).
    pub user: Option<&'a str>,
}

/// Why a sample was taken.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleKind {
    /// While the connection carries data, at most every
    /// `SamplePolicy::min_interval`.
    Periodic,
    /// As the connection closes: its last sample.
    Close,
}

/// The kernel's view of an inbound TCP connection (Linux's `TCP_INFO`),
/// with the counters as deltas since the connection's previous sample (or
/// its accept). A field the kernel is too old to report is `None`; the
/// counters a kernel before 4.1 (bytes) or 4.2 (segments) lacks are 0.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct InboundTcpSample<'a> {
    pub conn_id: u64,
    pub inbound_tag: &'a str,
    pub source: SocketAddr,
    pub local_addr: SocketAddr,
    pub kind: SampleKind,
    /// Since the previous sample, or the accept.
    pub interval: Duration,
    /// Smoothed round-trip time and its variation, in microseconds.
    pub rtt_us: u32,
    pub rttvar_us: u32,
    /// The least round-trip time seen (Linux 4.6).
    pub min_rtt_us: Option<u32>,
    /// The congestion window, in segments.
    pub snd_cwnd: u32,
    /// Segments sent and not yet acknowledged.
    pub unacked: u32,
    /// Bytes queued and not yet sent (Linux 4.6).
    pub notsent_bytes: Option<u32>,
    pub segs_out_delta: u32,
    pub total_retrans_delta: u32,
    pub bytes_acked_delta: u64,
    pub bytes_received_delta: u64,
    /// The kernel's latest delivery-rate estimate, in bytes a second, and
    /// whether the sender was application-limited when it was taken
    /// (Linux 4.9).
    pub delivery_rate_bytes_per_sec: Option<u64>,
    pub delivery_rate_app_limited: Option<bool>,
    /// Microseconds spent sending, and of those limited by the peer's
    /// receive window and by the send buffer (Linux 4.10).
    pub busy_us_delta: Option<u64>,
    pub rwnd_limited_us_delta: Option<u64>,
    pub sndbuf_limited_us_delta: Option<u64>,
}

/// When samples are taken. A connection is sampled at most every
/// `min_interval`, and only once both directions together moved
/// `min_bytes` (kernel-acknowledged sent plus received) since its previous
/// sample; it is sampled as it closes when they moved `close_min_bytes`.
/// Change the fields of `SamplePolicy::default()` to set it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplePolicy {
    pub min_interval: Duration,
    pub min_bytes: u64,
    pub close_min_bytes: u64,
}

impl Default for SamplePolicy {
    /// Every 15 s at most, after 256 KiB; on close, after 64 KiB.
    fn default() -> Self {
        Self {
            min_interval: Duration::from_secs(15),
            min_bytes: 256 << 10,
            close_min_bytes: 64 << 10,
        }
    }
}

/// What a host is told of the TCP connections an instance's inbounds
/// accept (docs/embed.md, Inbound TCP observer). Each method is called on
/// the connection's task, synchronously: it must return quickly and never
/// block. Calls for different connections may come in any order and from
/// any thread. A panic in a method is caught and ignored, except in a
/// build with `panic = "abort"`, where nothing can catch it.
pub trait InboundTcpObserver: Send + Sync + 'static {
    /// When samples are taken: read once each time the instance starts.
    fn sample_policy(&self) -> SamplePolicy {
        SamplePolicy::default()
    }

    /// A handshake ended: once for each connection that reached it, those
    /// refused before (admission, the host's source check, too many in
    /// their handshake) not included.
    fn on_handshake(&self, _event: &InboundHandshakeEvent<'_>) {}

    /// A sample of a connection (Linux and Android only): each connection's
    /// `Close` sample, if any, is its last.
    fn on_tcp_sample(&self, _sample: &InboundTcpSample<'_>) {}
}

/// Runs a host's callback, a panic in it caught.
fn guarded(f: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        tracing::warn!("an inbound TCP observer callback panicked");
    }
}

/// A host's observer as one run of its instance holds it.
#[doc(hidden)]
#[derive(Clone)]
pub struct ObserverRef(Arc<Shared>);

struct Shared {
    observer: Arc<dyn InboundTcpObserver>,
    /// Samples are taken only where there is `TCP_INFO`.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    policy: SamplePolicy,
    /// The instance's, across its runs.
    next_id: Arc<AtomicU64>,
}

impl ObserverRef {
    /// `observer` for one run: its policy read now, its connections
    /// numbered from `next_id`.
    pub(crate) fn new(observer: Arc<dyn InboundTcpObserver>, next_id: Arc<AtomicU64>) -> Self {
        let policy =
            catch_unwind(AssertUnwindSafe(|| observer.sample_policy())).unwrap_or_else(|_| {
                tracing::warn!(
                    "an inbound TCP observer's sample_policy panicked: the default is used"
                );
                SamplePolicy::default()
            });
        Self(Arc::new(Shared {
            observer,
            policy,
            next_id,
        }))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn policy(&self) -> &SamplePolicy {
        &self.0.policy
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn sample(&self, sample: &InboundTcpSample<'_>) {
        guarded(|| self.0.observer.on_tcp_sample(sample));
    }

    /// The report of the handshake of a connection accepted at
    /// `accepted_at`.
    pub(crate) fn handshake(
        &self,
        tag: Arc<str>,
        source: SocketAddr,
        local_addr: SocketAddr,
        accepted_at: Instant,
    ) -> Arc<HandshakeReport> {
        Arc::new(HandshakeReport {
            observer: self.clone(),
            conn_id: self.0.next_id.fetch_add(1, Ordering::Relaxed),
            tag,
            source,
            local_addr,
            accepted_at,
            done: AtomicBool::new(false),
        })
    }
}

impl PartialEq for ObserverRef {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ObserverRef {}

impl std::fmt::Debug for ObserverRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboundTcpObserver")
    }
}

/// One connection's handshake, told the host once: by `report`, or as
/// `Closed` when the last holder drops it unreported (its task ended with
/// the inbound or the instance).
pub(crate) struct HandshakeReport {
    observer: ObserverRef,
    conn_id: u64,
    tag: Arc<str>,
    source: SocketAddr,
    local_addr: SocketAddr,
    accepted_at: Instant,
    done: AtomicBool,
}

impl HandshakeReport {
    pub(crate) fn report(&self, outcome: HandshakeOutcome, user: Option<&str>) {
        if self.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let event = InboundHandshakeEvent {
            conn_id: self.conn_id,
            inbound_tag: &self.tag,
            source: self.source,
            local_addr: self.local_addr,
            outcome,
            elapsed: self.accepted_at.elapsed(),
            user: match outcome {
                HandshakeOutcome::Ok => user,
                _ => None,
            },
        };
        guarded(|| self.observer.0.observer.on_handshake(&event));
    }

    /// What samples the connection for the host.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn probe(&self) -> Box<probe::TcpProbe> {
        Box::new(probe::TcpProbe::new(
            self.observer.clone(),
            self.conn_id,
            self.tag.clone(),
            self.source,
            self.local_addr,
            self.accepted_at,
        ))
    }
}

impl Drop for HandshakeReport {
    fn drop(&mut self) {
        self.report(HandshakeOutcome::Closed, None);
    }
}

/// Why a handshake error is not what its kind alone says.
/// Some variants are only constructed when the inbound protocols that emit
/// them are compiled in.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Timeout,
    FallbackRelayed,
    UserShutOut,
}

/// A handshake error's message and its mark, as the inner error of an
/// `io::Error`: it prints as the message alone.
#[derive(Debug)]
struct Marked {
    mark: Mark,
    message: String,
}

impl std::fmt::Display for Marked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Marked {}

fn marked(kind: io::ErrorKind, mark: Mark, message: String) -> io::Error {
    io::Error::new(kind, Marked { mark, message })
}

/// The handshake did not finish within the inbound's deadline.
pub(crate) fn handshake_timed_out() -> io::Error {
    marked(
        io::ErrorKind::TimedOut,
        Mark::Timeout,
        "handshake timed out".into(),
    )
}

/// A connection that failed to authenticate was relayed to `message`'s
/// fallback: refused, as far as the inbound is concerned.
#[allow(dead_code)]
pub(crate) fn relayed(message: String) -> io::Error {
    marked(
        io::ErrorKind::PermissionDenied,
        Mark::FallbackRelayed,
        message,
    )
}

/// `e`, the refusal of a credential whose user `user_limits` shuts out;
/// its kind and message kept.
#[allow(dead_code)]
pub(crate) fn shut_out(e: io::Error) -> io::Error {
    marked(e.kind(), Mark::UserShutOut, e.to_string())
}

/// `e`, marked as `shut_out` says if `user_shut_out`.
#[allow(dead_code)]
pub(crate) fn shut_out_if(user_shut_out: bool, e: io::Error) -> io::Error {
    match user_shut_out {
        true => shut_out(e),
        false => e,
    }
}

/// How the handshake that failed with `e` ended.
pub(crate) fn classify(e: &io::Error) -> HandshakeOutcome {
    if let Some(marked) = e.get_ref().and_then(|inner| inner.downcast_ref::<Marked>()) {
        return match marked.mark {
            Mark::Timeout => HandshakeOutcome::Timeout,
            Mark::FallbackRelayed => HandshakeOutcome::FallbackRelayed,
            Mark::UserShutOut => HandshakeOutcome::UserShutOut,
        };
    }
    match e.kind() {
        io::ErrorKind::PermissionDenied => HandshakeOutcome::AuthFailed,
        kind => HandshakeOutcome::IoError(kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder {
        events: Mutex<Vec<(u64, HandshakeOutcome, Option<String>)>>,
        panics: bool,
    }

    impl InboundTcpObserver for Recorder {
        fn sample_policy(&self) -> SamplePolicy {
            if self.panics {
                panic!("policy");
            }
            SamplePolicy {
                min_bytes: 1,
                ..SamplePolicy::default()
            }
        }

        fn on_handshake(&self, e: &InboundHandshakeEvent<'_>) {
            self.events
                .lock()
                .unwrap()
                .push((e.conn_id, e.outcome, e.user.map(str::to_owned)));
            if self.panics {
                panic!("on_handshake");
            }
        }
    }

    fn report(observer: &ObserverRef) -> Arc<HandshakeReport> {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        observer.handshake("in".into(), addr, addr, Instant::now())
    }

    #[test]
    fn errors_are_classified_by_their_mark_then_their_kind() {
        use io::ErrorKind::*;
        assert_eq!(classify(&handshake_timed_out()), HandshakeOutcome::Timeout);
        assert_eq!(
            classify(&relayed("relayed".into())),
            HandshakeOutcome::FallbackRelayed
        );
        assert_eq!(
            classify(&shut_out(io::Error::new(PermissionDenied, "unknown user"))),
            HandshakeOutcome::UserShutOut
        );
        // Shut out and relayed: the user is what the host is told of.
        assert_eq!(
            classify(&shut_out(relayed("relayed".into()))),
            HandshakeOutcome::UserShutOut
        );
        assert_eq!(
            classify(&io::Error::new(PermissionDenied, "no")),
            HandshakeOutcome::AuthFailed
        );
        // A timeout of something else in the handshake is no deadline.
        assert_eq!(
            classify(&io::Error::from(TimedOut)),
            HandshakeOutcome::IoError(TimedOut)
        );
        assert_eq!(
            classify(&io::Error::new(UnexpectedEof, "eof")),
            HandshakeOutcome::IoError(UnexpectedEof)
        );
    }

    #[test]
    fn a_marked_error_keeps_its_kind_and_message() {
        let e = shut_out(io::Error::new(io::ErrorKind::InvalidData, "unknown user"));
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert_eq!(e.to_string(), "unknown user");
        let e = relayed("why; relayed to the fallback".into());
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(e.to_string(), "why; relayed to the fallback");
    }

    #[test]
    fn a_handshake_is_reported_once_and_closed_when_dropped_unreported() {
        let recorder = Arc::new(Recorder::default());
        let observer = ObserverRef::new(recorder.clone(), Arc::new(AtomicU64::new(7)));
        assert_eq!(observer.0.policy.min_bytes, 1);

        let evicted = report(&observer);
        evicted.report(HandshakeOutcome::Evicted, Some("ignored"));
        evicted.report(HandshakeOutcome::Ok, Some("alice"));
        drop(evicted);

        let ok = report(&observer);
        ok.report(HandshakeOutcome::Ok, Some("alice"));
        drop(ok);

        drop(report(&observer));

        let failed = report(&observer);
        failed.report(HandshakeOutcome::AuthFailed, Some("mallory"));
        drop(failed);

        assert_eq!(
            *recorder.events.lock().unwrap(),
            vec![
                (7, HandshakeOutcome::Evicted, None),
                (8, HandshakeOutcome::Ok, Some("alice".into())),
                (9, HandshakeOutcome::Closed, None),
                (10, HandshakeOutcome::AuthFailed, None),
            ]
        );
    }

    #[test]
    fn a_panicking_observer_is_contained() {
        let recorder = Arc::new(Recorder {
            panics: true,
            ..Default::default()
        });
        let observer = ObserverRef::new(recorder.clone(), Arc::new(AtomicU64::new(0)));
        assert_eq!(observer.0.policy, SamplePolicy::default());
        report(&observer).report(HandshakeOutcome::Ok, None);
        drop(report(&observer));
        assert_eq!(recorder.events.lock().unwrap().len(), 2);
    }
}
