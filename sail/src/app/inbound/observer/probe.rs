//! Samples of an inbound TCP connection's `TCP_INFO` for the host, taken
//! from its own reads and writes: no timer and no task of its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::TcpStream;

use super::{InboundTcpSample, ObserverRef, SampleKind};
use crate::net::tcp_info::{self, TcpInfo};

/// How many bytes the connection moves between looks at the clock: few
/// enough that a sample is not late, many enough that a read or write
/// costs no more than an addition.
const LOOK_EVERY: u64 = 64 << 10;

/// The counters at the connection's previous sample.
#[derive(Default)]
struct Counters {
    bytes_acked: u64,
    bytes_received: u64,
    segs_out: u32,
    total_retrans: u32,
    busy_time: u64,
    rwnd_limited: u64,
    sndbuf_limited: u64,
}

pub(crate) struct TcpProbe {
    observer: ObserverRef,
    conn_id: u64,
    tag: Arc<str>,
    source: SocketAddr,
    local_addr: SocketAddr,
    /// What its reads and writes moved.
    moved: u64,
    /// When `moved` reaches it, the clock is looked at.
    look_at: u64,
    sampled_at: Instant,
    last: Counters,
}

impl TcpProbe {
    pub(super) fn new(
        observer: ObserverRef,
        conn_id: u64,
        tag: Arc<str>,
        source: SocketAddr,
        local_addr: SocketAddr,
        accepted_at: Instant,
    ) -> Self {
        Self {
            observer,
            conn_id,
            tag,
            source,
            local_addr,
            moved: 0,
            look_at: LOOK_EVERY,
            sampled_at: accepted_at,
            last: Counters::default(),
        }
    }

    /// A read or write on `stream` moved `n` bytes.
    pub(crate) fn moved(&mut self, stream: &TcpStream, n: usize) {
        self.moved += n as u64;
        if self.moved < self.look_at {
            return;
        }
        self.look_at = self.moved + LOOK_EVERY;
        let policy = *self.observer.policy();
        let now = Instant::now();
        if now.duration_since(self.sampled_at) >= policy.min_interval {
            self.sample(stream, now, SampleKind::Periodic, policy.min_bytes);
        }
    }

    /// `stream` is closing, its descriptor still open.
    pub(crate) fn closing(&mut self, stream: &TcpStream) {
        let min_bytes = self.observer.policy().close_min_bytes;
        self.sample(stream, Instant::now(), SampleKind::Close, min_bytes);
    }

    fn sample(&mut self, stream: &TcpStream, now: Instant, kind: SampleKind, min_bytes: u64) {
        let Some(info) = tcp_info::read(stream) else {
            return;
        };
        let (sample, counters) = self.delta(&info, now, kind);
        if sample.bytes_acked_delta + sample.bytes_received_delta < min_bytes {
            return;
        }
        self.observer.sample(&sample);
        self.last = counters;
        self.sampled_at = now;
    }

    /// The sample `info` makes at `now`, and the counters it is taken at.
    fn delta(
        &self,
        info: &TcpInfo,
        now: Instant,
        kind: SampleKind,
    ) -> (InboundTcpSample<'_>, Counters) {
        let last = &self.last;
        let counters = Counters {
            bytes_acked: info.bytes_acked.unwrap_or(0),
            bytes_received: info.bytes_received.unwrap_or(0),
            segs_out: info.segs_out.unwrap_or(0),
            total_retrans: info.total_retrans,
            busy_time: info.busy_time.unwrap_or(0),
            rwnd_limited: info.rwnd_limited.unwrap_or(0),
            sndbuf_limited: info.sndbuf_limited.unwrap_or(0),
        };
        let sample = InboundTcpSample {
            conn_id: self.conn_id,
            inbound_tag: &self.tag,
            source: self.source,
            local_addr: self.local_addr,
            kind,
            interval: now.duration_since(self.sampled_at),
            rtt_us: info.rtt,
            rttvar_us: info.rttvar,
            min_rtt_us: info.min_rtt,
            snd_cwnd: info.snd_cwnd,
            unacked: info.unacked,
            notsent_bytes: info.notsent_bytes,
            // The 32-bit counters wrap on a long connection.
            segs_out_delta: counters.segs_out.wrapping_sub(last.segs_out),
            total_retrans_delta: counters.total_retrans.wrapping_sub(last.total_retrans),
            bytes_acked_delta: counters.bytes_acked.saturating_sub(last.bytes_acked),
            bytes_received_delta: counters.bytes_received.saturating_sub(last.bytes_received),
            delivery_rate_bytes_per_sec: info.delivery_rate,
            delivery_rate_app_limited: info.delivery_rate_app_limited,
            busy_us_delta: info.busy_time.map(|t| t.saturating_sub(last.busy_time)),
            rwnd_limited_us_delta: info
                .rwnd_limited
                .map(|t| t.saturating_sub(last.rwnd_limited)),
            sndbuf_limited_us_delta: info
                .sndbuf_limited
                .map(|t| t.saturating_sub(last.sndbuf_limited)),
        };
        (sample, counters)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{InboundTcpObserver, SamplePolicy};
    use super::*;
    use portable_atomic::AtomicU64;
    use std::sync::Mutex;
    use std::time::Duration;

    struct Samples {
        policy: SamplePolicy,
        taken: Mutex<Vec<(u64, SampleKind, u64, u64)>>,
    }

    impl InboundTcpObserver for Samples {
        fn sample_policy(&self) -> SamplePolicy {
            self.policy
        }

        fn on_tcp_sample(&self, s: &InboundTcpSample<'_>) {
            assert_eq!(s.inbound_tag, "in");
            self.taken.lock().unwrap().push((
                s.conn_id,
                s.kind,
                s.bytes_acked_delta,
                s.bytes_received_delta,
            ));
        }
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        (accepted, client)
    }

    fn probe(samples: &Arc<Samples>, stream: &TcpStream) -> TcpProbe {
        let observer = ObserverRef::new(samples.clone(), Arc::new(AtomicU64::new(3)));
        TcpProbe::new(
            observer,
            3,
            "in".into(),
            stream.peer_addr().unwrap(),
            stream.local_addr().unwrap(),
            Instant::now(),
        )
    }

    /// Writes `n` bytes on `from` and reads them on `to`, telling `probe`
    /// of what `from` wrote.
    async fn transfer(probe: &mut TcpProbe, from: &TcpStream, to: &mut TcpStream, n: usize) {
        use tokio::io::AsyncReadExt;
        let chunk = vec![0u8; 16 << 10];
        let mut sent = 0;
        let mut buf = vec![0u8; 64 << 10];
        while sent < n {
            from.writable().await.unwrap();
            if let Ok(w) = from.try_write(&chunk) {
                sent += w;
                probe.moved(from, w);
            }
            while let Ok(Ok(r)) =
                tokio::time::timeout(Duration::from_millis(1), to.read(&mut buf)).await
            {
                if r == 0 {
                    break;
                }
            }
        }
        // Until the peer has acknowledged it all.
        let mut drained = vec![0u8; 64 << 10];
        while tcp_info::read(from).unwrap().unacked != 0 {
            let _ = tokio::time::timeout(Duration::from_millis(5), to.read(&mut drained)).await;
        }
    }

    #[tokio::test]
    async fn a_busy_connection_is_sampled_then_sampled_as_it_closes() {
        let policy = SamplePolicy {
            min_interval: Duration::ZERO,
            min_bytes: 256 << 10,
            close_min_bytes: 1,
        };
        let samples = Arc::new(Samples {
            policy,
            taken: Mutex::new(Vec::new()),
        });
        let (accepted, mut client) = pair().await;
        let mut probe = probe(&samples, &accepted);
        transfer(&mut probe, &accepted, &mut client, 1 << 20).await;
        let periodic = samples.taken.lock().unwrap().len();
        assert!(periodic >= 1, "{:?}", samples.taken.lock().unwrap());
        // What is sent since is told on close.
        transfer(&mut probe, &accepted, &mut client, 32 << 10).await;
        probe.closing(&accepted);
        let taken = samples.taken.lock().unwrap();
        let (last, rest) = taken.split_last().unwrap();
        assert!(rest.iter().all(|&(id, kind, acked, _)| id == 3
            && kind == SampleKind::Periodic
            && acked >= 256 << 10));
        assert_eq!(last.1, SampleKind::Close);
        assert!(last.2 >= 32 << 10, "{:?}", last);
        let total: u64 = taken.iter().map(|t| t.2).sum();
        assert!(total >= (1 << 20) + (32 << 10), "{} bytes acked", total);
    }

    #[tokio::test]
    async fn too_few_bytes_or_too_soon_take_no_sample() {
        let policy = SamplePolicy {
            min_interval: Duration::from_secs(3600),
            ..SamplePolicy::default()
        };
        let samples = Arc::new(Samples {
            policy,
            taken: Mutex::new(Vec::new()),
        });
        let (accepted, mut client) = pair().await;
        let mut p = probe(&samples, &accepted);
        transfer(&mut p, &accepted, &mut client, 1 << 20).await;
        assert!(samples.taken.lock().unwrap().is_empty(), "too soon");
        // More than the close's least since the accept: one sample.
        p.closing(&accepted);
        assert_eq!(samples.taken.lock().unwrap().len(), 1);

        let (accepted, _client) = pair().await;
        let mut p = probe(&samples, &accepted);
        p.closing(&accepted);
        assert_eq!(samples.taken.lock().unwrap().len(), 1, "too few bytes");
    }
}
