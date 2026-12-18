//! A session: the streams of one connection, and the task that reads and
//! writes it.
//!
//! One task reads the connection, writes it, and looks for stalled streams
//! (`driver`). The reader hands what it reads to the streams' inboxes and
//! never waits for a stream to take it: with windows it has no need to,
//! and without, it stops reading the connection while an inbox is full,
//! which the stall timer ends in `Tuning::stall_timeout` at most; a
//! connection that, meanwhile, takes nothing written to it for
//! `Tuning::write_stall` ends the session, as neither end then reads it
//! and it may never move again. Each stream's outbound frames wait in a
//! queue of its own and share each write batch across active streams by
//! deficit round-robin (`DRR_QUANTUM`); streams with data already queued
//! wait in FIFO order once a stream holds `STREAM_OUT_SOFT_LIMIT` or the
//! session holds `OUT_SOFT_LIMIT`, while a newly active stream may still
//! place its first frame into the ring up to `OUT_HARD_LIMIT`. Control
//! frames wait in a queue of their own, written first, and a peer that
//! makes it grow past `CONTROL_LIMIT` with frames it never reads loses the
//! session.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use futures::future::{abortable, AbortHandle};
use futures::FutureExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Notify};
use tokio::time::{timeout, Instant};
use tracing::{debug, trace};

use super::stats::{self, Counters};
use super::{
    Alert, Closing, Codec, Event, Flow, Tuning, Unprocessed, UserBudget, Violation, INITIAL_WINDOW,
};
use crate::runtime::transfer_budget::{self, TransferBudget};

/// Stream data queued for the connection: past this, streams with data
/// already queued wait to write.
const OUT_SOFT_LIMIT: usize = 1 << 20;
/// Outbound data one stream queues before yielding to others: half of
/// `OUT_SOFT_LIMIT`, so one heavy stream never fills the session's send
/// buffer alone.
const STREAM_OUT_SOFT_LIMIT: usize = OUT_SOFT_LIMIT / 2;
/// Hard ceiling on outbound stream bytes, giving newly active streams room
/// to place their first frame into the send ring while `OUT_SOFT_LIMIT` is
/// full.
const OUT_HARD_LIMIT: usize = OUT_SOFT_LIMIT * 2;
/// Byte credit granted to each active stream per deficit round-robin turn.
const DRR_QUANTUM: usize = 32 << 10;
/// Control frames queued for the connection: past this, the peer does not
/// read what it asks for, and loses the session.
const CONTROL_LIMIT: usize = 1 << 20;
/// Written to the connection at once, at most. The batch is as large as
/// what is queued, and is given back once nothing is.
const WRITE_BATCH: usize = 64 << 10;
/// Read from the connection at once, at most. A session reads into
/// `READ_SMALL` at first, and twice as much each time a read fills what it
/// had room for, up to this.
const READ_BUFFER: usize = 64 << 10;
/// What a session reads into at first, and once it has had nothing to read
/// for `READ_IDLE_AFTER`: a session that carries little, or is idle, pooled
/// or with streams that send nothing, holds this much of a buffer rather
/// than `READ_BUFFER`.
const READ_SMALL: usize = 4 << 10;
/// How long a session goes without anything to read before its read
/// buffer is small again. A reader that keeps up with its connection waits
/// often and briefly, and would read in small pieces if every wait made it
/// small (a sixth less upload through AnyTLS).
const READ_IDLE_AFTER: Duration = Duration::from_secs(1);
/// Streams one session carries at once.
pub const MAX_STREAMS: usize = 1024;
/// Streams this end opened that the peer has not acknowledged, at most,
/// where it acknowledges them: the accept backlog of the yamux spec, past
/// which hashicorp/yamux resets them, and what its client and rust-yamux
/// wait at.
pub const MAX_UNACKED: usize = 256;
/// The most a peer may grant a stream, beyond which it is taken to be
/// misbehaving.
const MAX_SEND_WINDOW: u32 = 1 << 30;
/// The windows of a session's streams grow, together, by no more than this
/// many times `Tuning::window_max`.
const SESSION_GROWTH: u64 = 4;
/// A stream that has read nothing for this long, and holds nothing
/// unread, gives what its window grew by back to the session once another
/// stream needs it to grow.
const RECLAIM_IDLE: Duration = Duration::from_secs(1);
/// How long a closed session has to write what it has left.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// One stream's state.
struct Slot {
    /// What the stream received and has not read.
    recv: VecDeque<Bytes>,
    /// Bytes in `recv`.
    inbox: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    /// Waiting in `State::write_waiters` on session send-buffer limits, as
    /// distinct from waiting on `send_window == 0`.
    write_blocked: bool,
    /// The peer is done sending.
    remote_fin: bool,
    /// Sent a FIN.
    local_fin: bool,
    /// The peer reset the stream.
    reset: bool,
    /// Reset by this end, for nothing read what it received.
    stalled: bool,
    /// Parked (`Tuning::park_stalled`): what it charged the transfer
    /// budget, its window when nothing had read it for the stall timeout;
    /// zero when not parked.
    parked: u64,
    /// When the stream was parked, for `Tuning::max_park_duration`.
    parked_at: Option<Instant>,
    /// The peer failed to open the stream, and said why.
    refused: Option<String>,
    /// Refused because the peer went away before it processed the stream
    /// (`Event::GoAwayAfter`): what was sent on it may be sent again.
    unprocessed: bool,
    /// Opened by this end, and not yet acknowledged by the peer, nor reset
    /// or refused (`State::unacked`).
    unacked: bool,
    /// Without half-close: the peer still sent data after this end's FIN.
    sent_past_fin: bool,
    /// Since when what is in the inbox has waited unread: when data came
    /// into an empty inbox, or when the stream last read.
    progress: Instant,
    /// With windows: what may still be sent.
    send_window: u32,
    /// With windows: what the peer may still send.
    recv_window: u32,
    /// With windows: what `recv_window` is topped up to as the stream is
    /// read, which grows while it is read fast.
    window: u32,
    /// With windows: read since the last window update.
    consumed: u32,
    /// With windows: since when, and how much, the stream has read while
    /// its window stayed the same.
    epoch_start: Instant,
    epoch_read: u64,
}

impl Slot {
    fn new(flow: Flow) -> Self {
        let window = match flow {
            Flow::Window => INITIAL_WINDOW,
            Flow::Pause => 0,
        };
        let now = Instant::now();
        Slot {
            recv: VecDeque::new(),
            inbox: 0,
            read_waker: None,
            write_waker: None,
            write_blocked: false,
            remote_fin: false,
            local_fin: false,
            reset: false,
            stalled: false,
            parked: 0,
            parked_at: None,
            refused: None,
            unprocessed: false,
            unacked: false,
            sent_past_fin: false,
            progress: now,
            send_window: window,
            recv_window: window,
            window,
            consumed: 0,
            epoch_start: now,
            epoch_read: 0,
        }
    }

    /// Whether what the peer sends is no longer taken: the stream is over
    /// both ways, or failed.
    fn deaf(&self, closing: Closing) -> bool {
        self.stalled
            || self.refused.is_some()
            || (closing == Closing::Whole && (self.local_fin || self.remote_fin))
    }

    fn wake(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
}

/// Minimum collection capacity before shrinking idle hash maps and deques.
const SHRINK_MIN_CAP: usize = 32;

fn maybe_shrink_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let cap = map.capacity();
    let len = map.len();
    if cap >= SHRINK_MIN_CAP && len * 4 <= cap {
        map.shrink_to(len * 2);
    }
}

fn maybe_shrink_deque<T>(deque: &mut VecDeque<T>) {
    let cap = deque.capacity();
    let len = deque.len();
    if cap >= SHRINK_MIN_CAP && len * 4 <= cap {
        deque.shrink_to(len * 2);
    }
}

/// Frames waiting for the writer.
#[derive(Default)]
struct Out {
    queue: VecDeque<Bytes>,
    bytes: usize,
}

impl Out {
    fn push(&mut self, frame: Bytes) {
        self.bytes += frame.len();
        self.queue.push_back(frame);
    }
}

enum FrameKind {
    Open,
    Data,
    End,
}

struct QueuedFrame {
    kind: FrameKind,
    bytes: Bytes,
}

/// One stream's outbound frames in the deficit round-robin ring.
#[derive(Default)]
struct StreamOut {
    frames: VecDeque<QueuedFrame>,
    /// Wire bytes of `FrameKind::Data` frames in `frames`.
    data_bytes: usize,
    /// Unused byte credit carried to the stream's next turn while active.
    deficit: usize,
    /// Whether `DRR_QUANTUM` has already been added for the current turn,
    /// kept across a pause when `WRITE_BATCH` fills mid-turn.
    credit_granted: bool,
    in_ring: bool,
}

/// Per-stream outbound queues scheduled by deficit round-robin.
#[derive(Default)]
struct DataScheduler {
    streams: HashMap<u32, StreamOut>,
    /// `None` marks where a new stream opened on an established session.
    active: VecDeque<Option<u32>>,
    queued_bytes: usize,
}

impl DataScheduler {
    fn mark_stream_open(&mut self) {
        self.active.push_back(None);
    }

    fn take_stream_open(&mut self) -> bool {
        if matches!(self.active.front(), Some(None)) {
            self.active.pop_front();
            return true;
        }
        false
    }

    fn push(&mut self, id: u32, kind: FrameKind, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        let len = bytes.len();
        self.queued_bytes += len;
        let q = self.streams.entry(id).or_default();
        if matches!(kind, FrameKind::Data) {
            q.data_bytes += len;
        }
        q.frames.push_back(QueuedFrame { kind, bytes });
        if !q.in_ring {
            q.in_ring = true;
            self.active.push_back(Some(id));
        }
    }

    fn push_open(&mut self, id: u32, frame: Bytes) {
        self.push(id, FrameKind::Open, frame);
    }

    fn push_data(&mut self, id: u32, frame: Bytes) {
        self.push(id, FrameKind::Data, frame);
    }

    fn push_end(&mut self, id: u32, frame: Bytes) {
        self.push(id, FrameKind::End, frame);
    }

    fn has_data(&self, id: u32) -> bool {
        self.streams.get(&id).is_some_and(|q| q.data_bytes > 0)
    }

    fn stream_data_bytes(&self, id: u32) -> usize {
        self.streams.get(&id).map_or(0, |q| q.data_bytes)
    }

    fn clear(&mut self) {
        self.streams.clear();
        self.active.clear();
        self.queued_bytes = 0;
        maybe_shrink_map(&mut self.streams);
        maybe_shrink_deque(&mut self.active);
    }

    /// Discards unsent frames of a stream the peer has reset or refused.
    fn purge_peer_ended(&mut self, id: u32, closing: Closing) {
        let Some(mut q) = self.streams.remove(&id) else {
            return;
        };
        if closing == Closing::Half {
            for frame in q.frames.drain(..) {
                self.queued_bytes -= frame.bytes.len();
            }
            self.active.retain(|&x| x != Some(id));
        } else {
            // Keep `Open` on protocols without half-close so session-level
            // opening frames (such as AnyTLS settings on the first stream)
            // are never dropped.
            let mut kept = VecDeque::new();
            for frame in q.frames.drain(..) {
                if matches!(frame.kind, FrameKind::Open) {
                    kept.push_back(frame);
                } else {
                    self.queued_bytes -= frame.bytes.len();
                }
            }
            if kept.is_empty() {
                self.active.retain(|&x| x != Some(id));
            } else {
                q.frames = kept;
                q.data_bytes = 0;
                self.streams.insert(id, q);
            }
        }
        maybe_shrink_map(&mut self.streams);
        maybe_shrink_deque(&mut self.active);
    }

    /// Discards unsent data of a stream being reset locally, and returns
    /// whether the peer has already seen the stream so a reset frame must
    /// still go out.
    fn abort_local(&mut self, id: u32, closing: Closing) -> bool {
        if closing != Closing::Half {
            self.purge_peer_ended(id, closing);
            return true;
        }
        let Some(mut q) = self.streams.remove(&id) else {
            return true;
        };
        let unopened_on_wire = q
            .frames
            .front()
            .is_some_and(|f| matches!(f.kind, FrameKind::Open));
        for frame in q.frames.drain(..) {
            self.queued_bytes -= frame.bytes.len();
        }
        self.active.retain(|&x| x != Some(id));
        maybe_shrink_map(&mut self.streams);
        maybe_shrink_deque(&mut self.active);
        !unopened_on_wire
    }

    /// Moves frames across active streams into `batch` by deficit
    /// round-robin while `batch` has room, or takes one frame when `one` is
    /// set for an active `Shaper`.
    fn take(&mut self, batch: &mut BytesMut, one: bool) -> usize {
        let mut taken = 0;
        while let Some(&Some(id)) = self.active.front() {
            let front_len = self
                .streams
                .get(&id)
                .and_then(|q| q.frames.front())
                .map_or(0, |f| f.bytes.len());
            if !batch.is_empty() && (one || batch.len() + front_len > WRITE_BATCH) {
                break;
            }
            self.active.pop_front();
            let Some(mut q) = self.streams.remove(&id) else {
                continue;
            };
            if !q.credit_granted {
                q.deficit = q.deficit.saturating_add(DRR_QUANTUM);
                q.credit_granted = true;
            }
            let mut paused_by_batch = false;
            while let Some(front) = q.frames.front() {
                let len = front.bytes.len();
                if !batch.is_empty() && (one || batch.len() + len > WRITE_BATCH) {
                    paused_by_batch = true;
                    break;
                }
                if q.deficit < len {
                    break;
                }
                let frame = q.frames.pop_front().expect("checked front");
                q.deficit -= len;
                if matches!(frame.kind, FrameKind::Data) {
                    q.data_bytes -= len;
                }
                self.queued_bytes -= len;
                taken += len;
                batch.extend_from_slice(&frame.bytes);
                if one {
                    break;
                }
            }
            if !q.frames.is_empty() {
                if paused_by_batch {
                    self.active.push_front(Some(id));
                } else {
                    if !one || q.frames.front().is_some_and(|f| q.deficit < f.bytes.len()) {
                        q.credit_granted = false;
                    }
                    self.active.push_back(Some(id));
                }
                self.streams.insert(id, q);
            }
        }
        maybe_shrink_map(&mut self.streams);
        maybe_shrink_deque(&mut self.active);
        taken
    }
}

struct State {
    streams: HashMap<u32, Slot>,
    ever_opened: bool,
    /// Control frames, written first.
    control: Out,
    /// Stream frames scheduled across active streams by deficit round-robin.
    data: DataScheduler,
    /// Stream frame bytes currently being written and flushed to the
    /// underlying connection by `write_loop`.
    in_flight_data_bytes: usize,
    /// Deduplicated FIFO queue of stream ids blocked on session send-buffer
    /// limits (`Slot::write_blocked`).
    write_waiters: VecDeque<u32>,
    /// Why the session ended, once it has.
    error: Option<String>,
    /// The peer asked for no more streams.
    going_away: bool,
    /// No new streams, and the session ends with its last one: the handle
    /// is gone, or a stream of this end's ended abruptly (`Drop for
    /// Stream`).
    retired: bool,
    /// The id of the next stream this end opens.
    next_id: u32,
    /// The highest id of a stream the peer opened.
    last_peer_id: u32,
    /// A client's: the peer's settings came (`Event::Settings`).
    confirmed: bool,
    /// The most streams the peer takes at once, as it said.
    peer_max_streams: usize,
    /// Streams this end opened that the peer has not answered, where it
    /// acknowledges them: no more than `MAX_UNACKED`.
    unacked: usize,
    /// Stream data received, all told.
    received: u64,
    /// Without windows: the streams whose inbox is full, which stop the
    /// reader.
    full: usize,
    /// Since when the writer has had frames to write and the connection
    /// has taken none of them: `None` while it has nothing to write.
    write_waiting: Option<Instant>,
    /// Without windows: the reader stopped for a full inbox while the
    /// writer waited, since `write_waiting`.
    paused_while_waiting: bool,
    /// With windows: what the streams' windows have grown by, together.
    grown: u64,
    /// With windows: the shortest round trip measured.
    rtt: Option<Duration>,
    /// With windows: smoothed round trip time (EWMA).
    srtt: Option<Duration>,
    /// With windows: `rtt` is set, not measured (tests).
    rtt_pinned: bool,
    /// With windows: the ping waiting for its answer, and when it went.
    ping: Option<(u32, Instant)>,
    pings: u32,
    /// With windows: since when a ping has gone out with none answered.
    unanswered: Option<Instant>,
    /// When the session started, for SETTINGS confirmation latency and age.
    created_at: Instant,
    /// Since when the session has had zero active streams (`None` while busy).
    idle_since: Option<Instant>,
    /// Last time bytes arrived from the underlying connection.
    last_recv_at: Instant,
    /// Last time stream data flowed in either direction, so keepalive pings
    /// are skipped while streams actively carry data.
    last_data_at: Instant,
    /// Next jittered time at which a keepalive ping may be sent.
    next_ping_at: Instant,
    /// Where accepted streams go, on a server.
    accept: Option<mpsc::UnboundedSender<Stream>>,
}

impl State {
    fn total_send_bytes(&self) -> usize {
        self.data.queued_bytes + self.in_flight_data_bytes
    }

    fn can_enqueue_data(&self, id: u32) -> bool {
        let total = self.total_send_bytes();
        if !self.data.has_data(id) {
            total < OUT_HARD_LIMIT
        } else {
            total < OUT_SOFT_LIMIT && self.data.stream_data_bytes(id) < STREAM_OUT_SOFT_LIMIT
        }
    }

    fn set_write_blocked(&mut self, id: u32, waker: Waker) {
        let Some(slot) = self.streams.get_mut(&id) else {
            return;
        };
        slot.write_waker = Some(waker);
        if !slot.write_blocked {
            slot.write_blocked = true;
            self.write_waiters.push_back(id);
        }
    }

    fn clear_write_blocked(&mut self, id: u32) {
        let was_blocked = self
            .streams
            .get_mut(&id)
            .is_some_and(|slot| std::mem::replace(&mut slot.write_blocked, false));
        if was_blocked {
            self.write_waiters.retain(|&w| w != id);
        }
    }

    fn clear_all_write_waiters(&mut self) {
        for slot in self.streams.values_mut() {
            slot.write_blocked = false;
        }
        self.write_waiters.clear();
    }

    fn clear_all_unacked(&mut self) {
        for slot in self.streams.values_mut() {
            slot.unacked = false;
        }
        self.unacked = 0;
    }

    /// Pops eligible writers in FIFO order as outbound buffer room opens.
    fn collect_woken_writers(&mut self, max_frame_data: usize, out: &mut Vec<Waker>) {
        if self.write_waiters.is_empty() {
            return;
        }
        let total = self.total_send_bytes();
        let budget = if total == 0 {
            self.write_waiters.len()
        } else if total < OUT_SOFT_LIMIT {
            let avail = OUT_SOFT_LIMIT - total;
            (avail / max_frame_data.max(1)).max(1)
        } else if total < OUT_HARD_LIMIT {
            1
        } else {
            return;
        };
        let mut scanned = self.write_waiters.len();
        while scanned > 0 && out.len() < budget {
            scanned -= 1;
            let Some(id) = self.write_waiters.pop_front() else {
                break;
            };
            if !self.can_enqueue_data(id) {
                self.write_waiters.push_back(id);
                continue;
            }
            if let Some(slot) = self.streams.get_mut(&id) {
                slot.write_blocked = false;
                if let Some(waker) = slot.write_waker.take() {
                    out.push(waker);
                }
            }
        }
    }

    fn sync_atomics(&self, shared: &Shared) {
        shared
            .open_streams
            .store(self.streams.len(), Ordering::Relaxed);
        shared
            .closed
            .store(self.error.is_some() || self.going_away, Ordering::Relaxed);
        shared
            .queued_send_bytes
            .store(self.total_send_bytes(), Ordering::Relaxed);
        shared
            .blocked_writers
            .store(self.write_waiters.len(), Ordering::Relaxed);
        shared
            .unacked_streams
            .store(self.unacked, Ordering::Relaxed);
    }
}

struct StateGuard<'a> {
    shared: &'a Shared,
    guard: MutexGuard<'a, State>,
}

impl Deref for StateGuard<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.guard
    }
}

impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.guard
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        self.guard.sync_atomics(self.shared);
    }
}

struct Shared {
    codec: Arc<dyn Codec>,
    flow: Flow,
    closing: Closing,
    server: bool,
    tuning: Tuning,
    /// What parked streams are charged to: the process's, but in tests.
    budget: OnceLock<&'static TransferBudget>,
    /// Optional per-user caps on buffered inbox and parked window bytes.
    user_budget: OnceLock<Arc<UserBudget>>,
    /// Optional outbound degradation reporter for client carriers.
    degrade: OnceLock<(Arc<str>, crate::control::events::EventHub)>,
    /// Who the session serves, as its logs say it.
    label: Arc<str>,
    counters: Arc<Counters>,
    state: Mutex<State>,
    open_streams: AtomicUsize,
    closed: AtomicBool,
    queued_send_bytes: AtomicUsize,
    blocked_writers: AtomicUsize,
    unacked_streams: AtomicUsize,
    /// Wakes the writer.
    writer: Notify,
    /// Wakes the reader waiting for a full inbox to be read.
    reader: Notify,
    /// Wakes the opens waiting for streams to be acknowledged.
    answered: Notify,
    /// Stops the task that reads and writes the connection.
    task: Mutex<Option<AbortHandle>>,
}

impl Shared {
    fn lock(&self) -> StateGuard<'_> {
        // A panic while holding the lock cannot leave the state worse than
        // any other failure would: carry on with it.
        StateGuard {
            shared: self,
            guard: self.state.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }

    fn wake_writer(&self) {
        self.writer.notify_one();
    }

    /// Ends the session: every stream fails, or reads what it has and
    /// then fails. What is queued is still written, for a while.
    fn fail(&self, reason: String) {
        let mut state = self.lock();
        if state.error.is_none() {
            // What ended a client's session before the server confirmed
            // that it authenticated is likely that it did not: a fallback
            // web server answered, or nothing did.
            let unconfirmed = !self.server && self.codec.confirms() && !state.confirmed;
            let cause = classify_close_cause(unconfirmed, state.going_away, &reason);
            let reason = if unconfirmed {
                format!("authentication not confirmed ({})", reason)
            } else {
                reason
            };
            if !self.server && self.codec.confirms() {
                tracing::info!(
                    event = "sail_outbound_session_closed",
                    label = %self.label,
                    cause = %cause,
                    reason = %reason,
                );
            } else {
                debug!(
                    "{} session closed ({}): {}",
                    self.codec.name(),
                    cause,
                    reason
                );
            }
            state.error = Some(reason);
            self.counters.session_closed();
        }
        state.clear_all_write_waiters();
        state.clear_all_unacked();
        let accept = state.accept.take();
        for slot in state.streams.values_mut() {
            slot.wake();
        }
        drop(state);
        drop(accept);
        self.writer.notify_one();
        self.reader.notify_one();
        self.answered.notify_waiters();
    }

    /// The peer answered stream `id`, which this end opened: it no longer
    /// counts against `MAX_UNACKED`.
    fn answer(&self, state: &mut State, id: u32) {
        if let Some(slot) = state.streams.get_mut(&id).filter(|slot| slot.unacked) {
            slot.unacked = false;
            state.unacked -= 1;
            self.answered.notify_waiters();
        }
    }

    /// Ends the session at once.
    fn abort(&self, reason: &str) {
        self.fail(reason.to_string());
        let task = self.task.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(task) = task {
            task.abort();
        }
        let mut state = self.lock();
        state.in_flight_data_bytes = 0;
        state.data.clear();
        state.clear_all_write_waiters();
    }

    /// Queues a control frame. The peer makes this end send them: a peer
    /// that never reads them loses the session.
    fn control(&self, state: &mut State, frame: Bytes) -> io::Result<()> {
        state.control.push(frame);
        if state.control.bytes > CONTROL_LIMIT {
            return Err(io::Error::other("peer does not read what it asks for"));
        }
        self.writer.notify_one();
        Ok(())
    }

    /// Tells the peer, where the protocol can, why the session is about
    /// to end for `e`, its reading of the peer's frames failing: what the
    /// peer broke, if it did. A connection that failed tells nothing.
    fn alert_on(&self, e: &io::Error) {
        let alert = match e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Violation>())
        {
            Some(violation) => violation.alert,
            None if e.kind() == io::ErrorKind::InvalidData => Alert::Protocol,
            None => return,
        };
        let text = e.to_string();
        if let Some(frame) = self.codec.alert(alert, &text) {
            let mut state = self.lock();
            if state.error.is_none() {
                state.control.push(frame);
                self.writer.notify_one();
            }
        }
    }

    /// Waits until no inbox is full.
    async fn wait_for_room(&self) {
        loop {
            let notified = self.reader.notified();
            {
                let state = self.lock();
                if state.full == 0 || state.error.is_some() {
                    return;
                }
            }
            notified.await;
        }
    }

    /// Does what the peer's frames ask.
    fn apply(self: &Arc<Self>, event: Event) -> io::Result<()> {
        let mut to_wake = Vec::new();
        let mut guard = self.lock();
        let state = &mut *guard;
        match event {
            Event::Open(id) => {
                if self.codec.strict_streams() {
                    // Ids only increase: one at or below the last, a
                    // stream open already among them, is not the peer's
                    // to reuse.
                    if id <= state.last_peer_id {
                        return Err(super::violation(
                            Alert::Protocol,
                            format!(
                                "{}: stream {} opened after stream {}",
                                self.codec.name(),
                                id,
                                state.last_peer_id
                            ),
                        ));
                    }
                } else if state.streams.contains_key(&id) {
                    return Ok(());
                }
                state.last_peer_id = state.last_peer_id.max(id);
                if !self.server
                    || state.retired
                    || state.accept.is_none()
                    || state.streams.len() >= self.codec.max_streams()
                {
                    self.counters.refused();
                    return self.control(state, self.codec.refuse(id));
                }
                if state.ever_opened {
                    state.data.mark_stream_open();
                }
                state.streams.insert(id, Slot::new(self.flow));
                state.idle_since = None;
                self.counters.stream_opened(state.ever_opened);
                state.ever_opened = true;
                if let Some(frame) = self.codec.ack(id) {
                    self.control(state, frame)?;
                }
                let accept = state.accept.clone();
                drop(guard);
                // Sent without the lock: a stream the server no longer
                // takes comes back and is dropped, which refuses it.
                if let Some(accept) = accept {
                    let _ = accept.send(Stream {
                        id,
                        shared: self.clone(),
                    });
                }
                return Ok(());
            }
            Event::Ack(id) => self.answer(state, id),
            Event::Data(id, data) => self.deliver(state, id, data)?,
            Event::Window(id, delta) => {
                if let Some(slot) = state.streams.get_mut(&id) {
                    slot.send_window = slot
                        .send_window
                        .checked_add(delta)
                        .filter(|w| *w <= MAX_SEND_WINDOW)
                        .ok_or_else(|| {
                            super::violation(
                                Alert::FlowControl,
                                format!("{}: window overflows", self.codec.name()),
                            )
                        })?;
                    if !slot.write_blocked {
                        if let Some(w) = slot.write_waker.take() {
                            to_wake.push(w);
                        }
                    }
                }
            }
            Event::Fin(id) => {
                if self.closing != Closing::Half {
                    state.clear_write_blocked(id);
                }
                if let Some(slot) = state.streams.get_mut(&id) {
                    slot.remote_fin = true;
                    if let Some(w) = slot.read_waker.take() {
                        to_wake.push(w);
                    }
                    if self.closing != Closing::Half {
                        if let Some(w) = slot.write_waker.take() {
                            to_wake.push(w);
                        }
                    }
                }
            }
            Event::Reset(id) => {
                state.clear_write_blocked(id);
                state.data.purge_peer_ended(id, self.closing);
                if let Some(slot) = state.streams.get_mut(&id) {
                    slot.reset = true;
                    if let Some(w) = slot.read_waker.take() {
                        to_wake.push(w);
                    }
                    if let Some(w) = slot.write_waker.take() {
                        to_wake.push(w);
                    }
                }
                self.answer(state, id);
                state.collect_woken_writers(self.codec.max_data(), &mut to_wake);
            }
            Event::Ping(opaque) => {
                if let Some(frame) = self.codec.ping(true, opaque) {
                    self.control(state, frame)?;
                }
            }
            Event::Pong(opaque) => {
                // Any answer says the peer is there.
                state.unanswered = None;
                if let Some((sent, at)) = state.ping {
                    if sent == opaque {
                        let rtt = at.elapsed();
                        if !state.rtt_pinned {
                            state.rtt = Some(state.rtt.map_or(rtt, |min| min.min(rtt)));
                            state.srtt = Some(match state.srtt {
                                None => rtt,
                                Some(prev) => (prev * 3 + rtt) / 4,
                            });
                        }
                        state.ping = None;
                    }
                }
            }
            Event::GoAway => state.going_away = true,
            Event::GoAwayAfter(last_id) => {
                state.going_away = true;
                // A server's peer opens no streams of its own to give up.
                if !self.server {
                    let gone: Vec<u32> = state
                        .streams
                        .keys()
                        .copied()
                        .filter(|id| *id > last_id)
                        .collect();
                    for id in gone {
                        state.clear_write_blocked(id);
                        state.data.purge_peer_ended(id, self.closing);
                        if let Some(slot) = state.streams.get_mut(&id) {
                            slot.refused = Some(format!(
                                "{}: the server went away before stream {}",
                                self.codec.name(),
                                id
                            ));
                            slot.unprocessed = true;
                            if let Some(w) = slot.read_waker.take() {
                                to_wake.push(w);
                            }
                            if let Some(w) = slot.write_waker.take() {
                                to_wake.push(w);
                            }
                        }
                        self.answer(state, id);
                    }
                    state.collect_woken_writers(self.codec.max_data(), &mut to_wake);
                }
            }
            Event::Settings { max_streams } => {
                state.confirmed = true;
                if let Some(max) = max_streams {
                    state.peer_max_streams = usize::try_from(max).unwrap_or(usize::MAX);
                }
                if !self.server && self.codec.confirms() {
                    tracing::info!(
                        event = "sail_outbound_confirmed",
                        label = %self.label,
                        confirm_ms = state.created_at.elapsed().as_millis() as u64,
                        max_streams = state.peer_max_streams,
                    );
                }
            }
            Event::Refused(id, why) => {
                state.clear_write_blocked(id);
                state.data.purge_peer_ended(id, self.closing);
                if let Some(slot) = state.streams.get_mut(&id) {
                    slot.refused = Some(why);
                    if let Some(w) = slot.read_waker.take() {
                        to_wake.push(w);
                    }
                    if let Some(w) = slot.write_waker.take() {
                        to_wake.push(w);
                    }
                }
                self.answer(state, id);
                state.collect_woken_writers(self.codec.max_data(), &mut to_wake);
            }
            Event::Reply(frame) => self.control(state, frame)?,
            Event::Close(why) => return Err(io::Error::other(why)),
        }
        drop(guard);
        for waker in to_wake {
            waker.wake();
        }
        Ok(())
    }

    /// Puts data received for stream `id` in its inbox; dropped if the
    /// stream is gone.
    fn deliver(&self, state: &mut State, id: u32, data: Bytes) -> io::Result<()> {
        let Some(slot) = state.streams.get_mut(&id) else {
            // For a stream this end dropped: the peer was still sending it.
            // With half-close the stream was reset, alone, and what the
            // peer sent before it heard is dropped here.
            if !self.server && self.closing == Closing::Whole {
                self.retire_abrupt(state, id);
                if state.retired && state.streams.is_empty() && state.error.is_none() {
                    let reason = "retired, and its last stream is done";
                    debug!("{} session closed: {}", self.codec.name(), reason);
                    state.error = Some(reason.to_string());
                    self.counters.session_closed();
                    self.writer.notify_one();
                }
            }
            return Ok(());
        };
        // Data after the peer's FIN: the stream is reset, alone, and what
        // else comes for it is dropped.
        if slot.remote_fin && self.codec.strict_streams() {
            if slot.reset {
                return Ok(());
            }
            slot.reset = true;
            slot.wake();
            state.clear_write_blocked(id);
            state.data.purge_peer_ended(id, self.closing);
            debug!(
                "{} {} stream {}: data after its FIN, reset",
                self.codec.name(),
                self.label,
                id
            );
            return self.control(state, self.codec.reset(id));
        }
        if self.flow == Flow::Window {
            if data.len() as u32 > slot.recv_window {
                return Err(super::violation(
                    Alert::FlowControl,
                    format!("{}: stream {} sent past its window", self.codec.name(), id),
                ));
            }
            slot.recv_window -= data.len() as u32;
        }
        state.received += data.len() as u64;
        state.last_data_at = Instant::now();
        if slot.deaf(self.closing) {
            slot.sent_past_fin |= slot.local_fin && !slot.remote_fin;
            return Ok(());
        }
        if let Some(ub) = self.user_budget.get() {
            if !ub.try_add_inbox(data.len() as u64) {
                let prev_inbox = slot.inbox;
                slot.recv.clear();
                slot.inbox = 0;
                slot.reset = true;
                slot.wake();
                self.unpark(slot);
                ub.release_inbox(prev_inbox as u64);
                state.clear_write_blocked(id);
                state.data.purge_peer_ended(id, self.closing);
                debug!(
                    "event=user_inbox_cap_exceeded protocol={} {} stream={} dropped={}",
                    self.codec.name(),
                    self.label,
                    id,
                    data.len()
                );
                return self.control(state, self.codec.reset(id));
            }
        }
        if slot.recv.is_empty() {
            slot.progress = Instant::now();
        }
        let was_full = slot.inbox >= self.tuning.inbox;
        slot.inbox += data.len();
        slot.recv.push_back(data);
        if self.flow == Flow::Pause && !was_full && slot.inbox >= self.tuning.inbox {
            state.full += 1;
            state.paused_while_waiting |= state.write_waiting.is_some();
        }
        if let Some(w) = slot.read_waker.take() {
            w.wake();
        }
        Ok(())
    }

    /// Takes no new streams on a client session without half-close one of
    /// whose streams, `id`, ended while the peer was still sending it: what
    /// the peer sent is on its way, ahead of anything a new stream would
    /// get, and the protocol has no reset that stops it. The session ends
    /// with its last stream.
    fn retire_abrupt(&self, state: &mut State, id: u32) {
        if state.retired || state.error.is_some() {
            return;
        }
        debug!(
            "{} {} session retired: stream {} ended before the peer finished",
            self.codec.name(),
            self.label,
            id
        );
        state.retired = true;
    }

    /// Resets the streams whose data has waited unread for too long.
    fn check_stalls(&self) {
        let now = Instant::now();
        let mut guard = self.lock();
        let state = &mut *guard;
        if state.error.is_some() {
            return;
        }
        let mut stalled = Vec::new();
        let mut to_wake = Vec::new();
        let mut woke_unacked = false;
        for (id, slot) in state.streams.iter_mut() {
            if slot.inbox == 0 || slot.stalled {
                continue;
            }
            if slot.parked > 0 {
                let expired = self.tuning.max_park_duration.is_some_and(|max_dur| {
                    slot.parked_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= max_dur)
                });
                if !expired {
                    continue;
                }
                self.unpark(slot);
                debug!(
                    "event=stream_park_expired protocol={} {} stream={} buffered={}",
                    self.codec.name(),
                    self.label,
                    id,
                    slot.inbox
                );
            } else {
                let idle = now.saturating_duration_since(slot.progress);
                if idle < self.tuning.stall_timeout {
                    continue;
                }
                // Its window bounds what it can come to hold: parked, as long
                // as both the per-user cap and the global transfer budget have
                // room for that much.
                if self.tuning.park_stalled && self.flow == Flow::Window {
                    let window = u64::from(slot.window);
                    let user_ok = self
                        .user_budget
                        .get()
                        .is_none_or(|ub| ub.try_add_parked(window));
                    if user_ok {
                        if self.budget().try_grow(window) {
                            slot.parked = window;
                            slot.parked_at = Some(now);
                            self.counters.parked();
                            debug!(
                                "event=stream_parked protocol={} {} stream={} buffered={} idle={}s",
                                self.codec.name(),
                                self.label,
                                id,
                                slot.inbox,
                                idle.as_secs()
                            );
                            continue;
                        } else if let Some(ub) = self.user_budget.get() {
                            ub.release_parked(window);
                        }
                    }
                }
                super::stall::log(
                    self.codec.name(),
                    &self.label,
                    u64::from(*id),
                    Some(slot.inbox),
                    idle,
                );
            }
            if self.flow == Flow::Pause && slot.inbox >= self.tuning.inbox {
                state.full -= 1;
            }
            if slot.unacked {
                slot.unacked = false;
                state.unacked -= 1;
                woke_unacked = true;
            }
            state.grown -= u64::from(slot.window.saturating_sub(INITIAL_WINDOW));
            slot.window = slot.window.min(INITIAL_WINDOW);
            self.release_user_inbox(slot.inbox as u64);
            slot.recv.clear();
            slot.inbox = 0;
            slot.stalled = true;
            if let Some(w) = slot.read_waker.take() {
                to_wake.push(w);
            }
            if let Some(w) = slot.write_waker.take() {
                to_wake.push(w);
            }
            stalled.push(*id);
        }
        if stalled.is_empty() {
            return;
        }
        let mut needs_write = false;
        for id in stalled {
            self.counters.stalled();
            state.clear_write_blocked(id);
            if state.data.abort_local(id, self.closing) {
                state.data.push_end(id, self.codec.reset(id));
                needs_write = true;
            }
        }
        state.collect_woken_writers(self.codec.max_data(), &mut to_wake);
        drop(guard);
        for waker in to_wake {
            waker.wake();
        }
        if woke_unacked {
            self.answered.notify_waiters();
        }
        self.reader.notify_one();
        if needs_write {
            self.writer.notify_one();
        }
    }

    /// The connection took some of what the writer has, or the writer
    /// starts on more: it waits from now.
    fn wrote(&self) {
        let mut state = self.lock();
        state.write_waiting = Some(Instant::now());
        state.paused_while_waiting = state.full > 0;
    }

    /// Says why the session ends if its connection has taken nothing for
    /// `Tuning::write_stall` while the reader stopped for a full inbox:
    /// neither end then reads it, and a TCP connection where neither does
    /// may never move again (Linux 6.17 to 7.0), while a write to it waits
    /// for as long as it does not.
    fn check_write_stall(&self) -> Option<String> {
        let state = self.lock();
        let since = state.write_waiting?;
        if state.error.is_some() || !state.paused_while_waiting {
            return None;
        }
        let idle = Instant::now().saturating_duration_since(since);
        if idle < self.tuning.write_stall {
            return None;
        }
        Some(format!(
            "write timed out: nothing taken for {}s, and not read for a full inbox",
            idle.as_secs()
        ))
    }

    /// What parked streams are charged to.
    fn budget(&self) -> &'static TransferBudget {
        self.budget
            .get()
            .copied()
            .unwrap_or_else(transfer_budget::global)
    }

    /// Gives back what a parked stream charged the budget: it read, or it
    /// is gone.
    fn unpark(&self, slot: &mut Slot) {
        if slot.parked > 0 {
            self.budget().release(slot.parked);
            if let Some(ub) = self.user_budget.get() {
                ub.release_parked(slot.parked);
            }
            slot.parked = 0;
            slot.parked_at = None;
        }
    }

    fn release_user_inbox(&self, bytes: u64) {
        if let Some(ub) = self.user_budget.get() {
            ub.release_inbox(bytes);
        }
    }

    /// Says why the session ends if its ping has gone unanswered for
    /// `Tuning::ping_timeout`.
    fn check_ping(&self) -> Option<String> {
        let timeout = self.tuning.ping_timeout?;
        let state = self.lock();
        let since = state.unanswered?;
        if state.error.is_some() || since.elapsed() < timeout {
            return None;
        }
        Some(format!("no answer to a ping for {}s", timeout.as_secs()))
    }

    /// Sends a keepalive ping on a jittered interval when no stream data has
    /// flowed recently, or when an earlier ping is still unanswered.
    fn maybe_ping(&self, base: Duration) {
        if self.flow != Flow::Window {
            return;
        }
        let now = Instant::now();
        let should_send = {
            let mut state = self.lock();
            if state.error.is_some() || state.streams.is_empty() {
                return;
            }
            if now < state.next_ping_at {
                return;
            }
            state.next_ping_at = now + jittered_interval(base);
            // Skip redundant keepalive pings while streams actively carry data.
            if state.unanswered.is_none()
                && now.saturating_duration_since(state.last_data_at) < base
            {
                return;
            }
            true
        };
        if should_send {
            self.ping();
        }
    }

    /// Measures the round trip, which windows grow with.
    fn ping(&self) {
        if self.flow != Flow::Window {
            return;
        }
        let mut state = self.lock();
        if state.error.is_some() || state.ping.is_some_and(|(_, at)| at.elapsed() < CLOSE_GRACE) {
            return;
        }
        state.pings = state.pings.wrapping_add(1);
        let opaque = state.pings;
        if let Some(frame) = self.codec.ping(false, opaque) {
            let now = Instant::now();
            state.ping = Some((opaque, now));
            state.unanswered.get_or_insert(now);
            state.control.push(frame);
            drop(state);
            self.writer.notify_one();
        }
    }

    fn report_degraded(&self, signal: crate::control::events::DegradeSignal) {
        if let Some((outbound, events)) = self.degrade.get() {
            events.carrier_degraded(outbound, signal);
        }
    }

    fn snapshot(&self) -> Option<SessionSnapshot> {
        let state = self.lock();
        if state.error.is_some() {
            return None;
        }
        let now = Instant::now();
        Some(SessionSnapshot {
            created_at: state.created_at,
            age: now.saturating_duration_since(state.created_at),
            streams: state.streams.len(),
            idle_for: state
                .idle_since
                .map(|since| now.saturating_duration_since(since)),
            last_recv_ago: now.saturating_duration_since(state.last_recv_at),
            srtt: state.srtt,
            min_rtt: state.rtt,
            ping_unanswered_for: state
                .unanswered
                .map(|since| now.saturating_duration_since(since)),
            queued_send_bytes: state.total_send_bytes(),
            blocked_writers: state.write_waiters.len(),
            received_total: state.received,
        })
    }
}

/// Point-in-time metrics of a live `muxcore::Session`.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionSnapshot {
    pub created_at: Instant,
    pub age: Duration,
    pub streams: usize,
    pub idle_for: Option<Duration>,
    pub last_recv_ago: Duration,
    pub srtt: Option<Duration>,
    pub min_rtt: Option<Duration>,
    pub ping_unanswered_for: Option<Duration>,
    pub queued_send_bytes: usize,
    pub blocked_writers: usize,
    pub received_total: u64,
}

/// Outcome of an atomic `SessionRef::close_if_idle` attempt.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseIfIdle {
    Retired,
    Busy,
    Gone,
}

/// Weak handle to a `muxcore::Session` for host inspection and idle rotation.
#[allow(dead_code)]
#[derive(Clone)]
pub(crate) struct SessionRef(std::sync::Weak<Shared>);

#[allow(dead_code)]
impl SessionRef {
    pub(crate) fn snapshot(&self) -> Option<SessionSnapshot> {
        self.0.upgrade()?.snapshot()
    }

    /// Atomically retires the session only if it currently has zero active
    /// streams. If the codec supports `go_away`, queues a graceful GOAWAY
    /// frame before closing. Active streams are never interrupted.
    pub(crate) fn close_if_idle(&self) -> CloseIfIdle {
        let Some(shared) = self.0.upgrade() else {
            return CloseIfIdle::Gone;
        };
        let mut state = shared.lock();
        if state.error.is_some() || state.retired {
            return CloseIfIdle::Gone;
        }
        if !state.streams.is_empty() {
            return CloseIfIdle::Busy;
        }
        if let Some(frame) = shared
            .codec
            .go_away(state.last_peer_id, Alert::ShuttingDown)
        {
            state.control.push(frame);
            shared.wake_writer();
        }
        state.retired = true;
        let accept = state.accept.take();
        drop(state);
        drop(accept);
        shared.fail("retired while idle".to_string());
        CloseIfIdle::Retired
    }
}

/// A session over one connection. Its streams hold it: dropping the handle
/// takes no new streams, and ends the session once the last is done.
pub struct Session {
    shared: Arc<Shared>,
}

impl Session {
    /// Starts a session over `conn`, in the current task's scope; a server
    /// also gets the streams the peer opens. `label` says who the session
    /// serves in its logs, as `inbound=tag user=name` or `outbound=tag`.
    #[allow(dead_code)] // Not every protocol on the core uses it.
    pub(crate) fn new<S>(
        conn: S,
        codec: Arc<dyn Codec>,
        server: bool,
        tuning: Tuning,
        label: impl Into<Arc<str>>,
    ) -> (Self, Option<mpsc::UnboundedReceiver<Stream>>)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (session, accept, driver) = Self::start(conn, codec, server, tuning, label);
        crate::runtime::scope::spawn("mux session", driver);
        (session, accept)
    }

    /// A session over `conn`, and the task that reads and writes it, for
    /// the caller to spawn.
    pub(crate) fn start<S>(
        conn: S,
        codec: Arc<dyn Codec>,
        server: bool,
        tuning: Tuning,
        label: impl Into<Arc<str>>,
    ) -> (
        Self,
        Option<mpsc::UnboundedReceiver<Stream>>,
        impl std::future::Future<Output = ()> + Send + 'static,
    )
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let counters = stats::counters(codec.name());
        Self::start_counted(conn, codec, server, tuning, label, counters)
    }

    fn start_counted<S>(
        conn: S,
        codec: Arc<dyn Codec>,
        server: bool,
        tuning: Tuning,
        label: impl Into<Arc<str>>,
        counters: Arc<Counters>,
    ) -> (
        Self,
        Option<mpsc::UnboundedReceiver<Stream>>,
        impl std::future::Future<Output = ()> + Send + 'static,
    )
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (accept_tx, accept_rx) = if server {
            let (tx, rx) = mpsc::unbounded_channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        counters.session_opened();
        let now = Instant::now();
        let first_ping_at = now + jittered_interval(tuning.stall_check());
        let shared = Arc::new(Shared {
            flow: codec.flow(),
            closing: codec.closing(),
            state: Mutex::new(State {
                streams: HashMap::new(),
                ever_opened: false,
                control: Out::default(),
                data: DataScheduler::default(),
                in_flight_data_bytes: 0,
                write_waiters: VecDeque::new(),
                error: None,
                going_away: false,
                retired: false,
                next_id: codec.first_id(server),
                last_peer_id: 0,
                confirmed: false,
                peer_max_streams: MAX_STREAMS,
                unacked: 0,
                received: 0,
                full: 0,
                write_waiting: None,
                paused_while_waiting: false,
                grown: 0,
                rtt: None,
                srtt: None,
                rtt_pinned: false,
                ping: None,
                pings: 0,
                unanswered: None,
                created_at: now,
                idle_since: Some(now),
                last_recv_at: now,
                last_data_at: now,
                next_ping_at: first_ping_at,
                accept: accept_tx,
            }),
            codec,
            server,
            tuning,
            budget: OnceLock::new(),
            user_budget: OnceLock::new(),
            degrade: OnceLock::new(),
            label: label.into(),
            counters,
            open_streams: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            queued_send_bytes: AtomicUsize::new(0),
            blocked_writers: AtomicUsize::new(0),
            unacked_streams: AtomicUsize::new(0),
            writer: Notify::new(),
            reader: Notify::new(),
            answered: Notify::new(),
            task: Mutex::new(None),
        });
        struct WriterGuard {
            shared: Arc<Shared>,
        }
        impl Drop for WriterGuard {
            fn drop(&mut self) {
                let mut state = self.shared.lock();
                state.in_flight_data_bytes = 0;
                state.data.clear();
                state.clear_all_write_waiters();
            }
        }
        // Read and written by one task: a connection's halves polled from
        // two tasks may each take the other's wakeup, as a TLS stream that
        // writes while it reads does.
        let (r, w) = tokio::io::split(conn);
        let (driver, task) = abortable({
            let shared = shared.clone();
            async move {
                let _writer_guard = WriterGuard {
                    shared: shared.clone(),
                };
                let writer = write_loop(&shared, w);
                tokio::pin!(writer);
                let reason = tokio::select! {
                    result = read_loop(&shared, r) => match result {
                        Ok(()) => "connection closed".to_string(),
                        Err(e) => {
                            shared.alert_on(&e);
                            e.to_string()
                        }
                    },
                    reason = &mut writer => {
                        shared.fail(reason);
                        return;
                    }
                    reason = tick_loop(&shared) => reason,
                };
                shared.fail(reason);
                // What the session had to say before it ended, as a reason
                // the protocol gives the peer, still goes out.
                let _ = tokio::time::timeout(CLOSE_GRACE, writer).await;
            }
        });
        *shared.task.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
        if let Some(preface) = shared.codec.preface() {
            let mut state = shared.lock();
            state.control.push(preface);
        }
        shared.ping();
        (Session { shared }, accept_rx, driver.map(drop))
    }

    /// Opens a stream, once fewer than `MAX_UNACKED` the peer has not
    /// acknowledged are open.
    pub async fn open(&self) -> io::Result<Stream> {
        self.open_with(&[]).await
    }

    /// Opens a stream whose first data, sent with what opens it, is
    /// `first`: no more than `INITIAL_WINDOW`.
    pub(crate) async fn open_with(&self, first: &[u8]) -> io::Result<Stream> {
        self.open_with_prefix(&[], first).await
    }

    /// Opens a stream, prepending `prefix` to the codec's opening frame unit
    /// in a single queued write so both travel in the same transport/TLS
    /// record without waking the writer twice.
    pub(crate) async fn open_with_prefix(&self, prefix: &[u8], first: &[u8]) -> io::Result<Stream> {
        loop {
            let answered = self.shared.answered.notified();
            tokio::pin!(answered);
            answered.as_mut().enable();
            if let Some(stream) = self.try_open(prefix, first)? {
                return Ok(stream);
            }
            answered.await;
        }
    }

    /// Opens a stream, or `None` while `MAX_UNACKED` are unacknowledged.
    fn try_open(&self, prefix: &[u8], first: &[u8]) -> io::Result<Option<Stream>> {
        let name = self.shared.codec.name();
        let mut state = self.shared.lock();
        if let Some(e) = &state.error {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.clone()));
        }
        if state.going_away || state.retired {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{}: going away", name),
            ));
        }
        if state.unacked >= MAX_UNACKED {
            return Ok(None);
        }
        if state.streams.len() >= MAX_STREAMS.min(state.peer_max_streams) {
            return Err(io::Error::other(format!("{}: too many streams", name)));
        }
        let id = state.next_id;
        if id > self.shared.codec.max_id() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{}: stream ids exhausted", name),
            ));
        }
        match id
            .checked_add(self.shared.codec.id_step())
            .filter(|id| *id <= self.shared.codec.max_id())
        {
            Some(next) => state.next_id = next,
            // The last id: the session takes no new streams after this
            // one, and ends with its last, as new streams go on another.
            None => {
                state.next_id = u32::MAX;
                state.retired = true;
                debug!(
                    "{} {} session retired: its stream ids are used up",
                    name, self.shared.label
                );
            }
        }
        let mut slot = Slot::new(self.shared.flow);
        if self.shared.flow == Flow::Window {
            if first.len() > slot.send_window as usize {
                return Err(io::Error::other(format!(
                    "{}: more to open a stream with than its window",
                    name
                )));
            }
            slot.send_window -= first.len() as u32;
        }
        if self.shared.codec.acknowledges() {
            slot.unacked = true;
            state.unacked += 1;
        }
        if state.ever_opened {
            state.data.mark_stream_open();
        }
        state.streams.insert(id, slot);
        state.idle_since = None;
        self.shared.counters.stream_opened(state.ever_opened);
        state.ever_opened = true;
        let open = self.shared.codec.open(id, first);
        let unit = if prefix.is_empty() {
            open
        } else {
            let mut buf = BytesMut::with_capacity(prefix.len() + open.len());
            buf.extend_from_slice(prefix);
            buf.extend_from_slice(&open);
            buf.freeze()
        };
        state.data.push_open(id, unit);
        drop(state);
        self.shared.wake_writer();
        Ok(Some(Stream {
            id,
            shared: self.shared.clone(),
        }))
    }

    /// The streams open on the session.
    pub fn num_streams(&self) -> usize {
        self.shared.open_streams.load(Ordering::Relaxed)
    }

    /// Enforces per-user inbox and parked window caps on this session.
    #[allow(dead_code)]
    pub(crate) fn set_user_budget(&self, budget: Arc<UserBudget>) {
        let _ = self.shared.user_budget.set(budget);
    }

    /// Reports carrier degradation signals (`PingTimeout`, `WriteStall`)
    /// to `events` under `outbound`.
    #[allow(dead_code)]
    pub(crate) fn set_degrade_reporter(
        &self,
        outbound: Arc<str>,
        events: crate::control::events::EventHub,
    ) {
        let _ = self.shared.degrade.set((outbound, events));
    }

    /// A weak handle to this session for inspection and idle retirement.
    #[allow(dead_code)]
    pub(crate) fn downgrade(&self) -> SessionRef {
        SessionRef(Arc::downgrade(&self.shared))
    }

    /// Point-in-time snapshot of this session's state, or `None` once closed.
    #[allow(dead_code)]
    pub(crate) fn snapshot(&self) -> Option<SessionSnapshot> {
        self.shared.snapshot()
    }

    /// Outbound stream bytes queued on the session, including the write
    /// batch currently being written and flushed to the underlying
    /// connection, read without locking the session. Zero once the session's
    /// writer has stopped.
    pub fn queued_send_bytes(&self) -> usize {
        self.shared.queued_send_bytes.load(Ordering::Relaxed)
    }

    /// Streams currently waiting on the session's send-buffer limits, as
    /// distinct from streams waiting only on their peer's receive window,
    /// read without locking the session.
    pub fn blocked_writers(&self) -> usize {
        self.shared.blocked_writers.load(Ordering::Relaxed)
    }

    /// Streams opened by this end that are still waiting for the peer's
    /// acknowledgement (at most `MAX_UNACKED`), read without locking the
    /// session.
    pub fn unacked_streams(&self) -> usize {
        self.shared.unacked_streams.load(Ordering::Relaxed)
    }

    /// Stream data received, all told.
    #[allow(dead_code)] // Not every protocol on the core uses it.
    pub(crate) fn received(&self) -> u64 {
        self.shared.lock().received
    }

    /// Parks this session's streams against `budget` rather than the
    /// process's.
    #[cfg(all(test, any(feature = "inbound-sail", feature = "outbound-sail")))]
    pub(crate) fn park_against(&self, budget: &'static TransferBudget) {
        let _ = self.shared.budget.set(budget);
    }

    /// Whether the session has ended, or the peer takes no new streams.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Relaxed)
    }

    /// Whether a new stream may go on the session: it is not closed, and
    /// not retired, as it is once one of its streams ended abruptly. A
    /// retired session's streams go on, and it ends with the last.
    #[allow(dead_code)] // Not every protocol on the core uses it.
    pub(crate) fn is_reusable(&self) -> bool {
        let state = self.shared.lock();
        state.error.is_none() && !state.going_away && !state.retired
    }

    /// Ends the session and every stream on it, at once.
    pub fn close(&self) {
        self.shared.abort("closed");
    }

    /// Ends the session, telling the peer why where the protocol can: what
    /// is queued is still written, for a while. Without a way to tell, as
    /// `close`.
    pub fn close_with(&self, alert: Alert) {
        let Some(frame) = self.shared.codec.alert(alert, "") else {
            return self.close();
        };
        {
            let mut state = self.shared.lock();
            if state.error.is_none() {
                state.control.push(frame);
            }
        }
        self.shared.fail("closed".to_string());
    }

    /// Takes no stream the peer opens from now on, telling it so where the
    /// protocol can, with the last it opened: a client opens the streams
    /// it sent past that on another session, and those it has go on. The
    /// session ends once they are done.
    pub fn go_away(&self, alert: Alert) {
        {
            let mut state = self.shared.lock();
            if state.error.is_none() {
                if let Some(frame) = self.shared.codec.go_away(state.last_peer_id, alert) {
                    state.control.push(frame);
                    self.shared.wake_writer();
                }
            }
        }
        self.retire();
    }

    /// Whether the peer's settings have come, confirming that it
    /// authenticated this end (`Codec::confirms`).
    pub fn confirmed(&self) -> bool {
        self.shared.lock().confirmed
    }

    /// The most streams this end may have open on the session at once:
    /// its own limit, or less where the peer said so.
    pub fn stream_limit(&self) -> usize {
        MAX_STREAMS.min(self.shared.lock().peer_max_streams)
    }

    /// Takes `id` to be the next stream this end opens (tests).
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn skip_ids_to(&self, id: u32) {
        self.shared.lock().next_id = id;
    }

    /// What closes the session, as `close` does, without keeping it.
    #[allow(dead_code)] // Not every protocol on the core uses it.
    pub(crate) fn closer(&self) -> impl Fn() + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            if let Some(shared) = shared.upgrade() {
                shared.abort("closed");
            }
        }
    }

    /// Takes no new streams, and ends the session once the last stream is
    /// done.
    pub(crate) fn retire(&self) {
        let mut state = self.shared.lock();
        state.retired = true;
        let accept = state.accept.take();
        let idle = state.streams.is_empty();
        drop(state);
        drop(accept);
        if idle {
            self.shared.fail("retired".to_string());
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.retire();
    }
}

/// Reads into `buf` from `r`, releasing `buf`'s heap allocation after
/// `idle_after` of inactivity and waiting on a small stack probe so an idle
/// carrier holds zero read-buffer heap memory without ever passing a 0-byte
/// buffer to `AsyncRead`. Returns `Ok(false)` on clean EOF.
async fn read_into<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    want: &mut usize,
    idle_after: Duration,
) -> io::Result<bool> {
    loop {
        if buf.capacity() == 0 {
            let mut probe = [0u8; 64];
            return match r.read(&mut probe).await? {
                0 => Ok(false),
                n => {
                    buf.reserve((*want).max(n));
                    buf.extend_from_slice(&probe[..n]);
                    Ok(true)
                }
            };
        }
        buf.reserve(*want);
        let room = buf.capacity() - buf.len();
        let read = match buf.is_empty() {
            // Nothing half read: once nothing has come for a while either,
            // give the heap buffer back and park on the stack probe. What is
            // ready is read without a timer.
            true => match r.read_buf(buf).now_or_never() {
                Some(read) => read,
                None => match timeout(idle_after, r.read_buf(buf)).await {
                    Ok(read) => read,
                    Err(_) => {
                        *buf = BytesMut::new();
                        *want = READ_SMALL;
                        continue;
                    }
                },
            },
            false => r.read_buf(buf).await,
        };
        return match read? {
            0 if buf.is_empty() => Ok(false),
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            n => {
                if n == room {
                    *want = (*want * 2).min(READ_BUFFER);
                }
                Ok(true)
            }
        };
    }
}

/// Reads the connection until it ends, and does what its frames ask.
async fn read_loop<R: AsyncRead + Unpin>(shared: &Arc<Shared>, mut r: R) -> io::Result<()> {
    let mut decoder = shared.codec.decoder(shared.server);
    let mut buf = BytesMut::new();
    let mut want = READ_SMALL;
    loop {
        while let Some(event) = decoder.decode(&mut buf)? {
            shared.apply(event)?;
        }
        shared.wait_for_room().await;
        if !read_into(&mut r, &mut buf, &mut want, READ_IDLE_AFTER).await? {
            return Ok(());
        }
        shared.lock().last_recv_at = Instant::now();
    }
}

/// Writes what is queued until the session ends and all of it is written,
/// and says why.
async fn write_loop<W: AsyncWrite + Unpin>(shared: &Shared, mut w: W) -> String {
    let mut batch = BytesMut::new();
    let mut shaper = shared.codec.shaper();
    loop {
        let notified = shared.writer.notified();
        let (ended, shaped, control, data) = {
            let mut guard = shared.lock();
            let state = &mut *guard;
            let mut shaped = shaper.as_mut().is_some_and(|s| s.active());
            batch.reserve((state.control.bytes + state.data.queued_bytes).min(WRITE_BATCH));
            let control = take(&mut state.control, &mut batch, shaped);
            let data = if shaped && control > 0 {
                0
            } else {
                if batch.is_empty() {
                    let mut stream_opened = false;
                    while state.data.take_stream_open() {
                        stream_opened = true;
                    }
                    if stream_opened {
                        if let Some(shaper) = shaper.as_mut() {
                            shaper.on_stream_open();
                            shaped = shaper.active();
                        }
                    }
                }
                state.data.take(&mut batch, shaped)
            };
            state.in_flight_data_bytes = data;
            (state.error.is_some(), shaped, control, data)
        };
        if batch.is_empty() {
            if ended {
                let _ = w.shutdown().await;
                return "closed".to_string();
            }
            // Nothing to write: the batch's memory goes back until there
            // is.
            batch = BytesMut::new();
            notified.await;
            continue;
        }
        shared.wrote();
        let result = async {
            match shaper.as_mut().filter(|_| shaped) {
                Some(shaper) => {
                    for record in shaper.shape(batch.split()) {
                        write_all(shared, &mut w, &record).await?;
                        w.flush().await?;
                    }
                    Ok(())
                }
                None => {
                    write_all(shared, &mut w, &batch).await?;
                    w.flush().await
                }
            }
        }
        .await;
        batch.clear();
        if let Err(e) = result {
            return format!("write: {}", e);
        }
        trace!("{} wrote {} bytes", shared.codec.name(), control + data);
        let mut to_wake = Vec::new();
        {
            let mut state = shared.lock();
            state.write_waiting = None;
            state.control.bytes = state.control.bytes.saturating_sub(control);
            state.in_flight_data_bytes = 0;
            if data > 0 {
                state.last_data_at = Instant::now();
            }
            if data > 0 {
                state.collect_woken_writers(shared.codec.max_data(), &mut to_wake);
            }
        }
        for waker in to_wake {
            waker.wake();
        }
    }
}

/// Writes all of `buf`, and tells the session each time the connection
/// takes some of it.
async fn write_all<W: AsyncWrite + Unpin>(
    shared: &Shared,
    w: &mut W,
    mut buf: &[u8],
) -> io::Result<()> {
    while !buf.is_empty() {
        let n = w.write(buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buf = &buf[n..];
        shared.wrote();
    }
    Ok(())
}

/// Moves frames from `out` to `batch` while it has room, or only one,
/// and says how many bytes.
fn take(out: &mut Out, batch: &mut BytesMut, one: bool) -> usize {
    let mut taken = 0;
    while let Some(frame) = out.queue.front() {
        if !batch.is_empty() && (one || batch.len() + frame.len() > WRITE_BATCH) {
            break;
        }
        taken += frame.len();
        batch.extend_from_slice(frame);
        out.queue.pop_front();
    }
    maybe_shrink_deque(&mut out.queue);
    taken
}

/// Looks for stalled streams and a stalled connection, and measures the
/// round trip, until the session has ended and had its while to write
/// what it had left.
async fn tick_loop(shared: &Shared) -> String {
    let every = shared.tuning.stall_check();
    loop {
        tokio::time::sleep(every).await;
        if shared.lock().error.is_some() {
            tokio::time::sleep(CLOSE_GRACE).await;
            return "closed, and could not write what it had left".to_string();
        }
        if let Some(reason) = shared.check_write_stall() {
            shared.report_degraded(crate::control::events::DegradeSignal::WriteStall);
            return reason;
        }
        shared.check_stalls();
        if let Some(reason) = shared.check_ping() {
            shared.report_degraded(crate::control::events::DegradeSignal::PingTimeout);
            return reason;
        }
        shared.maybe_ping(every);
    }
}

fn jittered_interval(base: Duration) -> Duration {
    let base_ms = base.as_millis().clamp(10, u64::MAX as u128) as u64;
    let lo = (base_ms * 3 / 4).max(10);
    let hi = (base_ms * 5 / 4).max(lo);
    Duration::from_millis(rand::Rng::gen_range(&mut rand::thread_rng(), lo..=hi))
}

fn classify_close_cause(unconfirmed: bool, going_away: bool, reason: &str) -> String {
    if unconfirmed {
        return "auth_not_confirmed".to_string();
    }
    if let Some(idx) = reason.find("the peer closed the session:") {
        let rest = &reason[idx..];
        if let Some(open) = rest.find('(') {
            if let Some(close) = rest[open + 1..].find(')') {
                let code = &rest[open + 1..open + 1 + close];
                if code.chars().all(|c| c.is_ascii_digit()) && !code.is_empty() {
                    return format!("alert({})", code);
                }
            }
        }
        return "alert".to_string();
    }
    if going_away {
        return "goaway".to_string();
    }
    if reason.contains("timed out") || reason.contains("no answer to a ping") {
        return "timeout".to_string();
    }
    "reset".to_string()
}

/// One stream of a session.
pub struct Stream {
    id: u32,
    shared: Arc<Shared>,
}

impl Stream {
    /// The stream's id on the session.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Sends a control frame of the protocol's about this stream, ahead of
    /// stream data.
    #[allow(dead_code)] // Not every protocol on the core uses it.
    pub(crate) fn send_control(&self, frame: Bytes) -> io::Result<()> {
        let mut state = self.shared.lock();
        if state.error.is_some() {
            return Err(closed(&self.shared, &state));
        }
        state.control.push(frame);
        drop(state);
        self.shared.wake_writer();
        Ok(())
    }

    /// Takes the session's round trip to be `rtt`, whatever it measures.
    #[cfg(test)]
    pub fn pin_rtt(&self, rtt: Duration) {
        let mut state = self.shared.lock();
        state.rtt = Some(rtt);
        state.srtt = Some(rtt);
        state.rtt_pinned = true;
    }

    /// The window this stream grants the peer, as it has grown.
    #[cfg(test)]
    pub fn window(&self) -> u32 {
        self.shared
            .lock()
            .streams
            .get(&self.id)
            .map_or(0, |slot| slot.window)
    }
}

/// Takes `growth` more window for stream `id` out of the session's
/// budget, if there is room, or once the idle streams' grown windows are
/// taken back: back to `INITIAL_WINDOW`, which their peers are held to as
/// they use up what they were granted before.
fn make_room(state: &mut State, id: u32, growth: u32, tuning: &Tuning, now: Instant) -> bool {
    let budget = SESSION_GROWTH * u64::from(tuning.window_max);
    let need = u64::from(growth);
    if state.grown + need > budget {
        for (other, slot) in state.streams.iter_mut() {
            if *other == id
                || slot.window <= INITIAL_WINDOW
                || slot.inbox > 0
                || now.saturating_duration_since(slot.progress) < RECLAIM_IDLE
            {
                continue;
            }
            state.grown -= u64::from(slot.window - INITIAL_WINDOW);
            slot.window = INITIAL_WINDOW;
            slot.epoch_start = now;
            slot.epoch_read = 0;
            if state.grown + need <= budget {
                break;
            }
        }
    }
    if state.grown + need > budget {
        return false;
    }
    state.grown += need;
    true
}

fn closed(shared: &Shared, state: &State) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!(
            "{} session closed: {}",
            shared.codec.name(),
            state.error.as_deref().unwrap_or("unknown")
        ),
    )
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, why.to_string())
}

/// A refused stream's error: one the peer never processed says so.
fn refused_slot(slot: &Slot, why: &str) -> io::Error {
    if slot.unprocessed {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            Unprocessed(why.to_string()),
        )
    } else {
        refused(why)
    }
}

fn stalled(shared: &Shared) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "{}: stream reset, nothing read its data for {}s",
            shared.codec.name(),
            shared.tuning.stall_timeout.as_secs()
        ),
    )
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = &self.shared;
        let mut guard = shared.lock();
        let state = &mut *guard;
        let Some(slot) = state.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(closed(shared, state)));
        };
        if slot.stalled {
            return Poll::Ready(Err(stalled(shared)));
        }
        if !slot.recv.is_empty() {
            // All that is queued, as far as `buf` holds it: a read of one
            // frame's data at a time made a write of each downstream.
            let mut n = 0;
            while let Some(front) = slot.recv.front_mut() {
                let take = front.len().min(buf.remaining());
                if take == 0 {
                    break;
                }
                buf.put_slice(&front[..take]);
                front.advance(take);
                n += take;
                if front.is_empty() {
                    slot.recv.pop_front();
                }
            }
            let now = Instant::now();
            let was_full = slot.inbox >= shared.tuning.inbox;
            slot.inbox -= n;
            shared.release_user_inbox(n as u64);
            slot.progress = now;
            shared.unpark(slot);
            if shared.flow == Flow::Pause && was_full && slot.inbox < shared.tuning.inbox {
                state.full -= 1;
                shared.reader.notify_one();
            }
            if shared.flow == Flow::Window && !slot.reset && state.error.is_none() {
                slot.consumed += n as u32;
                slot.epoch_read += n as u64;
                // As quic-go does: more window once a quarter of it is
                // read, and twice the window if half of it was read in
                // less than what it takes to come in two round trips.
                if slot.consumed >= slot.window / 4 {
                    let mut growth = 0;
                    if slot.epoch_read > u64::from(slot.window / 2) {
                        if let Some(rtt) = state.rtt {
                            let fraction = slot.epoch_read as f64 / f64::from(slot.window);
                            let fast = now.saturating_duration_since(slot.epoch_start)
                                < rtt.mul_f64(4.0 * fraction);
                            let grown = slot.window.saturating_mul(2).min(shared.tuning.window_max);
                            if fast {
                                growth = grown.saturating_sub(slot.window);
                            }
                        }
                        slot.epoch_start = now;
                        slot.epoch_read = 0;
                    }
                    let id = self.id;
                    if growth > 0 && !make_room(state, id, growth, &shared.tuning, now) {
                        growth = 0;
                    }
                    let Some(slot) = state.streams.get_mut(&id) else {
                        return Poll::Ready(Ok(()));
                    };
                    slot.window += growth;
                    slot.consumed = 0;
                    // Topped up to the window: all that was read, and what
                    // it grew by; less, or nothing, while the peer still
                    // has more than the window to send, once the stream's
                    // growth was taken back.
                    let delta = slot
                        .window
                        .saturating_sub(slot.recv_window.saturating_add(slot.inbox as u32));
                    if delta > 0 {
                        slot.recv_window += delta;
                        if let Some(frame) = shared.codec.window_update(id, delta) {
                            state.control.push(frame);
                            shared.wake_writer();
                        }
                    }
                }
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(why) = &slot.refused {
            return Poll::Ready(Err(refused_slot(slot, why)));
        }
        if slot.remote_fin || (shared.closing == Closing::Whole && slot.local_fin) {
            return Poll::Ready(Ok(()));
        }
        if slot.reset {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if state.error.is_some() {
            return Poll::Ready(Err(closed(shared, state)));
        }
        slot.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let shared = &self.shared;
        let mut guard = shared.lock();
        let state = &mut *guard;
        if state.error.is_some() {
            state.clear_write_blocked(self.id);
            return Poll::Ready(Err(closed(shared, state)));
        }
        let Some(slot) = state.streams.get(&self.id) else {
            state.clear_write_blocked(self.id);
            return Poll::Ready(Err(closed(shared, state)));
        };
        if slot.stalled {
            state.clear_write_blocked(self.id);
            return Poll::Ready(Err(stalled(shared)));
        }
        if let Some(why) = slot.refused.clone() {
            let error = refused_slot(slot, &why);
            state.clear_write_blocked(self.id);
            return Poll::Ready(Err(error));
        }
        if slot.reset {
            state.clear_write_blocked(self.id);
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        // Without half-close, a stream the peer finished is closed.
        if slot.local_fin || (shared.closing != Closing::Half && slot.remote_fin) {
            state.clear_write_blocked(self.id);
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            state.clear_write_blocked(self.id);
            return Poll::Ready(Ok(0));
        }
        let windowed = shared.flow == Flow::Window;
        if windowed && slot.send_window == 0 {
            state.clear_write_blocked(self.id);
            if let Some(slot) = state.streams.get_mut(&self.id) {
                slot.write_waker = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        if !state.can_enqueue_data(self.id) {
            state.set_write_blocked(self.id, cx.waker().clone());
            return Poll::Pending;
        }
        state.clear_write_blocked(self.id);
        let mut n = buf.len().min(shared.codec.max_data());
        if windowed {
            let slot = state.streams.get_mut(&self.id).expect("checked above");
            n = n.min(slot.send_window as usize);
            slot.send_window -= n as u32;
        }
        state
            .data
            .push_data(self.id, shared.codec.data(self.id, &buf[..n]));
        drop(guard);
        shared.wake_writer();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends a FIN: with half-close, the stream can still be read; without,
    /// it is over both ways.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.shared.lock();
        let state = &mut *guard;
        state.clear_write_blocked(self.id);
        if state.error.is_some() {
            return Poll::Ready(Ok(()));
        }
        let mut to_wake = None;
        let mut send_fin = false;
        if let Some(slot) = state.streams.get_mut(&self.id) {
            if !slot.local_fin && !slot.reset && !slot.deaf(self.shared.closing) {
                slot.local_fin = true;
                // Over both ways: a read waiting sees the end.
                if self.shared.closing == Closing::Whole {
                    to_wake = slot.read_waker.take();
                    slot.write_waker = None;
                }
                send_fin = true;
            }
        }
        if send_fin {
            state.data.push_end(self.id, self.shared.codec.fin(self.id));
        }
        drop(guard);
        if let Some(waker) = to_wake {
            waker.wake();
        }
        if send_fin {
            self.shared.wake_writer();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let shared = &self.shared;
        let mut guard = shared.lock();
        let state = &mut *guard;
        let Some(mut slot) = state.streams.remove(&self.id) else {
            return;
        };
        if state.streams.is_empty() {
            state.idle_since = Some(Instant::now());
        }
        maybe_shrink_map(&mut state.streams);
        if slot.write_blocked {
            state.write_waiters.retain(|&w| w != self.id);
            maybe_shrink_deque(&mut state.write_waiters);
        }
        shared.counters.stream_closed();
        shared.unpark(&mut slot);
        shared.release_user_inbox(slot.inbox as u64);
        if slot.unacked {
            state.unacked -= 1;
            shared.answered.notify_waiters();
        }
        if shared.flow == Flow::Pause && slot.inbox >= shared.tuning.inbox {
            state.full -= 1;
            shared.reader.notify_one();
        }
        state.grown -= u64::from(slot.window.saturating_sub(INITIAL_WINDOW));
        // Without half-close, dropped while the peer may still be sending
        // -- before its FIN, unless it reset the stream -- or reset here
        // for stalling: the session takes no new streams (`retire_abrupt`).
        // The peer never answers this end's FIN: a stream shut down here is
        // taken to be finished unless data came after the FIN, or comes
        // once it is gone (`deliver`). With half-close the stream is reset,
        // alone, and the session goes on. A server's peer opens the
        // streams, and decides for itself.
        let finished = slot.remote_fin || slot.reset || (slot.local_fin && !slot.sent_past_fin);
        if !shared.server
            && shared.closing == Closing::Whole
            && slot.refused.is_none()
            && (slot.stalled || !finished)
        {
            shared.retire_abrupt(state, self.id);
        }
        let last = state.retired && state.streams.is_empty();
        let mut wake_writer = false;
        let mut to_wake = Vec::new();
        if state.error.is_none() && !slot.stalled && slot.refused.is_none() {
            let codec = &shared.codec;
            let frame = match shared.closing {
                Closing::Whole if !slot.local_fin && !slot.remote_fin => Some(codec.fin(self.id)),
                Closing::Whole => None,
                // Abandoned before the peer finished: reset, so that it
                // stops sending, where Go's yamux `Close` sends a FIN and
                // reads on. When the write side was not shut down first,
                // unsent queued data for this stream is discarded; if its
                // opening frame had not left the queue yet, nothing needs
                // to go on the wire.
                Closing::Half if !slot.remote_fin && !slot.reset => {
                    let send_reset =
                        slot.local_fin || state.data.abort_local(self.id, Closing::Half);
                    send_reset.then(|| codec.reset(self.id))
                }
                Closing::Half if !slot.local_fin && !slot.reset => Some(codec.fin(self.id)),
                Closing::Half => None,
            };
            if let Some(frame) = frame {
                state.data.push_end(self.id, frame);
                wake_writer = true;
            }
            state.collect_woken_writers(shared.codec.max_data(), &mut to_wake);
        }
        drop(guard);
        for waker in to_wake {
            waker.wake();
        }
        if wake_writer {
            shared.wake_writer();
        }
        if last {
            shared.fail("retired, and its last stream is done".to_string());
        }
    }
}

#[cfg(all(test, any(feature = "mux", feature = "muxcore")))]
mod counter_tests {
    use super::*;
    use crate::transport::muxcore::yamux::Yamux;

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn reuse_after_idle_counts_a_stream_without_creating_a_carrier() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (left, right) = tokio::io::duplex(65536);
                let client_counters = Arc::new(Counters::default());
                let server_counters = Arc::new(Counters::default());
                let (client, _, client_driver) = Session::start_counted(
                    left,
                    Arc::new(Yamux),
                    false,
                    Tuning::default(),
                    "metrics",
                    client_counters.clone(),
                );
                let (server, incoming, server_driver) = Session::start_counted(
                    right,
                    Arc::new(Yamux),
                    true,
                    Tuning::default(),
                    "metrics",
                    server_counters.clone(),
                );
                let client_driver = tokio::spawn(client_driver);
                let server_driver = tokio::spawn(server_driver);
                let mut incoming = incoming.unwrap();
                for _ in 0..2 {
                    let ours = client.open().await.unwrap();
                    let theirs = incoming.recv().await.unwrap();
                    drop((ours, theirs));
                }
                for counters in [client_counters, server_counters] {
                    let sample = counters.snapshot();
                    assert_eq!(sample.sessions_created, 1);
                    assert_eq!(sample.streams_opened, 2);
                    assert_eq!(sample.streams_reused, 1);
                    assert_eq!(sample.streams, 0);
                }
                client.close();
                server.close();
                client_driver.abort();
                server_driver.abort();
            });
    }

    #[tokio::test(start_paused = true)]
    async fn read_into_releases_buffer_when_idle_and_resumes_without_false_eof() {
        let (mut reader, mut writer) = tokio::io::duplex(65536);
        let mut buf = BytesMut::with_capacity(READ_BUFFER);
        let mut want = READ_BUFFER;
        assert!(buf.capacity() >= READ_BUFFER);

        // After READ_IDLE_AFTER (1s) with no data, read_into must release buf's
        // heap allocation and stay parked on the stack probe without returning EOF.
        let timed_out = tokio::select! {
            res = read_into(&mut reader, &mut buf, &mut want, READ_IDLE_AFTER) => {
                panic!("read_into must not return early or false EOF while idle: {res:?}");
            }
            _ = tokio::time::sleep(Duration::from_millis(1500)) => true,
        };
        assert!(timed_out);
        assert_eq!(
            buf.capacity(),
            0,
            "idle read buffer must drop to 0 capacity after READ_IDLE_AFTER"
        );
        assert_eq!(want, READ_SMALL);

        // Once traffic resumes, read_into allocates on demand and delivers all bytes.
        let payload = vec![0x5au8; 5000];
        let expected = payload.clone();
        let write_task = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
            writer
        });

        let mut received = Vec::new();
        while read_into(&mut reader, &mut buf, &mut want, READ_IDLE_AFTER)
            .await
            .unwrap()
        {
            received.extend_from_slice(&buf);
            buf.clear();
        }
        assert_eq!(received, expected);
        let _ = write_task.await.unwrap();
    }

    #[test]
    fn maybe_shrink_reclaims_peak_capacity() {
        let mut map = HashMap::new();
        let mut deque = VecDeque::new();
        for i in 0..256u32 {
            map.insert(i, i);
            deque.push_back(i);
        }
        assert!(map.capacity() >= 256);
        assert!(deque.capacity() >= 256);
        map.clear();
        deque.clear();
        maybe_shrink_map(&mut map);
        maybe_shrink_deque(&mut deque);
        assert!(map.capacity() < SHRINK_MIN_CAP);
        assert!(deque.capacity() < SHRINK_MIN_CAP);
    }

    #[tokio::test(start_paused = true)]
    async fn close_if_idle_respects_active_streams_and_retires_once_idle() {
        let (left, right) = tokio::io::duplex(65536);
        let (client, _, client_driver) =
            Session::start(left, Arc::new(Yamux), false, Tuning::default(), "client");
        let (server, incoming, server_driver) =
            Session::start(right, Arc::new(Yamux), true, Tuning::default(), "server");
        let client_driver = tokio::spawn(client_driver);
        let server_driver = tokio::spawn(server_driver);
        let mut incoming = incoming.unwrap();

        let weak = server.downgrade();
        // Initially idle.
        assert_eq!(weak.snapshot().unwrap().streams, 0);
        assert!(weak.snapshot().unwrap().idle_for.is_some());

        // Open a stream: busy, so close_if_idle must refuse without disturbing it.
        let mut c_stream = client.open().await.unwrap();
        let mut s_stream = incoming.recv().await.unwrap();
        assert_eq!(weak.snapshot().unwrap().streams, 1);
        assert_eq!(weak.snapshot().unwrap().idle_for, None);
        assert_eq!(weak.close_if_idle(), CloseIfIdle::Busy);

        // The active stream continues carrying data unaffected.
        c_stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        s_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        s_stream.write_all(b"pong").await.unwrap();
        c_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        // Drop both ends so the server session returns to idle.
        drop(c_stream);
        drop(s_stream);
        tokio::time::advance(Duration::from_secs(2)).await;
        let snap = weak.snapshot().unwrap();
        assert_eq!(snap.streams, 0);
        assert!(snap.idle_for.unwrap() >= Duration::from_secs(2));

        // Now close_if_idle succeeds atomically and a second call reports Gone.
        assert_eq!(weak.close_if_idle(), CloseIfIdle::Retired);
        assert_eq!(weak.close_if_idle(), CloseIfIdle::Gone);
        assert!(weak.snapshot().is_none());

        client.close();
        server.close();
        client_driver.abort();
        server_driver.abort();
    }
}
