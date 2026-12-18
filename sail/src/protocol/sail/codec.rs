//! Sail/1's frames, all big-endian, carried by the stream core
//! (`transport::muxcore`).
//!
//! A frame's first byte is its type. `0x00`-`0x3F` are core frames, and
//! one of them this end does not know ends the session as a protocol
//! error; `0x40`-`0x7F` are extension frames, each `type | len u16 |
//! body`, skipped by a reader that does not know them; `0x80`-`0xFF` are
//! reserved, and end the session.
//!
//! - `0x00 SYN | id u16`: the client opens a stream.
//! - `0x01 DATA | id u16 | len u16 | data`: at most `MAX_DATA` bytes, so
//!   that a frame and its header fill one TLS record.
//! - `0x02 FIN | id u16`: no more data this way; the other goes on. DATA
//!   after it, the same way, resets the stream.
//! - `0x03 WINDOW | id u16 | delta u32`.
//! - `0x04 RST | id u16`: the stream is abandoned both ways.
//! - `0x05 PING | ack u8 | opaque u32`.
//! - `0x06 PAD | len u16 | bytes`: padding, skipped by the reader.
//! - `0x07 SETTINGS | len u16 | entries`: the server's, exactly once, its
//!   first frame after the prelude, padded as its first write. Entries are
//!   `key u8 | len u16 | value`, unknown keys ignored: `0x01 max_streams
//!   u16`, the most streams it takes at once; `0x02 scheme`, its padding
//!   scheme's text, only to a client whose prelude named another, which
//!   pads its next sessions with it; `0x03 features u32`, none defined,
//!   all zero. Its arrival confirms to the client that it authenticated.
//! - `0x08 GOAWAY | last_id u16 | code u8`: the sender takes no stream
//!   above `last_id`; the client opens its streams past it on another
//!   session, and those it has go on.
//! - `0x09 ALERT | code u8 | len u16 | text`: why the sender is about to
//!   close the session (`muxcore::Alert`).

use std::io;
use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::protocol::anytls::padding::{PaddingScheme, Size};
use crate::protocol::anytls::session::PaddingCell;
use crate::transport::muxcore::{
    violation, Alert, Closing, Codec, Decoder, Event, Flow, Framing, Shaper,
};

use super::Status;

pub(crate) const FRAME_SYN: u8 = 0x00;
pub(crate) const FRAME_DATA: u8 = 0x01;
pub(crate) const FRAME_FIN: u8 = 0x02;
pub(crate) const FRAME_WINDOW: u8 = 0x03;
pub(crate) const FRAME_RST: u8 = 0x04;
pub(crate) const FRAME_PING: u8 = 0x05;
pub(crate) const FRAME_PAD: u8 = 0x06;
pub(crate) const FRAME_SETTINGS: u8 = 0x07;
pub(crate) const FRAME_GOAWAY: u8 = 0x08;
pub(crate) const FRAME_ALERT: u8 = 0x09;
/// The last core frame type; extension frames run from the next to
/// `LAST_EXTENSION`, and the types after are reserved.
const LAST_CORE: u8 = 0x3f;
const LAST_EXTENSION: u8 = 0x7f;

/// SETTINGS' keys.
pub(crate) const SETTING_MAX_STREAMS: u8 = 0x01;
pub(crate) const SETTING_SCHEME: u8 = 0x02;
pub(crate) const SETTING_FEATURES: u8 = 0x03;

/// The most streams a server takes from a client at once, which its
/// SETTINGS say.
pub(crate) const MAX_STREAMS: u16 = 64;

/// The longest padding scheme a server takes: well past any useful one,
/// and short of what SETTINGS carry with their other entries.
pub(crate) const MAX_SCHEME_TEXT: usize = 16 << 10;
/// The most of an ALERT's text sent, and shown of one received.
const MAX_ALERT_TEXT: usize = 256;

/// The header of a DATA frame.
pub(crate) const DATA_HEADER: usize = 5;
/// The largest TLS record's plaintext.
pub(crate) const TLS_RECORD: usize = 16384;
/// The most data a DATA frame carries: with its header, one TLS record.
pub(crate) const MAX_DATA: usize = TLS_RECORD - DATA_HEADER;
/// The header of a PAD frame, and the most it carries.
const PAD_HEADER: usize = 3;
const MAX_PAD: usize = u16::MAX as usize;
/// Writes shaped when a stream opens on an idle warm session (`pkt >= stop`).
const WARM_BURST_WRITES: u8 = 3;

/// The scheme a Sail/1 client starts with and a Sail/1 server defaults to:
/// write 0 (the session prelude) is widened to 16..96 so fresh sessions do
/// not share a constant second outer TLS record, and write 3 replaces the
/// fixed `9-9` entry with a range (`8-32`) so no packet entry has a fixed
/// length, while leaving AnyTLS's own default untouched.
pub(crate) const DEFAULT_SCHEME: &str = "stop=8
0=16-96
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=8-32,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

/// The first 8 bytes of SHA-256(`DEFAULT_SCHEME`).
pub(crate) const DEFAULT_DIGEST: [u8; 8] = [0x38, 0x82, 0x98, 0xbe, 0x83, 0x0f, 0xa3, 0x7f];

/// Sail/1's built-in default padding scheme.
pub(crate) fn default_scheme() -> PaddingScheme {
    PaddingScheme::parse_strict(DEFAULT_SCHEME).expect("Sail/1's default padding scheme parses")
}

fn short(kind: u8, id: u32) -> [u8; 3] {
    let id = (id as u16).to_be_bytes();
    [kind, id[0], id[1]]
}

pub(crate) fn put_data(buf: &mut BytesMut, id: u32, data: &[u8]) {
    for chunk in data.chunks(MAX_DATA) {
        buf.put_u8(FRAME_DATA);
        buf.put_u16(id as u16);
        buf.put_u16(chunk.len() as u16);
        buf.put_slice(chunk);
    }
}

/// A DATA frame of stream `id` carrying `data`.
pub(crate) fn data_frame(id: u32, data: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(DATA_HEADER + data.len());
    put_data(&mut buf, id, data);
    buf.freeze()
}

/// A PAD frame `len` bytes long in all, header included (at least the
/// header's 3); random bytes.
pub(crate) fn pad_frame(len: usize) -> BytesMut {
    let body = len.saturating_sub(PAD_HEADER).min(MAX_PAD);
    let mut buf = BytesMut::with_capacity(PAD_HEADER + body);
    buf.put_u8(FRAME_PAD);
    buf.put_u16(body as u16);
    let mut bytes = vec![0u8; body];
    rand::Rng::fill(&mut rand::thread_rng(), &mut bytes[..]);
    buf.put_slice(&bytes);
    buf
}

fn put_entry(buf: &mut BytesMut, key: u8, value: &[u8]) {
    buf.put_u8(key);
    buf.put_u16(value.len() as u16);
    buf.put_slice(value);
}

/// The SETTINGS frame of a server taking `max_streams` at once, carrying
/// `scheme`'s text where given.
pub(crate) fn settings_frame(max_streams: u16, scheme: Option<&PaddingScheme>) -> Bytes {
    let mut body = BytesMut::new();
    put_entry(&mut body, SETTING_MAX_STREAMS, &max_streams.to_be_bytes());
    // A server refuses a longer scheme (`MAX_SCHEME_TEXT`).
    if let Some(raw) = scheme
        .map(PaddingScheme::raw)
        .filter(|r| r.len() <= MAX_SCHEME_TEXT)
    {
        put_entry(&mut body, SETTING_SCHEME, raw);
    }
    put_entry(&mut body, SETTING_FEATURES, &0u32.to_be_bytes());
    let mut buf = BytesMut::with_capacity(3 + body.len());
    buf.put_u8(FRAME_SETTINGS);
    buf.put_u16(body.len() as u16);
    buf.put_slice(&body);
    buf.freeze()
}

/// The GOAWAY frame taking no stream above `last_id`.
pub(crate) fn go_away_frame(last_id: u32, alert: Alert) -> Bytes {
    let mut buf = BytesMut::with_capacity(4);
    buf.put_u8(FRAME_GOAWAY);
    buf.put_u16(last_id.min(u16::MAX.into()) as u16);
    buf.put_u8(alert as u8);
    buf.freeze()
}

/// The ALERT frame saying `alert`, and `text` as far as `MAX_ALERT_TEXT`
/// bytes of it go, cut where a character begins.
pub(crate) fn alert_frame(alert: Alert, text: &str) -> Bytes {
    let mut end = text.len().min(MAX_ALERT_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text.as_bytes()[..end];
    let mut buf = BytesMut::with_capacity(4 + text.len());
    buf.put_u8(FRAME_ALERT);
    buf.put_u8(alert as u8);
    buf.put_u16(text.len() as u16);
    buf.put_slice(text);
    buf.freeze()
}

/// Which end a session is, and the scheme it pads with.
#[derive(Clone)]
pub(crate) enum Role {
    /// A client: the scheme shared by its sessions, which SETTINGS
    /// replace.
    Client(PaddingCell),
    /// A server: its scheme, and whether its SETTINGS carry it, the
    /// client's prelude having named another.
    Server {
        scheme: Arc<PaddingScheme>,
        send_scheme: bool,
    },
}

impl Role {
    /// A server padding with `scheme`.
    pub(crate) fn server(scheme: Arc<PaddingScheme>, send_scheme: bool) -> Self {
        Role::Server {
            scheme,
            send_scheme,
        }
    }
}

/// Sail/1's frames, for the core.
pub(crate) struct Sail {
    pub(crate) role: Role,
}

impl Codec for Sail {
    fn name(&self) -> &'static str {
        "sail"
    }

    fn flow(&self) -> Flow {
        Flow::Window
    }

    fn closing(&self) -> Closing {
        Closing::Half
    }

    fn max_data(&self) -> usize {
        MAX_DATA
    }

    fn first_id(&self, _server: bool) -> u32 {
        1
    }

    fn id_step(&self) -> u32 {
        1
    }

    fn max_id(&self) -> u32 {
        u16::MAX.into()
    }

    fn open(&self, id: u32, first: &[u8]) -> Bytes {
        let mut buf = BytesMut::with_capacity(3 + DATA_HEADER + first.len());
        buf.put_slice(&short(FRAME_SYN, id));
        put_data(&mut buf, id, first);
        buf.freeze()
    }

    /// The status `Busy`, then the reset: the client's stream fails alone,
    /// saying why.
    fn refuse(&self, id: u32) -> Bytes {
        let mut buf = BytesMut::with_capacity(DATA_HEADER + 1 + 3);
        put_data(&mut buf, id, &[Status::Busy as u8]);
        buf.put_slice(&short(FRAME_RST, id));
        buf.freeze()
    }

    fn data(&self, id: u32, bytes: &[u8]) -> Bytes {
        data_frame(id, bytes)
    }

    fn fin(&self, id: u32) -> Bytes {
        Bytes::copy_from_slice(&short(FRAME_FIN, id))
    }

    fn reset(&self, id: u32) -> Bytes {
        Bytes::copy_from_slice(&short(FRAME_RST, id))
    }

    fn window_update(&self, id: u32, delta: u32) -> Option<Bytes> {
        let mut buf = BytesMut::with_capacity(7);
        buf.put_slice(&short(FRAME_WINDOW, id));
        buf.put_u32(delta);
        Some(buf.freeze())
    }

    fn ping(&self, ack: bool, opaque: u32) -> Option<Bytes> {
        let pad_len = match &self.role {
            Role::Client(cell) => cell
                .read()
                .ok()
                .filter(|s| scheme_has_padding(s))
                .map(|_| rand::Rng::gen_range(&mut rand::thread_rng(), 16usize..=96)),
            Role::Server { scheme, .. } => scheme_has_padding(scheme)
                .then(|| rand::Rng::gen_range(&mut rand::thread_rng(), 16usize..=96)),
        };
        let mut buf = BytesMut::with_capacity(6 + pad_len.unwrap_or(0));
        buf.put_u8(FRAME_PING);
        buf.put_u8(ack as u8);
        buf.put_u32(opaque);
        if let Some(len) = pad_len {
            buf.extend_from_slice(&pad_frame(len));
        }
        Some(buf.freeze())
    }

    fn preface(&self) -> Option<Bytes> {
        match &self.role {
            Role::Client(_) => None,
            Role::Server {
                scheme,
                send_scheme,
            } => Some(settings_frame(
                MAX_STREAMS,
                send_scheme.then_some(scheme.as_ref()),
            )),
        }
    }

    fn alert(&self, alert: Alert, text: &str) -> Option<Bytes> {
        Some(alert_frame(alert, text))
    }

    fn go_away(&self, last_id: u32, alert: Alert) -> Option<Bytes> {
        Some(go_away_frame(last_id, alert))
    }

    fn max_streams(&self) -> usize {
        MAX_STREAMS.into()
    }

    fn strict_streams(&self) -> bool {
        true
    }

    fn confirms(&self) -> bool {
        matches!(self.role, Role::Client(_))
    }

    fn decoder(&self, _server: bool) -> Box<dyn Decoder> {
        Box::new(SailDecoder {
            framing: Framing::default(),
            client: match &self.role {
                Role::Client(cell) => Some(cell.clone()),
                Role::Server { .. } => None,
            },
            settled: false,
        })
    }

    fn shaper(&self) -> Option<Box<dyn Shaper>> {
        let initial_done = match &self.role {
            Role::Client(cell) => initial_done_at(cell.read().ok()?.as_ref(), 1),
            Role::Server { scheme, .. } => initial_done_at(scheme, 1),
        };
        Some(Box::new(Padder {
            role: self.role.clone(),
            // The prelude was the client's write 0, and the server's own
            // first write, its SETTINGS, is its 1 as well: the two pad
            // alike.
            next_pkt: 1,
            initial_done,
            warm_left: 0,
        }))
    }
}

struct SailDecoder {
    framing: Framing,
    /// A client's: where SETTINGS' scheme goes. `None` on a server.
    client: Option<PaddingCell>,
    /// A client's: SETTINGS, which come first and once, have come.
    settled: bool,
}

fn protocol_error(why: String) -> io::Error {
    violation(Alert::Protocol, why)
}

/// What an ALERT's text says, for logs: valid UTF-8, no control
/// characters, no longer than `MAX_ALERT_TEXT`.
fn shown(text: &[u8]) -> String {
    String::from_utf8_lossy(&text[..text.len().min(MAX_ALERT_TEXT)])
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

impl SailDecoder {
    /// A client's reading of the server's SETTINGS `body`.
    fn settings(&mut self, mut body: Bytes) -> io::Result<Event> {
        let Some(cell) = &self.client else {
            return Err(protocol_error("sail: SETTINGS from a client".into()));
        };
        if self.settled {
            return Err(protocol_error("sail: a second SETTINGS".into()));
        }
        self.settled = true;
        let mut max_streams = None;
        while body.has_remaining() {
            if body.remaining() < 3 {
                return Err(protocol_error("sail: a SETTINGS entry cut short".into()));
            }
            let key = body.get_u8();
            let len = usize::from(body.get_u16());
            if body.remaining() < len {
                return Err(protocol_error("sail: a SETTINGS entry cut short".into()));
            }
            let value = body.split_to(len);
            match key {
                SETTING_MAX_STREAMS => {
                    let value: [u8; 2] = value[..].try_into().map_err(|_| {
                        protocol_error(format!("sail: max_streams of {} bytes", len))
                    })?;
                    max_streams = Some(u32::from(u16::from_be_bytes(value)));
                }
                // A scheme that does not read, or asks too much, is not
                // taken: the client keeps the one it has.
                SETTING_SCHEME => {
                    if let Some(scheme) = PaddingScheme::parse(&value) {
                        if let Ok(mut held) = cell.write() {
                            *held = Arc::new(scheme);
                        }
                    }
                }
                SETTING_FEATURES if len != 4 => {
                    return Err(protocol_error(format!("sail: features of {} bytes", len)));
                }
                _ => {}
            }
        }
        Ok(Event::Settings { max_streams })
    }
}

impl Decoder for SailDecoder {
    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<Option<Event>> {
        loop {
            if let Some(next) = self.framing.next(buf) {
                return Ok(next);
            }
            let Some(&kind) = buf.first() else {
                return Ok(None);
            };
            if self.client.is_some() && !self.settled && kind != FRAME_SETTINGS {
                return Err(protocol_error(format!(
                    "sail: the server's first frame is of type {}, not SETTINGS",
                    kind
                )));
            }
            if kind > LAST_EXTENSION {
                return Err(protocol_error(format!(
                    "sail: reserved frame type {}",
                    kind
                )));
            }
            if kind > LAST_CORE {
                if buf.len() < 3 {
                    return Ok(None);
                }
                let len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                buf.advance(3);
                self.framing.skip(len);
                continue;
            }
            let len = match kind {
                FRAME_SYN | FRAME_FIN | FRAME_RST | FRAME_PAD => 3,
                FRAME_DATA => DATA_HEADER,
                FRAME_WINDOW => 7,
                FRAME_PING => 6,
                FRAME_GOAWAY => 4,
                // Read whole, body and all.
                FRAME_SETTINGS if buf.len() >= 3 => {
                    3 + usize::from(u16::from_be_bytes([buf[1], buf[2]]))
                }
                FRAME_ALERT if buf.len() >= 4 => {
                    4 + usize::from(u16::from_be_bytes([buf[2], buf[3]]))
                }
                FRAME_SETTINGS | FRAME_ALERT => return Ok(None),
                kind => return Err(protocol_error(format!("sail: unknown frame type {}", kind))),
            };
            if buf.len() < len {
                return Ok(None);
            }
            let mut header = buf.split_to(len).freeze();
            header.advance(1);
            match kind {
                FRAME_PING => {
                    let ack = header.get_u8() != 0;
                    let opaque = header.get_u32();
                    let event = if ack {
                        Event::Pong(opaque)
                    } else {
                        Event::Ping(opaque)
                    };
                    self.framing.frame(&[event], None, &[]);
                }
                FRAME_PAD => self.framing.skip(usize::from(header.get_u16())),
                FRAME_SETTINGS => {
                    header.advance(2);
                    let event = self.settings(header)?;
                    self.framing.frame(&[event], None, &[]);
                }
                FRAME_GOAWAY => {
                    let last_id = u32::from(header.get_u16());
                    // The code says why, for the sender's logs; what the
                    // receiver does is the same whatever it is.
                    let _code = header.get_u8();
                    self.framing
                        .frame(&[Event::GoAwayAfter(last_id)], None, &[]);
                }
                FRAME_ALERT => {
                    let code = header.get_u8();
                    header.advance(2);
                    let why = format!(
                        "sail: the peer closed the session: {} ({}): {}",
                        Alert::describe(code),
                        code,
                        shown(&header)
                    );
                    self.framing.frame(&[Event::Close(why)], None, &[]);
                }
                _ => {
                    let id = u32::from(header.get_u16());
                    match kind {
                        FRAME_SYN => self.framing.frame(&[Event::Open(id)], None, &[]),
                        FRAME_DATA => {
                            let len = usize::from(header.get_u16());
                            if len > MAX_DATA {
                                return Err(protocol_error(format!(
                                    "sail: a DATA frame of {}",
                                    len
                                )));
                            }
                            self.framing.frame(&[], Some((id, len)), &[]);
                        }
                        FRAME_FIN => self.framing.frame(&[Event::Fin(id)], None, &[]),
                        FRAME_WINDOW => {
                            let delta = header.get_u32();
                            self.framing.frame(&[Event::Window(id, delta)], None, &[]);
                        }
                        _ => self.framing.frame(&[Event::Reset(id)], None, &[]),
                    }
                }
            }
        }
    }
}

/// Pads a session's first writes as its scheme says, and re-arms a short
/// burst when a new stream opens on an idle warm session (`pkt >= stop`),
/// with PAD frames that any Wire v1 receiver skips unconditionally.
struct Padder {
    role: Role,
    next_pkt: u32,
    initial_done: bool,
    warm_left: u8,
}

impl Padder {
    fn scheme(&self) -> Option<Arc<PaddingScheme>> {
        match &self.role {
            Role::Client(cell) => cell.read().ok().map(|s| s.clone()),
            Role::Server { scheme, .. } => Some(scheme.clone()),
        }
    }
}

fn scheme_has_padding(scheme: &PaddingScheme) -> bool {
    scheme.stop() > 0 && (0..scheme.stop()).any(|pkt| !scheme.sizes(pkt).is_empty())
}

fn initial_done_at(scheme: &PaddingScheme, next_pkt: u32) -> bool {
    next_pkt >= scheme.stop() || !(next_pkt..scheme.stop()).any(|pkt| !scheme.sizes(pkt).is_empty())
}

fn warm_burst_size(step: u8) -> Size {
    let (min, max) = match step {
        0 => (100usize, 400usize),
        _ => (500usize, 1000usize),
    };
    Size::Record(rand::Rng::gen_range(&mut rand::thread_rng(), min..max))
}

impl Shaper for Padder {
    fn active(&mut self) -> bool {
        if !self.initial_done {
            let Some(scheme) = self.scheme() else {
                self.initial_done = true;
                return self.warm_left > 0;
            };
            if initial_done_at(&scheme, self.next_pkt) {
                self.initial_done = true;
            }
        }
        !self.initial_done || self.warm_left > 0
    }

    fn on_stream_open(&mut self) {
        let Some(scheme) = self.scheme() else {
            self.initial_done = true;
            return;
        };
        if initial_done_at(&scheme, self.next_pkt) {
            self.initial_done = true;
        }
        if self.initial_done && scheme_has_padding(&scheme) {
            self.warm_left = WARM_BURST_WRITES;
        }
    }

    fn shape(&mut self, write: BytesMut) -> Vec<BytesMut> {
        if !self.initial_done {
            let pkt = self.next_pkt;
            self.next_pkt = self.next_pkt.saturating_add(1);
            if let Some(scheme) = self.scheme() {
                if pkt < scheme.stop() {
                    if self.next_pkt >= scheme.stop() {
                        self.initial_done = true;
                    }
                    return pad(write, &scheme.sizes(pkt));
                }
            }
            self.initial_done = true;
        }
        if self.warm_left > 0 {
            // Keep steady-state full MAX_DATA records unsplit while busy
            // sessions pad opening writes of newly opened streams.
            if write.len() >= TLS_RECORD {
                return vec![write];
            }
            let step = WARM_BURST_WRITES - self.warm_left;
            self.warm_left -= 1;
            return pad(write, &[warm_burst_size(step)]);
        }
        vec![write]
    }
}

/// The records `unit` is written in: payload first, padded out with PAD
/// frames where the payload runs short, as AnyTLS pads with waste frames.
fn pad(mut unit: BytesMut, sizes: &[Size]) -> Vec<BytesMut> {
    let mut records = Vec::new();
    for size in sizes {
        let record = match *size {
            Size::Check if unit.is_empty() => break,
            Size::Check => continue,
            Size::Record(n) => n,
        };
        let remaining = unit.len();
        if remaining > record {
            records.push(unit.split_to(record));
        } else if remaining > 0 {
            if record >= remaining + PAD_HEADER {
                unit.extend_from_slice(&pad_frame(record - remaining));
            }
            records.push(unit.split());
        } else {
            records.push(pad_frame(record));
        }
    }
    if !unit.is_empty() {
        records.push(unit);
    }
    records
}

/// The first 8 bytes of the SHA-256 of a scheme's text: what a client's
/// prelude names, and a server compares with its own.
pub(crate) fn digest(scheme: &PaddingScheme) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(scheme.raw());
    hash[..8].try_into().expect("8 of 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;

    fn client() -> (Sail, PaddingCell) {
        let cell: PaddingCell = Arc::new(RwLock::new(Arc::new(default_scheme())));
        (
            Sail {
                role: Role::Client(cell.clone()),
            },
            cell,
        )
    }

    fn server(send_scheme: bool) -> Sail {
        Sail {
            role: Role::server(Arc::new(default_scheme()), send_scheme),
        }
    }

    fn decode_all(decoder: &mut dyn Decoder, bytes: &[u8]) -> io::Result<Vec<Event>> {
        let mut buf = BytesMut::from(bytes);
        let mut events = Vec::new();
        while let Some(event) = decoder.decode(&mut buf)? {
            events.push(event);
        }
        assert!(buf.is_empty(), "left undecoded: {:?}", buf);
        Ok(events)
    }

    /// The alert a decoding failure carries.
    fn alert_of(e: &io::Error) -> Option<Alert> {
        e.get_ref()
            .and_then(|i| i.downcast_ref::<crate::transport::muxcore::Violation>())
            .map(|v| v.alert)
    }

    /// The SETTINGS a server without a scheme to send sends.
    fn plain_settings() -> Bytes {
        settings_frame(MAX_STREAMS, None)
    }

    /// A full DATA frame and its header are one TLS record, exactly.
    #[test]
    fn a_full_data_frame_is_one_tls_record() {
        assert_eq!(MAX_DATA + DATA_HEADER, 16384);
        let (codec, _) = client();
        assert_eq!(codec.max_data(), MAX_DATA);
        let frame = codec.data(1, &vec![7; MAX_DATA]);
        assert_eq!(frame.len(), TLS_RECORD);
        // More is cut into frames of that size.
        let frame = codec.data(1, &vec![7; MAX_DATA + 1]);
        assert_eq!(frame.len(), TLS_RECORD + DATA_HEADER + 1);
    }

    /// The frames, byte for byte.
    #[test]
    fn literal_frames() {
        let (codec, _) = client();
        assert_eq!(
            &codec.open(3, b"hi")[..],
            [0, 0, 3, 1, 0, 3, 0, 2, b'h', b'i']
        );
        assert_eq!(&codec.fin(3)[..], [2, 0, 3]);
        assert_eq!(&codec.reset(3)[..], [4, 0, 3]);
        assert_eq!(
            &codec.window_update(3, 9).unwrap()[..],
            [3, 0, 3, 0, 0, 0, 9]
        );
        let ping = codec.ping(true, 5).unwrap();
        assert_eq!(&ping[..6], [5, 1, 0, 0, 0, 5]);
        assert!(ping.len() >= 6 + 16 && ping.len() <= 6 + 96);
        assert_eq!(ping[6], FRAME_PAD);
        // With stop=0, PING carries no extra PAD frame.
        let unpadded = Sail {
            role: Role::server(
                Arc::new(PaddingScheme::parse_strict("stop=0").unwrap()),
                false,
            ),
        };
        assert_eq!(&unpadded.ping(true, 5).unwrap()[..], [5, 1, 0, 0, 0, 5]);
        let pad = pad_frame(10);
        assert_eq!(pad.len(), 10);
        assert_eq!(&pad[..3], [6, 0, 7]);
        // Status Busy, then the reset.
        assert_eq!(&codec.refuse(3)[..], [1, 0, 3, 0, 1, 5, 4, 0, 3]);

        // max_streams 64, features 0.
        assert_eq!(
            &plain_settings()[..],
            [7, 0, 12, 1, 0, 2, 0x00, 0x40, 3, 0, 4, 0, 0, 0, 0]
        );
        let scheme = PaddingScheme::parse_strict("stop=1\n0=1-2").unwrap();
        let mut want = vec![7, 0, 27, 1, 0, 2, 0, 64, 2, 0, 12];
        want.extend_from_slice(b"stop=1\n0=1-2");
        want.extend_from_slice(&[3, 0, 4, 0, 0, 0, 0]);
        assert_eq!(&settings_frame(64, Some(&scheme))[..], want);

        assert_eq!(
            &codec.go_away(0x1234, Alert::ShuttingDown).unwrap()[..],
            [8, 0x12, 0x34, 4]
        );
        assert_eq!(
            &codec.alert(Alert::FlowControl, "too much").unwrap()[..],
            [9, 2, 0, 8, b't', b'o', b'o', b' ', b'm', b'u', b'c', b'h']
        );
        // Cut to its bound, where a character begins.
        let long = "é".repeat(MAX_ALERT_TEXT);
        let alert = alert_frame(Alert::Internal, &long);
        assert_eq!(alert.len(), 4 + MAX_ALERT_TEXT);
        assert!(std::str::from_utf8(&alert[4..]).is_ok());
    }

    /// A server's preface is its SETTINGS, with its scheme only where the
    /// client holds another; a client has none.
    #[test]
    fn only_a_server_has_a_preface() {
        let (codec, _) = client();
        assert!(codec.preface().is_none());
        assert_eq!(server(false).preface().unwrap(), plain_settings());
        let with = server(true).preface().unwrap();
        assert_eq!(with[0], FRAME_SETTINGS);
        assert!(with
            .windows(DEFAULT_SCHEME.len())
            .any(|w| w == DEFAULT_SCHEME.as_bytes()));
    }

    /// PAD and extension frames are skipped, wherever they fall; frames
    /// around them come through.
    #[test]
    fn pad_and_extensions_are_skipped() {
        let (codec, _) = client();
        let mut bytes = BytesMut::new();
        bytes.extend_from_slice(&codec.open(1, b""));
        bytes.extend_from_slice(&pad_frame(40));
        bytes.extend_from_slice(&[0x40, 0, 3, 1, 2, 3]);
        bytes.extend_from_slice(&codec.data(1, b"abc"));
        bytes.extend_from_slice(&pad_frame(3));
        bytes.extend_from_slice(&[0x7f, 0, 0]);
        bytes.extend_from_slice(&codec.fin(1));
        let events = decode_all(&mut *server(false).decoder(true), &bytes).unwrap();
        assert_eq!(
            events,
            [
                Event::Open(1),
                Event::Data(1, Bytes::from_static(b"abc")),
                Event::Fin(1)
            ]
        );
    }

    /// Unknown core types, reserved types, a DATA frame past the bound,
    /// SETTINGS from a client, anything but SETTINGS first from a server,
    /// and a second SETTINGS end the session as protocol errors.
    #[test]
    fn what_is_not_a_frame_fails_closed() {
        let srv = server(false);
        for bad in [
            &[0x0a, 0, 1][..],
            &[0x3f, 0, 1],
            &[0x80, 0, 0],
            &[0xff, 0, 0],
        ] {
            let e = decode_all(&mut *srv.decoder(true), bad).unwrap_err();
            assert_eq!(alert_of(&e), Some(Alert::Protocol), "{:?}", bad);
        }
        let mut too_long = vec![FRAME_DATA, 0, 1];
        too_long.extend_from_slice(&((MAX_DATA + 1) as u16).to_be_bytes());
        assert!(decode_all(&mut *srv.decoder(true), &too_long).is_err());
        assert!(decode_all(&mut *srv.decoder(true), &plain_settings()).is_err());

        let (codec, _) = client();
        let e = decode_all(&mut *codec.decoder(false), &codec.ping(false, 1).unwrap()).unwrap_err();
        assert!(e.to_string().contains("not SETTINGS"), "{}", e);
        // An HTTP answer from a fallback web server is not SETTINGS.
        assert!(decode_all(&mut *codec.decoder(false), b"HTTP/1.1 400").is_err());
        let mut twice = plain_settings().to_vec();
        twice.extend_from_slice(&plain_settings());
        assert!(decode_all(&mut *codec.decoder(false), &twice).is_err());
        // Reserved types fail on a client as well, SETTINGS come.
        let mut reserved = plain_settings().to_vec();
        reserved.extend_from_slice(&[0x90, 0, 0]);
        assert!(decode_all(&mut *codec.decoder(false), &reserved).is_err());
    }

    /// A client reads SETTINGS in pieces: its max_streams come out, and
    /// it takes the scheme they carry; one that does not parse leaves its
    /// own, unknown keys are ignored, and entries cut short fail.
    #[test]
    fn a_client_reads_the_servers_settings() {
        let (codec, cell) = client();
        let new = PaddingScheme::parse_strict("stop=2\n0=30-30\n1=100-100").unwrap();
        let frame = settings_frame(64, Some(&new));
        let mut decoder = codec.decoder(false);
        let mut buf = BytesMut::new();
        let mut events = Vec::new();
        for byte in frame.iter() {
            buf.put_u8(*byte);
            while let Some(event) = decoder.decode(&mut buf).unwrap() {
                events.push(event);
            }
        }
        assert_eq!(
            events,
            [Event::Settings {
                max_streams: Some(64)
            }]
        );
        assert_eq!(cell.read().unwrap().raw(), new.raw());

        let mut garbage = BytesMut::new();
        garbage.put_u8(FRAME_SETTINGS);
        garbage.put_u16(8 + 4);
        put_entry(&mut garbage, SETTING_SCHEME, b"nope!");
        put_entry(&mut garbage, 0x7e, b"x");
        assert_eq!(
            decode_all(&mut *codec.decoder(false), &garbage).unwrap(),
            [Event::Settings { max_streams: None }]
        );
        assert_eq!(cell.read().unwrap().raw(), new.raw());

        for bad in [
            &[7u8, 0, 2, 1, 0][..],
            &[7, 0, 5, 1, 0, 3, 0, 0],
            &[7, 0, 4, 1, 0, 1, 9],
            &[7, 0, 5, 3, 0, 2, 0, 0],
        ] {
            let e = decode_all(&mut *codec.decoder(false), bad).unwrap_err();
            assert_eq!(alert_of(&e), Some(Alert::Protocol), "{:?}", bad);
        }
    }

    /// GOAWAY and ALERT read back as the session's events; an ALERT's
    /// text is shown without its control characters.
    #[test]
    fn go_away_and_alert_read_back() {
        let (codec, _) = client();
        let mut bytes = plain_settings().to_vec();
        bytes.extend_from_slice(&go_away_frame(7, Alert::Normal));
        bytes.extend_from_slice(&alert_frame(Alert::ShuttingDown, "bye\nnow"));
        let events = decode_all(&mut *codec.decoder(false), &bytes).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[1], Event::GoAwayAfter(7));
        let Event::Close(why) = &events[2] else {
            panic!("{:?}", events[2]);
        };
        assert!(why.contains("shutting down (4): bye now"), "{}", why);
    }

    /// A padded write comes out as the scheme's records, and decodes to
    /// what was written.
    #[test]
    fn writes_are_padded_to_the_schemes_sizes() {
        let scheme =
            PaddingScheme::parse_strict("stop=3\n0=30-30\n1=200-200\n2=50-50,c,60-60").unwrap();
        let codec = Sail {
            role: Role::server(Arc::new(scheme), false),
        };
        let mut shaper = codec.shaper().unwrap();
        // Write 1, the server's SETTINGS, padded to 200.
        let settings = BytesMut::from(&codec.preface().unwrap()[..]);
        let records = shaper.shape(settings);
        assert_eq!(records.iter().map(|r| r.len()).collect::<Vec<_>>(), [200]);
        // Write 2: 50, a check (more is left), 60.
        let second = BytesMut::from(&codec.data(1, &[1; 70])[..]);
        let records = shaper.shape(second);
        assert_eq!(
            records.iter().map(|r| r.len()).collect::<Vec<_>>(),
            [50, 60]
        );
        assert!(!shaper.active());
        let third = BytesMut::from(&codec.data(1, b"x")[..]);
        assert_eq!(shaper.shape(third).len(), 1);
        assert!(!shaper.active());

        // A client reads the padded SETTINGS, then stream data.
        let (client, _) = client();
        let mut all = BytesMut::new();
        all.extend_from_slice(
            &pad(
                BytesMut::from(&codec.preface().unwrap()[..]),
                &[Size::Record(200)],
            )
            .concat(),
        );
        all.extend_from_slice(&codec.data(1, b"hello"));
        let events = decode_all(&mut *client.decoder(false), &all).unwrap();
        assert_eq!(
            events,
            [
                Event::Settings {
                    max_streams: Some(MAX_STREAMS.into())
                },
                Event::Data(1, Bytes::from_static(b"hello"))
            ]
        );
    }

    /// Sail/1's default scheme widens packet 0 to 16..96 while leaving
    /// AnyTLS's reference default scheme and digests untouched.
    #[test]
    fn default_scheme_widens_packet_zero_without_changing_anytls() {
        let sail = default_scheme();
        assert_eq!(sail.stop(), 8);
        assert_eq!(digest(&sail), DEFAULT_DIGEST);
        // No fixed-length `n-n` entries remain in Sail/1's default scheme.
        for line in DEFAULT_SCHEME.lines().skip(1) {
            let rhs = line.split_once('=').map(|(_, r)| r).unwrap_or("");
            for part in rhs.split(',') {
                if let Some((lo, hi)) = part.split_once('-') {
                    assert_ne!(lo, hi, "fixed-length entry in DEFAULT_SCHEME: {part}");
                }
            }
        }

        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            let pad = sail.auth_padding();
            assert!((16..=96).contains(&pad), "prelude pad out of range: {pad}");
            seen.insert(pad);
        }
        assert!(seen.len() > 1, "prelude pad did not vary: {seen:?}");

        let anytls = PaddingScheme::default_scheme();
        assert_eq!(anytls.stop(), 8);
        assert_eq!(anytls.md5(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(anytls.auth_padding(), 30);
        assert_eq!(
            digest(&anytls),
            [0xd2, 0x11, 0x90, 0x76, 0x81, 0x24, 0xde, 0xf9]
        );
        assert_ne!(digest(&sail), digest(&anytls));
    }

    /// Opening a stream on an idle warm session arms a 3-write padding
    /// burst that decodes cleanly on any Wire v1 peer and then returns to
    /// zero-overhead unshaped writes; disabled or empty schemes never arm.
    #[test]
    fn idle_warm_open_arms_three_writes_and_returns_to_unshaped() {
        let scheme = PaddingScheme::parse_strict("stop=3\n0=16-96\n1=180-180\n2=90-90").unwrap();
        let codec = Sail {
            role: Role::server(Arc::new(scheme), false),
        };
        let mut shaper = codec.shaper().unwrap();

        // While initial writes remain, a stream-open signal does not override
        // the initial scheme schedule.
        assert_eq!(
            shaper.shape(BytesMut::from(&codec.data(1, b"init1")[..]))[0].len(),
            180
        );
        shaper.on_stream_open();
        assert_eq!(
            shaper.shape(BytesMut::from(&codec.data(1, b"init2")[..]))[0].len(),
            90
        );
        assert!(!shaper.active());

        let mut step0_lens = std::collections::BTreeSet::new();
        let mut step1_lens = std::collections::BTreeSet::new();
        let mut step2_splits = std::collections::BTreeSet::new();
        let inner_hello = vec![0x16u8; 1971];

        for _ in 0..32 {
            shaper.on_stream_open();
            assert!(shaper.active());

            let syn = shaper.shape(BytesMut::from(&codec.open(2, b"")[..]));
            assert_eq!(syn.len(), 1);
            assert!((100..400).contains(&syn[0].len()));
            step0_lens.insert(syn[0].len());

            // A concurrent full MAX_DATA record during the burst stays unsplit
            // and does not consume the new stream's burst budget.
            let concurrent_bulk =
                shaper.shape(BytesMut::from(&codec.data(1, &vec![0x5a; MAX_DATA])[..]));
            assert_eq!(concurrent_bulk.len(), 1);
            assert_eq!(concurrent_bulk[0].len(), TLS_RECORD);

            assert!(shaper.active());
            let hdr = shaper.shape(BytesMut::from(
                &codec.data(2, &[1, 1, 127, 0, 0, 1, 1, 187])[..],
            ));
            assert_eq!(hdr.len(), 1);
            assert!((500..1000).contains(&hdr[0].len()));
            step1_lens.insert(hdr[0].len());

            assert!(shaper.active());
            let hello = shaper.shape(BytesMut::from(&codec.data(2, &inner_hello)[..]));
            assert_eq!(hello.len(), 2);
            assert!((500..1000).contains(&hello[0].len()));
            step2_splits.insert(hello[0].len());

            // Exhausted: bulk MAX_DATA frames go out unshaped in one record.
            assert!(!shaper.active());
            let bulk = shaper.shape(BytesMut::from(&codec.data(2, &vec![0xa5; MAX_DATA])[..]));
            assert_eq!(bulk.len(), 1);
            assert_eq!(bulk[0].len(), TLS_RECORD);

            let mut wire = BytesMut::new();
            for group in [&syn, &hdr, &hello] {
                for rec in group {
                    wire.extend_from_slice(rec);
                }
            }
            let events = decode_all(&mut *codec.decoder(true), &wire).unwrap();
            assert_eq!(
                events,
                [
                    Event::Open(2),
                    Event::Data(2, Bytes::from_static(&[1, 1, 127, 0, 0, 1, 1, 187])),
                    Event::Data(2, Bytes::from(inner_hello.clone())),
                ]
            );
        }
        assert!(step0_lens.len() > 1);
        assert!(step1_lens.len() > 1);
        assert!(step2_splits.len() > 1);

        // Disabled (stop=0) or empty schemes never arm initial or warm bursts.
        for disabled in [
            PaddingScheme::parse_strict("stop=0").unwrap(),
            PaddingScheme::parse_strict("stop=0\n0=16-96").unwrap(),
            PaddingScheme::parse(b"stop=4").unwrap(),
        ] {
            let off = Sail {
                role: Role::server(Arc::new(disabled), false),
            };
            let mut s = off.shaper().unwrap();
            assert!(!s.active());
            s.on_stream_open();
            assert!(!s.active());
        }
    }
}
