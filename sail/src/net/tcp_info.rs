//! Linux's `struct tcp_info` (include/uapi/linux/tcp.h), read by byte
//! offset: a kernel fills as much of it as it knows and says how much, and
//! libc's definitions end at different fields on different targets.

/// What sail reads of `tcp_info`; a field past what the kernel filled is
/// `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TcpInfo {
    pub unacked: u32,
    pub rtt: u32,
    pub rttvar: u32,
    pub snd_cwnd: u32,
    pub total_retrans: u32,
    /// Linux 4.1.
    pub bytes_acked: Option<u64>,
    pub bytes_received: Option<u64>,
    /// Linux 4.2.
    pub segs_out: Option<u32>,
    /// Linux 4.6.
    pub notsent_bytes: Option<u32>,
    pub min_rtt: Option<u32>,
    /// Linux 4.9, with the flag of whether it was taken app-limited.
    pub delivery_rate: Option<u64>,
    pub delivery_rate_app_limited: Option<bool>,
    /// Linux 4.10, microseconds.
    pub busy_time: Option<u64>,
    pub rwnd_limited: Option<u64>,
    pub sndbuf_limited: Option<u64>,
}

/// The byte offsets of the fields, as the UAPI header lays them out.
const FLAGS: usize = 7;
const UNACKED: usize = 24;
const RTT: usize = 68;
const RTTVAR: usize = 72;
const SND_CWND: usize = 80;
const TOTAL_RETRANS: usize = 100;
const BYTES_ACKED: usize = 120;
const BYTES_RECEIVED: usize = 128;
const SEGS_OUT: usize = 136;
const NOTSENT_BYTES: usize = 144;
const MIN_RTT: usize = 148;
const DELIVERY_RATE: usize = 160;
const BUSY_TIME: usize = 168;
const RWND_LIMITED: usize = 176;
const SNDBUF_LIMITED: usize = 184;
/// The end of `tcpi_sndbuf_limited`, the last field read.
pub(crate) const LEN: usize = 192;

/// The fields of `buf`, the part of `tcp_info` a kernel filled: none if it
/// ends before `tcpi_total_retrans`.
pub(crate) fn parse(buf: &[u8]) -> Option<TcpInfo> {
    let u32_at = |at: usize| {
        buf.get(at..at + 4)
            .map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
    };
    let u64_at = |at: usize| {
        buf.get(at..at + 8)
            .map(|b| u64::from_ne_bytes(b.try_into().unwrap()))
    };
    let delivery_rate = u64_at(DELIVERY_RATE);
    let limited = buf.len() >= LEN;
    Some(TcpInfo {
        unacked: u32_at(UNACKED)?,
        rtt: u32_at(RTT)?,
        rttvar: u32_at(RTTVAR)?,
        snd_cwnd: u32_at(SND_CWND)?,
        total_retrans: u32_at(TOTAL_RETRANS)?,
        bytes_acked: u64_at(BYTES_ACKED),
        bytes_received: u64_at(BYTES_RECEIVED),
        segs_out: u32_at(SEGS_OUT),
        notsent_bytes: u32_at(NOTSENT_BYTES),
        // ~0 until a round trip has been measured.
        min_rtt: u32_at(MIN_RTT).filter(|&rtt| rtt != u32::MAX),
        delivery_rate,
        // The bit is there from 4.9, as the rate is.
        delivery_rate_app_limited: delivery_rate.map(|_| buf[FLAGS] & 1 != 0),
        busy_time: limited.then(|| u64_at(BUSY_TIME)).flatten(),
        rwnd_limited: limited.then(|| u64_at(RWND_LIMITED)).flatten(),
        sndbuf_limited: limited.then(|| u64_at(SNDBUF_LIMITED)).flatten(),
    })
}

/// `fd`'s `tcp_info`; none if the kernel does not answer.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn read(fd: &impl std::os::unix::io::AsRawFd) -> Option<TcpInfo> {
    let mut buf = [0u8; LEN];
    let mut len = LEN as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if ret != 0 {
        return None;
    }
    parse(&buf[..(len as usize).min(LEN)])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `tcp_info` of `len` bytes, each field read set to a value of its
    /// own, the app-limited bit set.
    fn filled(len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; LEN];
        buf[FLAGS] = 1;
        let mut put32 = |at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        put32(UNACKED, 4);
        put32(RTT, 15_000);
        put32(RTTVAR, 16_000);
        put32(SND_CWND, 18);
        put32(TOTAL_RETRANS, 23);
        put32(SEGS_OUT, 136);
        put32(NOTSENT_BYTES, 144);
        put32(MIN_RTT, 148);
        let mut put64 = |at: usize, v: u64| buf[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        put64(BYTES_ACKED, 120 << 32);
        put64(BYTES_RECEIVED, 128 << 32);
        put64(DELIVERY_RATE, 160 << 32);
        put64(BUSY_TIME, 168);
        put64(RWND_LIMITED, 176);
        put64(SNDBUF_LIMITED, 184);
        buf.truncate(len);
        buf
    }

    #[test]
    fn the_offsets_are_the_uapi_layout() {
        // The words after the eight one-byte fields, as the header numbers
        // them, and the 64-bit fields after them.
        assert_eq!(UNACKED, 8 + 4 * 4);
        assert_eq!(RTT, 8 + 4 * 15);
        assert_eq!(RTTVAR, 8 + 4 * 16);
        assert_eq!(SND_CWND, 8 + 4 * 18);
        assert_eq!(TOTAL_RETRANS, 8 + 4 * 23);
        assert_eq!(BYTES_ACKED, 8 + 4 * 24 + 8 * 2);
        assert_eq!(SEGS_OUT, 8 + 4 * 24 + 8 * 4);
        #[cfg(target_os = "linux")]
        {
            // glibc's and musl's struct reaches at least to the 4.2 fields.
            assert_eq!(
                std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans),
                TOTAL_RETRANS
            );
        }
    }

    #[test]
    fn each_kernel_s_length_fills_its_fields() {
        // Before tcpi_total_retrans: nothing to read.
        assert_eq!(parse(&filled(100)), None);

        let base = TcpInfo {
            unacked: 4,
            rtt: 15_000,
            rttvar: 16_000,
            snd_cwnd: 18,
            total_retrans: 23,
            ..Default::default()
        };
        // 3.15: up to the pacing rates.
        assert_eq!(parse(&filled(120)), Some(base));
        // 4.1: the byte counters.
        let v4_1 = TcpInfo {
            bytes_acked: Some(120 << 32),
            bytes_received: Some(128 << 32),
            ..base
        };
        assert_eq!(parse(&filled(136)), Some(v4_1));
        // 4.2: the segment counters.
        let v4_2 = TcpInfo {
            segs_out: Some(136),
            ..v4_1
        };
        assert_eq!(parse(&filled(144)), Some(v4_2));
        // 4.6: unsent bytes and the least RTT.
        let v4_6 = TcpInfo {
            notsent_bytes: Some(144),
            min_rtt: Some(148),
            ..v4_2
        };
        assert_eq!(parse(&filled(160)), Some(v4_6));
        // 4.9: the delivery rate, and the bit that goes with it.
        let v4_9 = TcpInfo {
            delivery_rate: Some(160 << 32),
            delivery_rate_app_limited: Some(true),
            ..v4_6
        };
        assert_eq!(parse(&filled(168)), Some(v4_9));
        // A field cut short is not read.
        assert_eq!(parse(&filled(190)), Some(v4_9));
        // 4.10: the limited times.
        let v4_10 = TcpInfo {
            busy_time: Some(168),
            rwnd_limited: Some(176),
            sndbuf_limited: Some(184),
            ..v4_9
        };
        assert_eq!(parse(&filled(LEN)), Some(v4_10));
    }

    #[test]
    fn an_unmeasured_min_rtt_and_a_clear_flag_read_as_such() {
        let mut buf = filled(LEN);
        buf[FLAGS] = 0b10;
        buf[MIN_RTT..MIN_RTT + 4].copy_from_slice(&u32::MAX.to_ne_bytes());
        let info = parse(&buf).unwrap();
        assert_eq!(info.min_rtt, None);
        assert_eq!(info.delivery_rate_app_limited, Some(false));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_connected_socket_reports_its_tcp_info() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let info = read(&client).expect("TCP_INFO");
        assert!(info.snd_cwnd > 0, "{:?}", info);
        assert!(info.bytes_acked.is_some(), "a kernel from 4.1: {:?}", info);
    }
}
