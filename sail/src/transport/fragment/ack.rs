//! Bounded TCP ACK waiting for the directly dialed socket only.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

const MIN_ACK_WAIT: Duration = Duration::from_millis(20);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Owns a duplicate descriptor so closing/replacing the stream can never turn
/// a later probe or NODELAY restoration into an operation on an unrelated fd.
pub(super) struct TcpSocket {
    socket: socket2::Socket,
    restore_nodelay: Option<bool>,
}

impl TcpSocket {
    pub(super) fn of(stream: &tokio::net::TcpStream) -> Option<Self> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            Some(Self {
                socket: socket2::SockRef::from(stream).try_clone().ok()?,
                restore_nodelay: None,
            })
        }
        // In particular, Windows requires a reliably unprivileged ACK query
        // before enabling this optimization. It retains the fixed delay.
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            let _ = stream;
            None
        }
    }

    /// Called only after recognizing a ClientHello to be split into segments,
    /// before handing any of its bytes to TCP.
    pub(super) fn begin(&mut self) -> bool {
        let Ok(previous) = self.socket.nodelay() else {
            return false;
        };
        if self.socket.set_nodelay(true).is_err() {
            return false;
        }
        self.restore_nodelay = Some(previous);
        true
    }

    pub(super) fn acknowledged(&self) -> Option<bool> {
        acknowledged(&self.socket).ok()
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        if let Some(previous) = self.restore_nodelay {
            let _ = self.socket.set_nodelay(previous);
        }
    }
}

/// Starts after the preceding piece has been fully written and flushed.
/// A short ACK or unavailable probe falls back to the original deadline,
/// not an additional full delay after time already spent probing.
pub(super) struct AckWait {
    started: Instant,
    deadline: Instant,
    wake: Pin<Box<Sleep>>,
    interval: Duration,
    probing: bool,
}

impl AckWait {
    pub(super) fn new(delay: Duration) -> Self {
        let started = Instant::now();
        Self {
            started,
            deadline: started + delay,
            wake: Box::pin(tokio::time::sleep_until(started)),
            interval: Duration::from_millis(1),
            probing: delay >= MIN_ACK_WAIT,
        }
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut acknowledged: impl FnMut() -> Option<bool>,
    ) -> Poll<()> {
        loop {
            futures::ready!(self.wake.as_mut().poll(cx));
            let now = Instant::now();
            if now >= self.deadline {
                return Poll::Ready(());
            }
            if self.probing {
                match acknowledged() {
                    Some(true) if now - self.started >= MIN_ACK_WAIT => return Poll::Ready(()),
                    Some(false) => {}
                    // Too-fast ACKs may be from a middlebox. An absent/error
                    // probe likewise must not shorten the configured delay.
                    Some(true) | None => self.probing = false,
                }
            }
            let next = if self.probing {
                let next = (now + self.interval).min(self.deadline);
                self.interval = (self.interval * 2).min(MAX_POLL_INTERVAL);
                next
            } else {
                self.deadline
            };
            self.wake.as_mut().reset(next);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn tcp_info(socket: &socket2::Socket, option: libc::c_int, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `socket` owns the fd for the duration of the call; `buf` is
    // writable for `len` bytes and getsockopt only borrows both pointers.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok((len as usize).min(buf.len()))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn acknowledged(socket: &socket2::Socket) -> io::Result<bool> {
    // Linux UAPI tcp_info is append-only. Reading its byte prefix also works
    // on Android libc versions without a Rust tcp_info type. The kernel's
    // returned length tells whether tcpi_notsent_bytes is available; without
    // it we cannot distinguish an ACK from bytes still waiting to be sent.
    let mut info = [0u8; 148];
    let len = tcp_info(socket, libc::TCP_INFO, &mut info)?;
    linux_acknowledged(&info[..len])
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn linux_acknowledged(info: &[u8]) -> io::Result<bool> {
    // include/uapi/linux/tcp.h: tcpi_unacked at 24; tcpi_notsent_bytes at 144.
    let unacked = counter(info, 24)?;
    let notsent = counter(info, 144)?;
    Ok(unacked == 0 && notsent == 0)
}

#[cfg(target_vendor = "apple")]
fn acknowledged(socket: &socket2::Socket) -> io::Result<bool> {
    let mut info = [0u8; std::mem::size_of::<libc::tcp_connection_info>()];
    let len = tcp_info(socket, libc::TCP_CONNECTION_INFO, &mut info)?;
    // Apple's public tcp_connection_info has no tcpi_txunacked field.
    // tcpi_snd_sbbytes includes both queued and in-flight data (tcp.h).
    let offset = std::mem::offset_of!(libc::tcp_connection_info, tcpi_snd_sbbytes);
    Ok(counter(&info[..len], offset)? == 0)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn acknowledged(_: &socket2::Socket) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    test
))]
fn counter(info: &[u8], offset: usize) -> io::Result<u32> {
    let bytes = info
        .get(offset..offset + 4)
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    Ok(u32::from_ne_bytes(bytes.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn slow_ack_shortens_wait_but_fast_unavailable_and_missing_acks_do_not() {
        for acknowledged_after in [Some(0), Some(10), Some(100), Some(900), None] {
            let start = Instant::now();
            let mut wait = AckWait::new(Duration::from_millis(500));
            let mut polls = 0;
            std::future::poll_fn(|cx| {
                wait.poll(cx, || {
                    polls += 1;
                    acknowledged_after
                        .map(|millis| start.elapsed() >= Duration::from_millis(millis))
                })
            })
            .await;
            let elapsed = start.elapsed();
            if acknowledged_after == Some(100) {
                assert!(elapsed >= Duration::from_millis(100));
                assert!(elapsed < Duration::from_millis(120));
            } else {
                assert_eq!(elapsed, Duration::from_millis(500));
            }
            assert!(polls <= 55, "polling must back off rather than spin");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn probe_failure_uses_remaining_fallback_and_short_delays_are_preserved() {
        for delay in [0, 5, 20, 500] {
            let start = Instant::now();
            let mut wait = AckWait::new(Duration::from_millis(delay));
            std::future::poll_fn(|cx| {
                wait.poll(cx, || {
                    (start.elapsed() < Duration::from_millis(100)).then_some(false)
                })
            })
            .await;
            assert_eq!(start.elapsed(), Duration::from_millis(delay));
        }
    }

    #[test]
    fn linux_info_checks_unacked_unsent_and_returned_length() {
        let mut info = [0; 148];
        assert!(linux_acknowledged(&info).unwrap());
        info[24..28].copy_from_slice(&1u32.to_ne_bytes());
        assert!(!linux_acknowledged(&info).unwrap());
        info[24..28].fill(0);
        info[144..148].copy_from_slice(&1u32.to_ne_bytes());
        assert!(!linux_acknowledged(&info).unwrap());
        assert!(linux_acknowledged(&info[..104]).is_err());
        assert!(linux_acknowledged(&info[..27]).is_err());
    }
}
