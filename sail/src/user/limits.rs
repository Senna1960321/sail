//! What `user_limits` sets for a user, and what it shuts the user out for.

use std::fmt;
use std::time::{Duration, SystemTime};

/// How often expiry is checked even when no user is due: the system clock
/// may jump. Chosen as the counts are written, every minute; a connection
/// is refused at once however late the check.
pub(super) const RECHECK: Duration = Duration::from_secs(60);

/// A user's limits; none limits nothing. Made from `Default` and set field
/// by field: fields are added.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// How many connections it may have live at once: TCP connections, UDP
    /// sessions and the streams of multiplexed ones, each one.
    pub max_connections: Option<u32>,
    /// How many of them may be TCP at once: TCP connections and the
    /// streams of multiplexed ones, its UDP sessions not counted. With
    /// `max_connections` too, both apply.
    pub max_tcp_connections: Option<u32>,
    /// How many bytes, up and down together, it may send and receive.
    pub quota_bytes: Option<u64>,
    /// When it may no longer connect.
    pub expire_at: Option<SystemTime>,
    /// Its rate up, what its clients send, in Mbps.
    pub up_mbps: Option<u64>,
    /// Its rate down, what its clients receive, in Mbps.
    pub down_mbps: Option<u64>,
    /// Its rate up and down together, in Mbps: a byte either way passes
    /// when this and the rate its way, where set, both allow it.
    pub total_mbps: Option<u64>,
}

impl Limits {
    /// The limits `user_limits` sets for one user.
    pub fn from_config(limits: &crate::config::UserLimits) -> Self {
        Limits {
            max_connections: limits.max_connections,
            max_tcp_connections: limits.max_tcp_connections,
            quota_bytes: limits.quota_bytes,
            expire_at: limits.expire_at(),
            up_mbps: limits.up_mbps,
            down_mbps: limits.down_mbps,
            total_mbps: limits.total_mbps,
        }
    }

    /// Validates that no numeric limit is set to `Some(0)` (use `None` for
    /// unlimited), matching `config::UserLimits::check`.
    pub fn check(&self, name: &str) -> anyhow::Result<()> {
        let field = |f: &str| format!("user_limits.{}.{}", name, f);
        for (field_name, max) in [
            ("max_connections", self.max_connections),
            ("max_tcp_connections", self.max_tcp_connections),
        ] {
            if max == Some(0) {
                return Err(anyhow::anyhow!(
                    "{}: must be more than 0; leave it out for no limit",
                    field(field_name)
                ));
            }
        }
        for (field_name, mbps) in [
            ("up_mbps", self.up_mbps),
            ("down_mbps", self.down_mbps),
            ("total_mbps", self.total_mbps),
        ] {
            if mbps == Some(0) {
                return Err(anyhow::anyhow!(
                    "{}: must be more than 0; leave it out for no limit",
                    field(field_name)
                ));
            }
        }
        if self.quota_bytes == Some(0) {
            return Err(anyhow::anyhow!(
                "{}: must be more than 0; leave it out for no limit",
                field("quota_bytes")
            ));
        }
        Ok(())
    }
}

/// What shuts a user out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status(u8);

impl Status {
    /// Over its quota.
    pub const EXHAUSTED: u8 = 1;
    /// Past its expiry.
    pub const EXPIRED: u8 = 2;

    pub fn from_bits(bits: u8) -> Self {
        Status(bits)
    }

    pub fn active(self) -> bool {
        self.0 == 0
    }

    pub fn exhausted(self) -> bool {
        self.0 & Self::EXHAUSTED != 0
    }

    pub fn expired(self) -> bool {
        self.0 & Self::EXPIRED != 0
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match (self.exhausted(), self.expired()) {
            (false, false) => f.write_str("active"),
            (true, false) => f.write_str("over its quota"),
            (false, true) => f.write_str("expired"),
            (true, true) => f.write_str("over its quota and expired"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_check_rejects_zero_values() {
        assert!(Limits::default().check("alice").is_ok());
        let valid = Limits {
            max_connections: Some(10),
            max_tcp_connections: Some(5),
            quota_bytes: Some(1024),
            expire_at: None,
            up_mbps: Some(100),
            down_mbps: Some(100),
            total_mbps: Some(200),
        };
        assert!(valid.check("alice").is_ok());

        for (bad, field) in [
            (
                Limits {
                    max_connections: Some(0),
                    ..Default::default()
                },
                "max_connections",
            ),
            (
                Limits {
                    max_tcp_connections: Some(0),
                    ..Default::default()
                },
                "max_tcp_connections",
            ),
            (
                Limits {
                    up_mbps: Some(0),
                    ..Default::default()
                },
                "up_mbps",
            ),
            (
                Limits {
                    down_mbps: Some(0),
                    ..Default::default()
                },
                "down_mbps",
            ),
            (
                Limits {
                    total_mbps: Some(0),
                    ..Default::default()
                },
                "total_mbps",
            ),
            (
                Limits {
                    quota_bytes: Some(0),
                    ..Default::default()
                },
                "quota_bytes",
            ),
        ] {
            let err = bad.check("alice").unwrap_err().to_string();
            assert!(err.contains(field), "{}: {}", field, err);
        }
    }
}
