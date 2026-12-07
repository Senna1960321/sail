//! A value that must not be shown: a password, a key, a UUID that admits a
//! user. It is read and used as the value it holds, and printed as none, so
//! that the Debug of what holds it can be logged.

/// A secret, read as the value is, printed as `<redacted>`.
#[derive(serde_derive::Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret<T>(pub T);

impl<T> std::fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<T> std::ops::Deref for Secret<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

/// Compares `a` and `b` in constant time without short-circuiting on length.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    let digest_a = Sha256::digest(a);
    let digest_b = Sha256::digest(b);
    let same_digest = digest_a.as_slice().ct_eq(digest_b.as_slice());
    let same_len = (a.len() as u64).ct_eq(&(b.len() as u64));
    bool::from(same_digest & same_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_checks_bytes_and_lengths() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(!constant_time_eq(b"secret\0", b"secret"));
    }

    #[test]
    fn a_secret_is_used_but_not_shown() {
        #[derive(serde_derive::Deserialize, Debug)]
        struct Options {
            password: Secret<String>,
            key: Option<Secret<[u8; 2]>>,
        }
        let options: Options =
            serde_json::from_str(r#"{"password": "hunter2", "key": [7, 9]}"#).unwrap();
        assert_eq!(options.password.as_str(), "hunter2");
        assert_eq!(*options.key.unwrap(), [7, 9]);
        let shown = format!("{:?}", options);
        assert!(
            !shown.contains("hunter2") && !shown.contains('7'),
            "{}",
            shown
        );
        assert_eq!(
            shown,
            "Options { password: <redacted>, key: Some(<redacted>) }"
        );
    }
}
