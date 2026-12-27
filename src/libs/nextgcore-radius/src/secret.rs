//! The secret that the client shares with a server.

use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

/// A shared secret. It is read from a file, and nothing prints it.
#[derive(Clone)]
pub struct Secret(Zeroizing<Vec<u8>>);

/// Why a secret file cannot be used. It names no content.
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("the file cannot be read: {0}")]
    Read(#[from] std::io::Error),
    /// RFC 2865 §3: the secret must not have the length 0.
    #[error("the file is empty")]
    Empty,
}

impl Secret {
    /// Reads the secret from `path`. A line end at the end of the file is not a part of it.
    pub fn read(path: &Path) -> Result<Self, SecretError> {
        let mut octets = Zeroizing::new(std::fs::read(path)?);
        if octets.last() == Some(&b'\n') {
            octets.pop();
            if octets.last() == Some(&b'\r') {
                octets.pop();
            }
        }
        match octets.is_empty() {
            true => Err(SecretError::Empty),
            false => Ok(Self(octets)),
        }
    }

    pub(crate) fn octets(&self) -> &[u8] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn of(octets: &[u8]) -> Self {
        Self(Zeroizing::new(octets.to_vec()))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(content: &[u8]) -> Result<Vec<u8>, SecretError> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("radius-secret-{}-{n}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        let secret = Secret::read(&path);
        std::fs::remove_file(&path).unwrap();
        secret.map(|s| s.octets().to_vec())
    }

    #[test]
    fn one_line_end_is_left_out() {
        assert_eq!(read(b"xyzzy5461").unwrap(), b"xyzzy5461");
        assert_eq!(read(b"xyzzy5461\n").unwrap(), b"xyzzy5461");
        assert_eq!(read(b"xyzzy5461\r\n").unwrap(), b"xyzzy5461");
        assert_eq!(read(b" a b \n\n").unwrap(), b" a b \n");
    }

    #[test]
    fn an_empty_or_missing_file_is_refused() {
        for empty in [&b""[..], b"\n", b"\r\n"] {
            assert!(matches!(read(empty), Err(SecretError::Empty)));
        }
        let missing = Secret::read(Path::new("/nonexistent/secret"));
        assert!(matches!(missing, Err(SecretError::Read(_))));
    }

    #[test]
    fn debug_does_not_show_it() {
        assert_eq!(format!("{:?}", Secret::of(b"xyzzy5461")), "Secret(..)");
    }
}
