//! The `edgeUeId` that `eees-ueidentifier` gives an EAS for a UE, and its key.
//!
//! The identifier stands for the subscriber's GPSI where it is passed on, so the GPSI must
//! not be found from it. A plain hash does not do that: phone numbers are few enough to try
//! them all. It is an HMAC with a secret of the deployment, `ees.edge_ue_id_key_file`.
//!
//! Without the key, the `production` SBI profile refuses the API. `dev` draws a key at
//! start-up, so there the identifiers change with a restart. The key is never logged.

use std::sync::{Arc, RwLock};

use hmac::{Hmac, Mac};
use serde_yaml::Value;

/// The config key, under the `ees:` block.
pub const KEY_FILE: &str = "edge_ue_id_key_file";

/// The shortest key taken, in bytes: the output size of SHA-256 (RFC 2104 §3).
const MIN_KEY_LEN: usize = 32;

/// The secret of the identifiers. No `Debug`, so that it does not get into a log.
pub struct EdgeUeIdKey(Vec<u8>);

impl EdgeUeIdKey {
    /// The key for this process from the config root; `None` when the API is to be refused.
    /// A file that cannot be read or is too short fails start-up.
    pub fn from_root(root: &Value, production: bool) -> Result<Option<Self>, String> {
        match root.get("ees").and_then(|ees| ees.get(KEY_FILE)) {
            None | Some(Value::Null) if production => {
                log::warn!(
                    "ees.{KEY_FILE} is not set: eees-ueidentifier will be refused with 501. Give \
                     it a file with at least {MIN_KEY_LEN} random bytes"
                );
                Ok(None)
            }
            None | Some(Value::Null) => {
                log::warn!(
                    "ees.{KEY_FILE} is not set: the edgeUeIds of this EES change with a restart. \
                     The production SBI profile refuses eees-ueidentifier without it"
                );
                Self::random().map(Some)
            }
            Some(Value::String(path)) => Self::from_file(path).map(Some),
            Some(_) => Err(format!("ees.{KEY_FILE} must be a path")),
        }
    }

    /// The content of `path`, without the white space at its end.
    fn from_file(path: &str) -> Result<Self, String> {
        let content = std::fs::read(path)
            .map_err(|e| format!("ees.{KEY_FILE}: {path} cannot be read: {e}"))?;
        let key = content.trim_ascii_end();
        if key.len() < MIN_KEY_LEN {
            return Err(format!(
                "ees.{KEY_FILE}: {path} has {} bytes, at least {MIN_KEY_LEN} are needed",
                key.len()
            ));
        }
        Ok(Self(key.to_vec()))
    }

    fn random() -> Result<Self, String> {
        use rand::TryRngCore as _;
        let mut key = vec![0u8; MIN_KEY_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut key)
            .map_err(|e| format!("no key for the edgeUeIds from the OS RNG: {e}"))?;
        Ok(Self(key))
    }

    /// The identifier of the UE `gpsi` for the EAS `eas_id`: always the same for the two,
    /// and another one for another EAS, so that two EASs cannot find their common users.
    /// 128 bits of the HMAC-SHA-256, as 32 hex digits.
    pub fn id(&self, gpsi: &str, eas_id: &str) -> String {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&self.0).expect("any length is a key");
        mac.update(b"nextgcore/eesd/edge-ue-id/v2\x00");
        // With the lengths, ("ab", "c") and ("a", "bc") are not the same input.
        for part in [gpsi, eas_id] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        let digest = mac.finalize().into_bytes();
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
}

static KEY: RwLock<Option<Arc<EdgeUeIdKey>>> = RwLock::new(None);

/// Publish the key. Called once at start-up.
pub fn set_key(key: Option<EdgeUeIdKey>) {
    *KEY.write().unwrap_or_else(|e| e.into_inner()) = key.map(Arc::new);
}

/// The key in force; `None` refuses the API.
pub fn key() -> Option<Arc<EdgeUeIdKey>> {
    KEY.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UE: &str = "msisdn-491701234567";
    const EAS: &str = "eas1.example.com";

    fn from(text: &str, production: bool) -> Result<Option<EdgeUeIdKey>, String> {
        EdgeUeIdKey::from_root(&serde_yaml::from_str(text).unwrap(), production)
    }

    /// The config with a key file of this content.
    fn with_file(name: &str, content: &[u8]) -> (std::path::PathBuf, String) {
        let file = std::env::temp_dir().join(format!("eesd-{}-{name}", uuid::Uuid::new_v4()));
        std::fs::write(&file, content).unwrap();
        let text = format!("ees: {{{KEY_FILE}: '{}'}}", file.display());
        (file, text)
    }

    #[test]
    fn an_identifier_is_for_one_ue_eas_and_secret_3041() {
        let key = EdgeUeIdKey(vec![1; 32]);
        let id = key.id(UE, EAS);
        assert_eq!(id.len(), 32, "128 bits as hex");
        assert_eq!(id, key.id(UE, EAS));
        assert_ne!(id, key.id(UE, "eas2.example.com"));
        assert_ne!(id, key.id("msisdn-491709999999", EAS));
        assert_ne!(id, EdgeUeIdKey(vec![2; 32]).id(UE, EAS));
        assert_ne!(key.id("ab", "c"), key.id("a", "bc"));
    }

    /// The same file gives the same identifiers after a restart, with or without the
    /// newline an editor puts at its end.
    #[test]
    fn the_key_file_keeps_the_identifiers_3041() {
        let secret = [7u8; 32];
        let (file, text) = with_file("key", &secret);
        let ids = |text: &str| from(text, true).unwrap().unwrap().id(UE, EAS);
        let first = ids(&text);
        assert_eq!(first, ids(&text));
        std::fs::write(&file, [&secret[..], b"\n"].concat()).unwrap();
        assert_eq!(first, ids(&text));
        std::fs::remove_file(file).unwrap();
        // It is gone: no start with another key.
        assert!(from(&text, true).err().unwrap().contains("cannot be read"));
    }

    #[test]
    fn a_bad_key_fails_start_up_and_is_not_shown_3041() {
        let (file, text) = with_file("short", b"a-short-secret");
        for production in [true, false] {
            let error = from(&text, production).err().unwrap();
            assert!(error.contains("has 14 bytes"), "{error}");
            assert!(!error.contains("a-short-secret"), "{error}");
        }
        std::fs::remove_file(file).unwrap();
        assert!(from(&format!("ees: {{{KEY_FILE}: 5}}"), true).is_err());
    }

    #[test]
    fn without_a_key_file_dev_draws_a_key_and_production_has_none_3041() {
        for text in ["{}", "ees: {}", "ees: {edge_ue_id_key_file: }"] {
            assert!(from(text, true).unwrap().is_none(), "{text}");
            let id = || from(text, false).unwrap().unwrap().id(UE, EAS);
            assert_ne!(id(), id(), "{text}");
        }
    }
}
