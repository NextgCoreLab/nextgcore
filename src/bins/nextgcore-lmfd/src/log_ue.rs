//! How a log line names a UE (#3096).
//!
//! TS 33.117 §4.2.3.2.5: personal data in a log file must not expose the
//! subscriber. Whoever reads this LMF's log together with a position, a method or a
//! time must not learn whose it was. So a line names a UE by [`ue_ref`], and it never
//! has coordinates.

use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;

/// A name for the UE `id` (SUPI, GPSI or PEI) that is the same in every line of this
/// process and says nothing about the identity: a hash whose key is made at random at
/// startup and is not kept.
pub fn ue_ref(id: &str) -> String {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    format!("ue-{:016x}", KEY.get_or_init(RandomState::new).hash_one(id))
}

/// `path` with the UE identity after `ue-contexts` replaced by its [`ue_ref`].
pub fn path_without_ue(path: &str) -> String {
    let mut after = false;
    path.split('/')
        .map(|s| {
            let name = if after { ue_ref(s) } else { s.to_string() };
            after = s == "ue-contexts";
            name
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ue_reference_is_stable_and_names_nobody_3096() {
        let supi = "imsi-001010000030960";
        assert_eq!(ue_ref(supi), ue_ref(supi));
        assert_ne!(ue_ref(supi), ue_ref("imsi-001010000030961"));
        assert!(!ue_ref(supi).contains("30960"));
        let path = format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages/subscriptions/7");
        assert_eq!(
            path_without_ue(&path),
            format!(
                "/namf-comm/v1/ue-contexts/{}/n1-n2-messages/subscriptions/7",
                ue_ref(supi)
            )
        );
        let other = "/namf-comm/v1/non-ue-n2-messages/subscriptions/7";
        assert_eq!(path_without_ue(other), other);
    }

    /// The identities that this crate's code calls by these names are in no log call
    /// of it, nor are the coordinates of a fix.
    #[test]
    fn no_log_call_names_a_subscriber_or_a_position_3096() {
        let mut paths = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut calls = 0;
        while let Some(file) = paths.pop() {
            if file.is_dir() {
                paths.extend(std::fs::read_dir(&file).unwrap().map(|f| f.unwrap().path()));
                continue;
            }
            let source = std::fs::read_to_string(&file).unwrap();
            for (at, _) in source.match_indices("log::") {
                let call = &source[at..];
                let ends = [call.find(");"), call.find("),\n")];
                let Some(end) = ends.into_iter().flatten().min() else {
                    continue;
                };
                let call = &call[..end];
                if !["error!(", "warn!(", "info!(", "debug!(", "trace!("]
                    .iter()
                    .any(|m| call["log::".len()..].starts_with(m))
                {
                    continue;
                }
                calls += 1;
                for word in [
                    "{supi",
                    "{gpsi",
                    "{pei",
                    "{target",
                    "{peer}",
                    "{ue_context_id",
                    "{lat",
                    "{lon",
                    ".latitude",
                    ".longitude",
                    "{uplink:?}",
                    // #3878: a path with the UE in it, not through `path_without_ue`.
                    " p.path",
                    " old.path",
                ] {
                    assert!(
                        !call.contains(word),
                        "{}: a log call has {word}: {call}",
                        file.display()
                    );
                }
            }
        }
        assert!(calls > 50, "the source is read: {calls}");
    }
}
