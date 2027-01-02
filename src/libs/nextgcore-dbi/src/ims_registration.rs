//! The registration of each IMS subscriber at the HSS (TS 29.228): its state, and the S-CSCF
//! that has the user.
//!
//! They are in a collection of their own, as [`crate::given_slices`]: a provisioning tool that
//! replaces the record of a subscriber does not end the registration. There is one small
//! document for each subscriber who came to the IMS, with the SUPI as its `_id`. A subscriber
//! has one private identity, and all public identities are registered together, so one state is
//! enough.

use mongodb::bson::{doc, Document};

use crate::given_slices::{collection, replace_document};
use crate::mongoc::DbiResult;

pub const COLLECTION: &str = "ims_registrations";

/// The registration state (TS 29.228 §6.1.2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImsState {
    #[default]
    NotRegistered,
    Registered,
    /// An S-CSCF has the profile for a call to or from a user who is not registered.
    Unregistered,
}

impl ImsState {
    fn name(self) -> &'static str {
        match self {
            Self::NotRegistered => "not_registered",
            Self::Registered => "registered",
            Self::Unregistered => "unregistered",
        }
    }
}

/// The document of a subscriber. Without one it is the default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImsRegistration {
    pub state: ImsState,
    /// The SIP URI of the S-CSCF.
    pub s_cscf: Option<String>,
    /// That S-CSCF has asked for a vector, and has not said yet how the authentication ended.
    pub auth_pending: bool,
}

impl ImsRegistration {
    fn of(document: &Document) -> Self {
        let state = document.get_str("state").unwrap_or_default();
        let all = [ImsState::Registered, ImsState::Unregistered];
        Self {
            state: all
                .into_iter()
                .find(|one| one.name() == state)
                .unwrap_or_default(),
            s_cscf: document.get_str("s_cscf").ok().map(String::from),
            auth_pending: document.get_bool("auth_pending").unwrap_or(false),
        }
    }

    fn document(&self) -> Document {
        doc! {
            "state": self.state.name(),
            "s_cscf": self.s_cscf.as_deref(),
            "auth_pending": self.auth_pending,
        }
    }
}

/// The registration of `supi`. Blocking, as the other one.
pub fn ims_registration(supi: &str) -> DbiResult<Option<ImsRegistration>> {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(found) = crate::test_store::ims_registrations(|all| all.get(supi).cloned()) {
        return Ok(found);
    }
    let found = collection(COLLECTION)?.find_one(doc! { "_id": supi }, None)?;
    Ok(found.as_ref().map(ImsRegistration::of))
}

/// Put `new` in the place of `old`, which was read before, or of none. `false`, and nothing is
/// written, when somebody else has written it since.
pub fn replace_ims_registration(
    supi: &str,
    old: Option<&ImsRegistration>,
    new: &ImsRegistration,
) -> DbiResult<bool> {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(done) = crate::test_store::ims_registrations(|all| {
        let is_as_read = all.get(supi) == old;
        if is_as_read {
            all.insert(supi.to_string(), new.clone());
        }
        is_as_read
    }) {
        return Ok(done);
    }
    let old = old.map(ImsRegistration::document);
    replace_document(&collection(COLLECTION)?, supi, old, new.document())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_reads_back_as_it_was_written() {
        for state in [
            ImsState::NotRegistered,
            ImsState::Registered,
            ImsState::Unregistered,
        ] {
            for s_cscf in [None, Some("sip:scscf.example.org:6060".to_string())] {
                for auth_pending in [false, true] {
                    let one = ImsRegistration {
                        state,
                        s_cscf: s_cscf.clone(),
                        auth_pending,
                    };
                    assert_eq!(ImsRegistration::of(&one.document()), one);
                }
            }
        }
        assert_eq!(ImsRegistration::of(&doc! {}), ImsRegistration::default());
    }

    #[test]
    fn a_write_is_for_what_was_read() {
        let _guard = crate::test_store::TEST_STORE_LOCK.blocking_lock();
        crate::test_store::enable();
        let supi = "imsi-001010000000001";
        crate::test_store::provision_subscriber_document(supi, doc! {});
        let named = |name: &str| ImsRegistration {
            s_cscf: Some(name.to_string()),
            ..Default::default()
        };
        let (a, b) = (named("sip:a"), named("sip:b"));
        assert_eq!(ims_registration(supi).expect("read"), None);
        assert!(!replace_ims_registration(supi, Some(&a), &b).expect("answered"));
        assert!(replace_ims_registration(supi, None, &a).expect("written"));
        assert!(!replace_ims_registration(supi, None, &b).expect("answered"));
        assert!(replace_ims_registration(supi, Some(&a), &b).expect("written"));
        assert_eq!(ims_registration(supi).expect("read"), Some(b));
        crate::test_store::disable();
    }
}
