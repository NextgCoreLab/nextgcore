//! What the HSS keeps of a registration in the IMS, and the service profile that the S-CSCF
//! gets (TS 29.228 §6.1 and §6.3). The identities are checked before, in [`crate::cx_path`].
//!
//! All public identities of a subscriber are one implicit registration set (§6.5.1), so they
//! have one state. IMS restoration is not supported.

use nextgcore_dbi::ims_registration::{
    ims_registration, replace_ims_registration, ImsRegistration, ImsState,
};
use nextgcore_dbi::{DbiResult, NextgcoreImsSubscriber};
use nextgcore_diameter::cx::{exp_result, CxResult, ServerAssignmentType};

use crate::cx_path::{refuse, store_failed, unable, Refusal};

/// How often a registration is read and stored again when somebody else stored it in between.
const ATTEMPTS: usize = 5;

/// The registration of `supi`, the default without one.
pub(crate) fn registration_of(supi: &str) -> Result<ImsRegistration, Refusal> {
    let found = ims_registration(supi).map_err(|e| store_failed(&e))?;
    Ok(found.unwrap_or_default())
}

/// Stores what `change` makes of the registration, and gives the one before and the new one.
pub(crate) fn change_registration(
    supi: &str,
    change: impl Fn(&ImsRegistration) -> Result<ImsRegistration, Refusal>,
) -> Result<(ImsRegistration, ImsRegistration), Refusal> {
    change_with(supi, change, replace_ims_registration)
}

fn change_with(
    supi: &str,
    change: impl Fn(&ImsRegistration) -> Result<ImsRegistration, Refusal>,
    store: impl Fn(&str, Option<&ImsRegistration>, &ImsRegistration) -> DbiResult<bool>,
) -> Result<(ImsRegistration, ImsRegistration), Refusal> {
    for _ in 0..ATTEMPTS {
        let read = ims_registration(supi).map_err(|e| store_failed(&e))?;
        let was = read.clone().unwrap_or_default();
        let new = change(&was)?;
        if new == was || store(supi, read.as_ref(), &new).map_err(|e| store_failed(&e))? {
            return Ok((was, new));
        }
    }
    Err(unable(
        "the registration was stored by somebody else each time",
    ))
}

/// After a MAR of `s_cscf` (§6.3.1, step 5): that S-CSCF has the user now, and the
/// authentication is pending, unless it is the one where the user is registered.
pub(crate) fn after_mar(was: &ImsRegistration, s_cscf: &str) -> ImsRegistration {
    if was.state == ImsState::Registered && was.s_cscf.as_deref() == Some(s_cscf) {
        return was.clone();
    }
    ImsRegistration {
        state: was.state,
        s_cscf: Some(s_cscf.to_string()),
        auth_pending: true,
    }
}

/// After a SAR of `s_cscf` (§6.1.2.1, step 5, and §8.1.2).
pub(crate) fn after_sar(
    was: &ImsRegistration,
    kind: ServerAssignmentType,
    s_cscf: &str,
) -> Result<ImsRegistration, Refusal> {
    use ServerAssignmentType as Kind;
    let is_same = was.s_cscf.as_deref() == Some(s_cscf);
    if kind == Kind::NoAssignment {
        let other = || unable("the user is not assigned to this S-CSCF");
        return is_same.then(|| was.clone()).ok_or_else(other);
    }
    if let Some(other) = was.s_cscf.as_ref().filter(|_| !is_same) {
        let mut refusal = refuse(
            CxResult::Cx(exp_result::ERROR_IDENTITY_ALREADY_REGISTERED),
            "the user is assigned to another S-CSCF",
        );
        refusal.server_name = Some(other.clone());
        return Err(refusal);
    }
    let assigned = |state, auth_pending| ImsRegistration {
        state,
        s_cscf: Some(s_cscf.to_string()),
        auth_pending,
    };
    Ok(match kind {
        Kind::Registration | Kind::ReRegistration => assigned(ImsState::Registered, false),
        Kind::UnregisteredUser => assigned(ImsState::Unregistered, was.auth_pending),
        Kind::AuthenticationFailure | Kind::AuthenticationTimeout => match was.state {
            ImsState::NotRegistered => ImsRegistration::default(),
            state => assigned(state, false),
        },
        // A deregistration. An authentication that is pending is no registration.
        _ if was.state == ImsState::NotRegistered => was.clone(),
        _ => ImsRegistration::default(),
    })
}

/// The service profile (§6.5.1.4, Annex E): all public identities. The S-CSCF takes the
/// first one that is not barred as the default. No filter criteria: no application server.
pub(crate) fn service_profile(subscriber: &NextgcoreImsSubscriber, realm: &str) -> String {
    let numbers = subscriber.msisdns.iter().flat_map(|number| {
        let sip = format!("sip:+{number}@{realm}");
        [sip, format!("tel:+{number}")].map(|uri| public_identity(&uri, false))
    });
    let from_imsi = format!("sip:{}@{realm}", subscriber.imsi);
    let identities: String = numbers.chain([public_identity(&from_imsi, true)]).collect();
    let private = escaped(&format!("{}@{realm}", subscriber.imsi));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><IMSSubscription>\
         <PrivateID>{private}</PrivateID>\
         <ServiceProfile>{identities}</ServiceProfile></IMSSubscription>"
    )
}

fn public_identity(uri: &str, barred: bool) -> String {
    format!(
        "<PublicIdentity><BarringIndication>{}</BarringIndication>\
         <Identity>{}</Identity></PublicIdentity>",
        u8::from(barred),
        escaped(uri)
    )
}

/// `text` as the content of an XML element. What XML 1.0 has no character for is left out.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{fffe}' | '\u{ffff}' => {}
            c if c < ' ' && !"\t\n\r".contains(c) => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_dbi::test_store;
    use ServerAssignmentType as Kind;

    const A: &str = "sip:a.example.org";
    const B: &str = "sip:b.example.org";

    fn at(state: ImsState, s_cscf: Option<&str>, auth_pending: bool) -> ImsRegistration {
        ImsRegistration {
            state,
            s_cscf: s_cscf.map(str::to_string),
            auth_pending,
        }
    }

    /// TS 29.228 §6.3.1, step 5.
    #[test]
    fn a_mar_assigns_the_s_cscf() {
        use ImsState::*;
        for (was, new) in [
            (ImsRegistration::default(), at(NotRegistered, Some(A), true)),
            (
                at(NotRegistered, Some(B), true),
                at(NotRegistered, Some(A), true),
            ),
            (
                at(Unregistered, Some(A), false),
                at(Unregistered, Some(A), true),
            ),
            (
                at(Registered, Some(B), false),
                at(Registered, Some(A), true),
            ),
            (
                at(Registered, Some(A), false),
                at(Registered, Some(A), false),
            ),
        ] {
            assert_eq!(after_mar(&was, A), new, "{was:?}");
        }
    }

    /// TS 29.228 §6.1.2.1, step 5: each assignment type in each state.
    #[test]
    fn each_assignment_type_gives_its_state() {
        use ImsState::*;
        let none = ImsRegistration::default;
        let pending = || at(NotRegistered, Some(A), true);
        let registered = || at(Registered, Some(A), false);
        let taken_over = || at(Registered, Some(A), true);
        let unregistered = || at(Unregistered, Some(A), false);
        let before = [
            none(),
            pending(),
            registered(),
            taken_over(),
            unregistered(),
        ];
        let all = |one: fn() -> ImsRegistration| [one(), one(), one(), one(), one()];
        let is_registered = || at(ImsState::Registered, Some(A), false);
        let deregistered = [none(), pending(), none(), none(), none()];
        let failed = [none(), none(), registered(), registered(), unregistered()];
        let for_a_call = [
            unregistered(),
            at(Unregistered, Some(A), true),
            unregistered(),
            at(Unregistered, Some(A), true),
            unregistered(),
        ];
        for (kind, after) in [
            (Kind::Registration, all(is_registered)),
            (Kind::ReRegistration, all(is_registered)),
            (Kind::UnregisteredUser, for_a_call),
            (Kind::TimeoutDeregistration, deregistered.clone()),
            (Kind::UserDeregistration, deregistered.clone()),
            (
                Kind::TimeoutDeregistrationStoreServerName,
                deregistered.clone(),
            ),
            (
                Kind::UserDeregistrationStoreServerName,
                deregistered.clone(),
            ),
            (Kind::AdministrativeDeregistration, deregistered.clone()),
            (Kind::DeregistrationTooMuchData, deregistered),
            (Kind::AuthenticationFailure, failed.clone()),
            (Kind::AuthenticationTimeout, failed),
        ] {
            for (was, new) in before.iter().zip(after) {
                let Ok(is) = after_sar(was, kind, A) else {
                    panic!("{kind:?} refused in {was:?}");
                };
                assert_eq!(is, new, "{kind:?} in {was:?}");
            }
            // Of another S-CSCF: refused with the name of the one that has the user.
            for was in &before[1..] {
                let Err(refusal) = after_sar(was, kind, B) else {
                    panic!("{kind:?} of another S-CSCF taken in {was:?}");
                };
                assert!(matches!(refusal.result, CxResult::Cx(5005)));
                assert_eq!(refusal.server_name.as_deref(), Some(A));
            }
        }
        // NO_ASSIGNMENT changes nothing, and is for the S-CSCF that has the user.
        for was in &before {
            let is = after_sar(was, Kind::NoAssignment, A);
            assert_eq!(is.ok().as_ref(), was.s_cscf.is_some().then_some(was));
            let Err(refusal) = after_sar(was, Kind::NoAssignment, B) else {
                panic!("taken in {was:?}");
            };
            assert!(matches!(refusal.result, CxResult::Base(5012)));
            assert_eq!(refusal.server_name, None);
        }
    }

    #[test]
    fn a_change_is_made_to_what_is_stored_now() {
        let _guard = test_store::TEST_STORE_LOCK.blocking_lock();
        let supi = "imsi-001010000000001";
        test_store::enable();
        test_store::provision_subscriber_document(supi, Default::default());
        // Another HSS writes each time between the read and the write, `times` times.
        for (times, wanted) in [(0, Ok(1)), (4, Ok(5)), (5, Err(5))] {
            let writes = std::cell::Cell::new(0);
            let names = std::cell::RefCell::new(Vec::new());
            let store = |supi: &str, old: Option<&ImsRegistration>, new: &ImsRegistration| {
                writes.set(writes.get() + 1);
                if writes.get() <= times {
                    let other = format!("sip:{times}-{}", writes.get());
                    let other = at(ImsState::NotRegistered, Some(&other), true);
                    assert!(replace_ims_registration(supi, old, &other)?);
                }
                replace_ims_registration(supi, old, new)
            };
            let change = |was: &ImsRegistration| {
                names.borrow_mut().push(was.s_cscf.clone());
                Ok(after_mar(was, &format!("sip:own-{times}")))
            };
            let done = change_with(supi, change, store);
            let done = done.map(|_| writes.get()).map_err(|_| writes.get());
            assert_eq!(done, wanted);
            let names = names.into_inner();
            let last = names.last().expect("one").clone();
            let other = (times > 1).then(|| format!("sip:{times}-{}", writes.get() - 1));
            assert!(other.is_none() || last == other, "{names:?}");
        }
        test_store::disable();
    }

    fn subscriber(numbers: &[&str]) -> NextgcoreImsSubscriber {
        NextgcoreImsSubscriber {
            imsi: "001010000000001".to_string(),
            msisdns: numbers.iter().map(|one| one.to_string()).collect(),
            enabled: true,
        }
    }

    /// The order of the elements is that of the schema (TS 29.228 Annex E).
    #[test]
    fn the_profile_has_each_identity() {
        let identity = |barred: u8, uri: &str| {
            format!(
                "<PublicIdentity><BarringIndication>{barred}</BarringIndication>\
                 <Identity>{uri}</Identity></PublicIdentity>"
            )
        };
        let wanted = [
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><IMSSubscription>",
            "<PrivateID>001010000000001@ims.example.org</PrivateID><ServiceProfile>",
            &identity(0, "sip:+15550001@ims.example.org"),
            &identity(0, "tel:+15550001"),
            &identity(0, "sip:+15550011@ims.example.org"),
            &identity(0, "tel:+15550011"),
            &identity(1, "sip:001010000000001@ims.example.org"),
            "</ServiceProfile></IMSSubscription>",
        ];
        let profile = service_profile(&subscriber(&["15550001", "15550011"]), "ims.example.org");
        assert_eq!(profile, wanted.concat());
    }

    #[test]
    fn the_profile_escapes_what_xml_needs_escaped() {
        let odd = "1</Identity><Identity>&\"'\u{1}\u{ffff}2";
        let profile = service_profile(&subscriber(&[odd]), "ims.example.org");
        let number = "1&lt;/Identity&gt;&lt;Identity&gt;&amp;&quot;&apos;2";
        assert!(profile.contains(&format!("<Identity>tel:+{number}</Identity>")));
        let sip = format!("<Identity>sip:+{number}@ims.example.org</Identity>");
        assert!(profile.contains(&sip), "{profile}");
        assert_eq!(profile.matches("<Identity>").count(), 3);
    }
}
