use super::*;
use crate::eas_policy::MAX_OVERLAP_WARNINGS;

const A: &str = "6b1d7e3c-0000-4000-8000-00000000c001";
const B: &str = "6b1d7e3c-0000-4000-8000-00000000c002";
const UE: &str = "msisdn-821000000001";

fn policies_of(text: &str, production: bool) -> Result<EecPolicies, String> {
    EecPolicies::from_root(&serde_yaml::from_str(text).unwrap(), production)
}

fn list(entries: &[(&str, &str)]) -> String {
    let entry = |(id, ues): &(&str, &str)| format!("{{nf_instance_id: {id}, ue_ids: [{ues}]}}");
    let entries: Vec<String> = entries.iter().map(entry).collect();
    format!("ees: {{eec_policy: [{}]}}", entries.join(", "))
}

#[test]
fn a_consumer_has_the_ues_listed_for_it() {
    let text = list(&[
        (&A.to_uppercase(), UE),
        (B, "msisdn-2, extid-x@example.com"),
    ]);
    for production in [false, true] {
        let p = policies_of(&text, production).unwrap();
        assert_eq!(p.check(Some(A), Some(UE)), Ok(()));
        assert_eq!(p.check(Some(B), Some("extid-x@example.com")), Ok(()));
        for ue in [
            "msisdn-2",
            "msisdn-8210000000011",
            "821000000001",
            "",
            "MSISDN-821000000001",
        ] {
            assert_eq!(p.check(Some(A), Some(ue)), Err("ueId"), "{ue}");
        }
        assert_eq!(p.check(Some("somebody"), Some(UE)), Err("consumer"));
        assert_eq!(p.check(None, Some(UE)), Err("consumer"));
        // No UE named: nothing to check.
        assert_eq!(p.check(None, None), Ok(()));
    }
}

#[test]
fn without_a_list_the_profile_decides() {
    for text in ["{}", "ees: {}", "ees: {eec_policy: }"] {
        let of = |production| policies_of(text, production).unwrap();
        assert_eq!(of(false).check(None, Some(UE)), Ok(()), "{text}");
        assert_eq!(of(true).check(Some(A), Some(UE)), Err("consumer"), "{text}");
        assert_eq!(of(true).check(Some(A), None), Ok(()), "{text}");
    }
    let empty = policies_of("ees: {eec_policy: []}", false).unwrap();
    assert_eq!(empty.check(Some(A), Some(UE)), Err("consumer"));
    assert_eq!(
        EecPolicies::default().check(Some(A), Some(UE)),
        Err("consumer")
    );
}

#[test]
fn a_malformed_policy_is_an_error_that_names_the_member() {
    let more = format!("ees: {{eec_policy: [{{nf_instance_id: {A}, ue_ids: [a], ueId: b}}]}}");
    for (text, error) in [
        (
            "ees: {eec_policy: all}".to_string(),
            "ees.eec_policy must be a list",
        ),
        (
            "ees: {eec_policy: [a]}".into(),
            "ees.eec_policy[0] must have the members",
        ),
        (more, "[0]: unknown member"),
        (list(&[("eec-1", UE)]), "[0].nf_instance_id must be a UUID"),
        (list(&[(A, "")]), "[0].ue_ids must be a non-empty list"),
        (
            list(&[(A, "821000000001")]),
            "[0].ue_ids must be a non-empty list",
        ),
        (
            list(&[(A, "' msisdn-1'")]),
            "[0].ue_ids has an empty or padded",
        ),
        (
            list(&[(A, "a"), (&A.to_uppercase(), "b")]),
            "[1]: a second entry for",
        ),
    ] {
        let got = policies_of(&text, false).expect_err(&text);
        assert!(got.contains(error), "{text}: {got}");
    }
}

/// The warnings name entries, not UEs.
#[test]
fn the_start_up_warnings_say_what_is_open_or_shared() {
    let warn = |text: &str, production| policies_of(text, production).unwrap().startup_warnings();
    assert!(warn("{}", false)[0].contains("any consumer may register an EEC for any UE"));
    assert!(warn("{}", true)[0].contains("will be refused with 403"));
    assert_eq!(
        warn(&list(&[(A, UE), (B, "msisdn-2")]), true),
        Vec::<String>::new()
    );
    let shared = warn(&list(&[(A, UE), (B, &format!("msisdn-2, {UE}"))]), true);
    assert_eq!(shared.len(), 1, "{shared:?}");
    assert!(shared[0].contains("ees.eec_policy[0] and [1] have a ueId in common"));
    assert!(!shared[0].contains(UE), "{shared:?}");

    let ids: Vec<String> = (0..6)
        .map(|i| format!("6b1d7e3c-0000-4000-8000-{i:012}"))
        .collect();
    let same: Vec<(&str, &str)> = ids.iter().map(|id| (id.as_str(), UE)).collect();
    assert_eq!(warn(&list(&same), true).len(), MAX_OVERLAP_WARNINGS + 1);
}
