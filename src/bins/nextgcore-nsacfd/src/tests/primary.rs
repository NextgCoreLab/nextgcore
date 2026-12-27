//! #3008: what a primary NSACF gives, to whom, and which one is the primary.

use super::*;
use crate::shares::Role;
use crate::NsacfContext;
use nextgcore_sbi::test_support::run_in_production;

const NSACF: &str = "aaaaaaaa-3008-4000-8000-00000000000a";
const OTHER: &str = "aaaaaaaa-3008-4000-8000-00000000000b";

fn slice(sst: u8, sd: Option<u32>) -> SNssai {
    SNssai::new(sst, sd)
}

fn primary(limit: u64, step: Option<u64>) -> NsacfContext {
    let mut ctx = NsacfContext::new();
    ctx.init(8);
    ctx.quota_add(slice(1, None), limit, limit).unwrap();
    ctx.configure_role(&slice(1, None), Role::Primary, step, Some(0));
    ctx
}

/// The new limit of `asker`, if there is one.
fn give(ctx: &NsacfContext, asker: &str, held: Option<u64>) -> Option<u64> {
    match ctx.give_share(&slice(1, None), Counted::Ues, asker, held) {
        Answer::Share(share, _) => Some(share),
        Answer::NothingLeft => None,
        Answer::NotPrimary => panic!("it is the primary"),
    }
}

#[test]
fn the_share_grows_in_steps_up_to_the_limit_3008() {
    let ctx = primary(10, Some(4));
    assert_eq!(give(&ctx, NSACF, Some(0)), Some(4));
    assert_eq!(give(&ctx, NSACF, Some(4)), Some(8));
    assert_eq!(give(&ctx, OTHER, Some(0)), Some(2), "the rest");
    assert_eq!(give(&ctx, OTHER, Some(2)), None);
    assert_eq!(give(&ctx, NSACF, Some(8)), None);
    // Sessions have a ledger of their own.
    let sessions = ctx.give_share(&slice(1, None), Counted::PduSessions, NSACF, Some(0));
    assert!(matches!(sessions, Answer::Share(4, None)));
}

#[test]
fn without_a_step_it_is_a_tenth_of_the_limit_3008() {
    for (limit, step) in [(1000, 100), (15, 2), (3, 1), (u64::MAX, i32::MAX as u64)] {
        assert_eq!(give(&primary(limit, None), NSACF, Some(0)), Some(step));
    }
    assert_eq!(give(&primary(0, None), NSACF, Some(0)), None);
}

#[test]
fn a_share_that_the_asker_does_not_have_is_given_again_3008() {
    let ctx = primary(10, Some(4));
    for held in [Some(0), Some(0), Some(3)] {
        assert_eq!(give(&ctx, NSACF, held), Some(4), "{held:?}");
    }
    // The ID is a UUID in either case.
    assert_eq!(give(&ctx, &NSACF.to_uppercase(), Some(0)), Some(4));
    // It is given again also when nothing is left.
    assert_eq!(give(&ctx, OTHER, Some(0)), Some(4));
    assert_eq!(give(&ctx, OTHER, Some(4)), Some(6));
    assert_eq!(give(&ctx, NSACF, Some(0)), Some(4));
    // Another NSACF than ours does not say what it has: it gets more.
    let ctx = primary(10, Some(4));
    assert_eq!(give(&ctx, NSACF, None), Some(4));
    assert_eq!(give(&ctx, NSACF, None), Some(8));
}

/// The ledger is of an old state file: what the asker has counts, as far as there is room.
#[test]
fn a_share_that_the_ledger_does_not_have_is_counted_3008() {
    let ctx = primary(10, Some(2));
    assert_eq!(give(&ctx, NSACF, Some(6)), Some(8));
    assert_eq!(give(&ctx, OTHER, Some(9)), None);
    assert_eq!(give(&ctx, OTHER, Some(0)), Some(2), "it is recorded");
    assert_eq!(give(&ctx, OTHER, Some(2)), None);
}

/// One NSACF with two S-NSSAIs under one of the primary has two shares.
#[test]
fn the_ledger_is_per_s_nssai_of_the_asker_3008() {
    let ctx = primary(10, Some(4));
    for sd in [1, 2] {
        let slice = slice(1, Some(sd));
        let answer = ctx.give_share(&slice, Counted::Ues, NSACF, Some(0));
        assert!(matches!(answer, Answer::Share(4, _)), "{answer:?}");
    }
    assert_eq!(give(&ctx, OTHER, Some(0)), Some(2));
}

#[test]
fn the_early_admission_control_of_a_primary_goes_by_what_it_has_left_3008() {
    let ctx = primary(10, Some(8));
    let own = slice(1, None);
    let all = crate::AccessSet::all();
    assert!(ctx.admit_ue(&own, "amf", "imsi-1", all).1.is_none());
    let answer = ctx.give_share(&own, Counted::Ues, NSACF, Some(0));
    assert!(
        matches!(answer, Answer::Share(8, None)),
        "1 of 2: {answer:?}"
    );
    let eac = ctx.admit_ue(&own, "amf", "imsi-2", all).1;
    assert!(eac.expect("2 of 2").activated);
    let (refused, _) = ctx.admit_ue(&own, "amf", "imsi-3", all);
    assert_eq!(refused, crate::AdmissionResult::RejectedQuotaExceeded);
}

#[test]
fn a_primary_has_as_many_sessions_as_it_did_not_give_3008() {
    let ctx = primary(3, Some(2));
    let own = slice(1, None);
    let answer = ctx.give_share(&own, Counted::PduSessions, NSACF, Some(0));
    assert!(matches!(answer, Answer::Share(2, None)));
    let session = |key: &str| ctx.admit_pdu_session(&own, "smf", key, crate::AccessSet::all());
    assert_eq!(session("imsi-1:1"), crate::AdmissionResult::Admitted);
    let refused = crate::AdmissionResult::RejectedQuotaExceeded;
    assert_eq!(session("imsi-1:2"), refused);
    // And what it has it does not give.
    let answer = ctx.give_share(&own, Counted::PduSessions, NSACF, Some(2));
    assert!(matches!(answer, Answer::NothingLeft));
}

#[test]
fn another_role_gives_nothing_and_has_no_ledger_3008() {
    let ctx = primary(10, Some(4));
    give(&ctx, NSACF, Some(0));
    let own = slice(1, None);
    for role in [Role::Independent, Role::Distributed] {
        ctx.configure_role(&own, role, None, None);
        let answer = ctx.give_share(&own, Counted::Ues, NSACF, Some(0));
        assert!(matches!(answer, Answer::NotPrimary), "{role:?}");
        let limit = ctx.with_quota(&own, |q| q.own_limit(Counted::Ues));
        assert_eq!(limit, Some(10), "{role:?}");
    }
    let unknown = ctx.give_share(&slice(9, None), Counted::Ues, NSACF, Some(0));
    assert!(matches!(unknown, Answer::NotPrimary));
}

#[test]
fn the_primary_is_the_one_whose_profile_names_the_slice_3008() {
    let profile = |id: &str, host: &str, slices: Value| {
        json!({
            "nfInstanceId": id,
            "ipv4Addresses": [host],
            "nsacfInfo": { "snssaiListForEntirePlmn": slices },
            "nfServices": [{
                "serviceName": "nnsacf-nsac",
                "ipEndPoints": [{ "ipv4Address": host, "port": 7 }],
            }],
        })
    };
    let host_for = |slices: Value, wanted: &SNssai| {
        let distributed = json!({ "nfInstanceId": "0", "ipv4Addresses": ["10.0.0.1"] });
        let own = profile(NSACF, "10.0.0.2", json!([wanted.to_json()]));
        let other = profile(OTHER, "10.0.0.3", slices);
        let result = json!({ "nfInstances": [distributed, own, other] });
        primary_in(&result, wanted, &NSACF.to_uppercase())
    };
    let found = Some(("10.0.0.3".to_string(), 7));
    let (all, one) = (slice(1, None), slice(1, Some(0xa)));
    let ranges = json!([{ "sst": 1, "sdRanges": [{ "start": "000009", "end": "00000B" }] }]);
    for (slices, wanted, expected) in [
        (json!([{ "sst": 2 }, { "sst": 1 }]), &all, true),
        (json!([{ "sst": 1, "sd": "00000A" }]), &one, true),
        (json!([{ "sst": 1, "wildcardSd": true }]), &one, true),
        (ranges, &one, true),
        (json!([{ "sst": 1, "sd": "00000a" }]), &all, false),
        (json!([{ "sst": 1 }]), &one, false),
        (json!([{ "sst": 2, "wildcardSd": true }]), &one, false),
        (json!([]), &one, false),
    ] {
        let host = host_for(slices.clone(), wanted);
        assert_eq!(host, found.clone().filter(|_| expected), "{slices}");
    }
}

#[test]
fn the_profile_names_the_roles_3008() {
    let empty = json!({ "nfServices": [{ "serviceName": "nnsacf-nsac" }] });
    let mut same = empty.clone();
    complete_profile(&mut same, &[], &[]);
    assert_eq!(same, empty);

    // TS 29.510 §6.1.6.2.81 example 5: primary for one slice and distributed for another.
    let slices = [
        (slice(1, Some(1)), Role::Primary),
        (slice(1, Some(2)), Role::Distributed),
    ];
    let mut both = empty.clone();
    complete_profile(&mut both, &slices, &["north".to_string()]);
    let one = json!({ "sst": 1, "sd": "000001" });
    assert_eq!(both["sNssais"], json!([one, { "sst": 1, "sd": "000002" }]));
    assert_eq!(both["nsacfInfo"]["snssaiListForEntirePlmn"], json!([one]));
    assert_eq!(both["nsacfInfo"]["nsacSaiList"], json!(["north"]));
    // It is not the primary of all, so without an area it names none.
    let mut both = empty.clone();
    complete_profile(&mut both, &slices, &[]);
    assert_eq!(both["nsacfInfo"].get("nsacSaiList"), None);
    // An independent one with an area.
    let mut area = empty;
    complete_profile(&mut area, &[], &["north".to_string()]);
    assert_eq!(area["nsacfInfo"]["nsacSaiList"], json!(["north"]));
    assert_eq!(area.get("sNssais"), None);
}

#[test]
fn only_a_verified_nsacf_gets_a_share_3008() {
    run_in_production("primary::tests::in_production_3008");
}

#[tokio::test]
#[ignore = "only_a_verified_nsacf_gets_a_share_3008 runs it"]
async fn in_production_3008() {
    let own = slice(1, None);
    crate::nsacf_context_init(8);
    with_nsacf_context(|c| {
        c.quota_add(own.clone(), 5, 5);
        c.configure_role(&own, Role::Primary, Some(5), None);
    });
    let request = |agent: Option<&str>, certificate: Option<(&str, &str)>| {
        let mut request = SbiRequest::post("/nnsacf-nsac/v1/slices/ues");
        if let Some(agent) = agent {
            request.http.set_header("User-Agent", agent);
        }
        if let Some((id, nf_type)) = certificate {
            request.peer_cert_nf_instance_id = Some(id.to_string());
            request.peer_cert_nf_types = vec![nf_type.to_string()];
        }
        request
    };
    let by = |request: SbiRequest| async move {
        Requested::by(&request, Counted::Ues, Some("the-nf-id"), false).await
    };
    // An NSACF by its certificate, whatever `nfId` says.
    let agent = Some("NSACF-x");
    let asked = by(request(agent, Some((NSACF, "NSACF")))).await;
    let asked = asked.ok().flatten().expect("an NSACF");
    assert_eq!(asked.asker, NSACF);
    for certificate in [Some((NSACF, "AMF")), None] {
        let refused = by(request(agent, certificate)).await.err();
        assert_eq!(refused.expect("not an NSACF").status, 403);
    }
    // An AMF is counted as before.
    for agent in [None, Some("AMF-x"), Some("NSACFX")] {
        let asked = by(request(agent, Some((NSACF, "AMF")))).await;
        assert!(matches!(asked, Ok(None)), "{agent:?}");
    }
}

/// TS 23.502 §4.2.11.2a NOTE 2.
#[test]
fn a_part_of_the_limit_is_not_given_3008() {
    let own = slice(1, None);
    let with_reserve = |limit, reserved| {
        let ctx = primary(limit, Some(100));
        ctx.configure_role(&own, Role::Primary, Some(100), reserved);
        ctx
    };
    for (limit, reserved, given) in [
        (20, None, 18),
        (9, None, 9),
        (10, Some(4), 6),
        (10, Some(0), 10),
    ] {
        let ctx = with_reserve(limit, reserved);
        assert_eq!(give(&ctx, NSACF, Some(0)), Some(given), "{limit}");
    }
    assert_eq!(give(&with_reserve(10, Some(10)), NSACF, Some(0)), None);
    // Its own UEs are in the reserved part first.
    for (ues, given) in [(3, 6), (5, 5)] {
        let ctx = with_reserve(10, Some(4));
        for ue in 0..ues {
            let (admitted, _) =
                ctx.admit_ue(&own, "amf", &format!("imsi-{ue}"), crate::AccessSet::all());
            assert_eq!(admitted, crate::AdmissionResult::Admitted);
        }
        assert_eq!(give(&ctx, NSACF, Some(0)), Some(given), "{ues}");
    }
    // Sessions do not move.
    let sessions = with_reserve(20, None).give_share(&own, Counted::PduSessions, NSACF, Some(0));
    assert!(matches!(sessions, Answer::Share(20, _)), "{sessions:?}");
}

/// Two requests at the same time: the answer to the first one comes last.
#[test]
fn an_old_answer_does_not_lower_the_limit_3008() {
    let ctx = primary(0, None);
    let own = slice(1, None);
    ctx.configure_role(&own, Role::Distributed, None, None);
    let held = ctx.held(&own, Counted::Ues).unwrap();
    assert!(ctx.take_share(&own, Counted::Ues, held, 10).is_some());
    assert!(ctx.take_share(&own, Counted::Ues, held, 5).is_none());
    assert_eq!(ctx.held_share(&own, Counted::Ues), Some((own, 10)));
}

#[test]
fn what_an_answer_says_about_the_next_request_3008() {
    for (status, cause, kind) in [
        (400, "INVALID_MSG_FORMAT", Kind::Refused),
        (413, "no cause", Kind::Refused),
        (401, "no cause", Kind::NotAuthorized),
        (403, "MODIFICATION_NOT_ALLOWED", Kind::NotAuthorized),
        (403, "SLICE_NOT_FOUND", Kind::NotPrimary),
        (404, "RESOURCE_URI_STRUCTURE_NOT_FOUND", Kind::NotPrimary),
        (408, "no cause", Kind::NotTaken),
        (429, "NF_CONGESTION", Kind::NotTaken),
        (307, "no cause", Kind::NotTaken),
        (500, "SYSTEM_FAILURE", Kind::Unknown),
        (503, "NF_CONGESTION", Kind::Unknown),
    ] {
        assert_eq!(Kind::of(status, cause), kind, "{status} {cause}");
    }
}
