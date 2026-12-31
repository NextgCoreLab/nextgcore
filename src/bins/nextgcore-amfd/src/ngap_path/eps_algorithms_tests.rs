use super::*;

fn ue(eea: u8, eia: u8) -> AmfUe {
    let mut ue = AmfUe::new(1, 1);
    ue.ue_network_capability = UeNetworkCapability {
        eea,
        eia,
        ..Default::default()
    };
    ue
}

fn eps(integrity: u8, ciphering: u8) -> EpsNasAlgorithms {
    EpsNasAlgorithms {
        integrity,
        ciphering,
    }
}

/// #3717: from what the UE has in EPS and what is configured, not from its 5GS algorithms. EIA0
/// only for the unauthenticated emergency UE, also when it is configured; EEA0 as for 5GS.
#[test]
fn the_algorithms_are_selected_from_the_eps_capability_3717() {
    let mut other_5gs = ue(0b0100_0000, 0b0001_0000);
    other_5gs.selected_int_algorithm = 2;
    other_5gs.selected_enc_algorithm = 2;
    assert_eq!(
        select(&other_5gs, &[2, 1, 3], &[2, 1, 3, 0]),
        Some(eps(3, 1))
    );
    assert_eq!(select(&ue(0xF0, 0xF0), &[1], &[3]), Some(eps(1, 3)));
    assert_eq!(select(&ue(0xF0, 0xF0), &[1], &[0]), Some(eps(1, 0)));
    assert_eq!(select(&ue(0xF0, 0b0100_0000), &[2], &[2]), None);
    assert_eq!(select(&ue(0x80, 0x80), &[0, 2], &[0]), None, "EIA0");

    let mut emergency = ue(0xF0, 0xF0);
    emergency.unauthenticated_emergency = true;
    assert_eq!(select(&emergency, &[2], &[2]), Some(eps(0, 0)));
}

/// #3985: by the order of the AMF.
#[test]
fn the_order_decides_the_eps_algorithms_3985() {
    let ue = ue(0xF0, 0xF0);
    assert_eq!(select(&ue, &[2, 1], &[2, 1, 0]), Some(eps(2, 2)));
    assert_eq!(select(&ue, &[1, 2], &[3, 2]), Some(eps(1, 3)));
    // The null algorithms come last.
    assert_eq!(select(&ue, &[0, 3, 2], &[0, 2]), Some(eps(3, 2)));
    assert_eq!(select(&ue, &[2], &[0]), Some(eps(2, 0)));
}

/// The UE is told once, and again only when it does not support any more what it has.
#[test]
fn algorithms_the_ue_still_supports_are_kept_3717() {
    let mut ue = ue(0b0010_0000, 0b0010_0000);
    assert!(!has_algorithms(&ue));
    for (given, kept) in [
        (eps(2, 2), true),
        (eps(2, 0), true),
        (eps(1, 2), false),
        (eps(2, 1), false),
    ] {
        ue.eps_nas_algorithms = Some(given);
        assert_eq!(has_algorithms(&ue), kept, "{given:?}");
    }
}

/// The octets are those of the UE, with the UMTS ones only when it has such an algorithm.
#[test]
fn the_replayed_capability_is_what_the_ue_sent_3717() {
    let of = |value: &[u8]| replayed(&UeNetworkCapability::read(value).expect("readable"));
    assert_eq!(of(&[0xE1, 0x71]), [0xE1, 0x71]);
    assert_eq!(of(&[0xE0, 0xE0, 0, 0x80]), [0xE0, 0xE0], "UCS2 only");
    assert_eq!(of(&[0xE0, 0xE0, 0xC0, 0xC0, 9]), [0xE0, 0xE0, 0xC0, 0x40]);
    assert_eq!(UeNetworkCapability::read(&[0xE0]), None);
}

/// A refused control for the algorithms alone does not keep them out of a command that is sent
/// anyway. The number of UEs is limited, and those whose time is over go first.
#[test]
fn a_refusal_is_remembered_for_its_time_3717() {
    let start = Instant::now();
    let mut refusals = Refusals::default();
    refusals.note("imsi-1", false, start);
    let last = start + REFUSAL_LASTS - Duration::from_secs(1);
    assert!(refusals.has("imsi-1", false, last));
    assert!(!refusals.has("imsi-1", true, last));
    assert!(!refusals.has("imsi-1", false, start + REFUSAL_LASTS));
    assert!(!refusals.has("imsi-2", false, start));
    refusals.note("imsi-1", true, start);
    assert!(refusals.has("imsi-1", true, last) && refusals.has("imsi-1", false, last));
    refusals.end("imsi-1");
    assert!(!refusals.has("imsi-1", false, last));

    refusals.note("imsi-1", false, start);
    let later = start + Duration::from_secs(1);
    for n in 0..MAX_REFUSALS {
        refusals.note(&format!("other-{n}"), false, later);
    }
    assert_eq!(refusals.0.len(), MAX_REFUSALS);
    assert!(!refusals.has("imsi-1", false, later), "the oldest");
    refusals.note("imsi-3", false, later + REFUSAL_LASTS);
    assert_eq!(refusals.0.len(), 1, "what is over is dropped");
}
