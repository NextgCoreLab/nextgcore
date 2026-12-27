//! #3511: `udr.served_subscribers` is in the profile that udrd registers with the NRF, and
//! a wrong value stops the start.

use nextgcore_sbi::test_support::served_subscribers::Program;
use serde_json::json;

const UDRD: Program<'_> = Program {
    path: env!("CARGO_BIN_EXE_nextgcore-udrd"),
    section: "udr",
    metrics_port: "UDR_METRICS_PORT",
    sbi: "",
};

#[tokio::test(flavor = "multi_thread")]
async fn the_profile_says_which_subscribers_are_served_3511() {
    let served = "  served_subscribers:
    supi_ranges:
      - start: '001010000000000'
        end: '001010000000999'
    gpsi_ranges:
      - pattern: 'msisdn-49[0-9]+'
    group_id: group-1
    any_ue: true
";
    let profile = UDRD.registered_profile(served).await;
    assert_eq!(profile["nfType"], "UDR");
    let expected = json!({
        "supiRanges": [{"start": "001010000000000", "end": "001010000000999"}],
        "gpsiRanges": [{"pattern": "msisdn-49[0-9]+"}],
        "groupId": "group-1",
        "anyUeInd": true,
    });
    assert_eq!(profile["udrInfo"], expected);

    let profile = UDRD.registered_profile("").await;
    assert_eq!(profile["nfType"], "UDR");
    assert_eq!(profile.get("udrInfo"), None, "nothing is set");
}

#[test]
fn a_wrong_value_stops_the_start_3511() {
    let wrong = "  served_subscribers:\n    routing_indicators: ['1']\n";
    let why = UDRD.refusal(wrong);
    assert!(
        why.contains("udr.served_subscribers.routing_indicators: the UDR profile has none"),
        "{why}"
    );
}
