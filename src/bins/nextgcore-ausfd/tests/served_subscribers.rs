//! #3511: `ausf.served_subscribers` is in the profile that ausfd registers with the NRF, and
//! a wrong value stops the start.

use nextgcore_sbi::test_support::served_subscribers::Program;
use serde_json::json;

const AUSFD: Program<'_> = Program {
    path: env!("CARGO_BIN_EXE_nextgcore-ausfd"),
    section: "ausf",
    metrics_port: "AUSF_METRICS_PORT",
    sbi: "",
};

#[tokio::test(flavor = "multi_thread")]
async fn the_profile_says_which_subscribers_are_served_3511() {
    let served = "  served_subscribers:
    supi_ranges:
      - start: '001010000000000'
        end: '001010000000999'
    routing_indicators: ['0', '0012']
    group_id: group-1
";
    let profile = AUSFD.registered_profile(served).await;
    assert_eq!(profile["nfType"], "AUSF");
    let expected = json!({
        "supiRanges": [{"start": "001010000000000", "end": "001010000000999"}],
        "routingIndicators": ["0", "0012"],
        "groupId": "group-1",
    });
    assert_eq!(profile["ausfInfo"], expected);

    let profile = AUSFD.registered_profile("").await;
    assert_eq!(profile["nfType"], "AUSF");
    assert_eq!(profile.get("ausfInfo"), None, "nothing is set");
}

#[test]
fn a_wrong_value_stops_the_start_3511() {
    let wrong = "  served_subscribers:\n    gpsi_ranges: [{start: '1', end: '2'}]\n";
    let why = AUSFD.refusal(wrong);
    assert!(
        why.contains("ausf.served_subscribers.gpsi_ranges: the AUSF profile has none"),
        "{why}"
    );
}
