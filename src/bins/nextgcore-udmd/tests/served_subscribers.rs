//! #3511: `udm.served_subscribers` is in the profile that udmd registers with the NRF, and
//! a wrong value stops the start.

use nextgcore_sbi::test_support::served_subscribers::Program;
use serde_json::json;

const UDMD: Program<'_> = Program {
    path: env!("CARGO_BIN_EXE_nextgcore-udmd"),
    section: "udm",
    metrics_port: "UDM_METRICS_PORT",
    sbi: "    nrf_profile:\n      heartbeat_timer: 42\n",
};

#[tokio::test(flavor = "multi_thread")]
async fn the_profile_says_which_subscribers_are_served_3511() {
    let served = "  served_subscribers:
    supi_ranges:
      - start: '001010000000000'
        end: '001010000000999'
    gpsi_ranges:
      - pattern: 'msisdn-49[0-9]+'
    routing_indicators: ['0', '0012']
    group_id: group-1
";
    let profile = UDMD.registered_profile(served).await;
    assert_eq!(profile["nfType"], "UDM");
    let expected = json!({
        "supiRanges": [{"start": "001010000000000", "end": "001010000000999"}],
        "gpsiRanges": [{"pattern": "msisdn-49[0-9]+"}],
        "routingIndicators": ["0", "0012"],
        "groupId": "group-1",
    });
    assert_eq!(profile["udmInfo"], expected);
    assert_eq!(
        profile["heartBeatTimer"], 42,
        "the other setting counts as well"
    );

    let profile = UDMD.registered_profile("").await;
    assert_eq!(profile["nfType"], "UDM");
    assert_eq!(profile.get("udmInfo"), None, "nothing is set");
}

#[test]
fn a_wrong_value_stops_the_start_3511() {
    let wrong = "  served_subscribers:\n    supi_ranges: [{start: '2', end: '1'}]\n";
    let why = UDMD.refusal(wrong);
    assert!(
        why.contains("udm.served_subscribers.supi_ranges[0]: start is after end"),
        "{why}"
    );
}
