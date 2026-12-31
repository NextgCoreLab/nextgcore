use super::*;
use nextgcore_sbi::data_loss::{Affected, DataLoss};
use nextgcore_sbi::test_support::restoration_peers::{RestorationPeers, Subscribes};
use serde_json::json;

#[test]
fn the_notification_says_whose_data_and_when_2979() {
    let recovery = 1_700_000_060;
    assert_eq!(
        notification(None, recovery),
        json!({"anyUeInd": true, "recoveryTime": "2023-11-14T22:14:20Z"})
    );
    let info = json!({
        "supiRanges": [{"start": "001010000000000", "end": "001010000000999"}],
        "gpsiRanges": [{"pattern": "msisdn-49[0-9]+"}],
        "groupId": "group-1",
    });
    assert_eq!(
        notification(Some(&info), recovery),
        json!({
            "supiRanges": [{"start": "001010000000000", "end": "001010000000999"}],
            "gpsiRanges": [{"pattern": "msisdn-49[0-9]+"}],
            "udrGroupId": "group-1",
            "anyUeInd": true,
            "recoveryTime": "2023-11-14T22:14:20Z",
        })
    );
}

/// The store starts empty after a loss, so the data of each UE is to be given again, however
/// long before the start the consumer gave it.
#[test]
fn the_data_of_every_ue_is_given_again_4009() {
    let recovery = 1_700_000_060;
    let loss = DataLoss::of(notification(None, recovery)).expect("a valid notification");
    for synchronized in [1, 1_700_000_059] {
        assert!(loss.affects(&Affected {
            supi: "imsi-001010000000001",
            synchronized: Some(synchronized),
            ..Default::default()
        }));
    }
}

/// A consumer that comes to the NRF after the UDR is told too, and an NRF that does not
/// answer costs no round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consumers_are_looked_for_again_2979() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let peers = RestorationPeers::start(&[
        ("PCF", "pcf-1", Subscribes::InTheProfile),
        ("AMF", "amf-1", Subscribes::InTheProfile),
    ])
    .await;
    peers.nrf_fails(true);
    let every = Duration::from_millis(100);
    let uri = peers.uri.clone();
    let telling = tokio::spawn(async move { tell(&uri, json!({}), every, 8).await });
    while peers.discoveries() < 10 {
        assert!(
            !telling.is_finished(),
            "it gave up without an answer of the NRF"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(peers.told().is_empty());
    peers.nrf_fails(false);
    while peers.told().is_empty() {
        assert!(!telling.is_finished());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    peers.add("UDM", "udm-1");
    let ended = tokio::time::timeout(Duration::from_secs(20), telling).await;
    ended.expect("it ends").expect("without a panic");
    assert_eq!(peers.who(), ["pcf-1", "udm-1"]);
}
