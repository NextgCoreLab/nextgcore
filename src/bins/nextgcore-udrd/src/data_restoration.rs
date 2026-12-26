//! After a start that lost data, the consumers are told (TS 29.504 §5.2.2.9, TS 23.527
//! §6.7.2, #2979).

use std::time::Duration;

use nextgcore_sbi::callback::Callback;
use nextgcore_sbi::data_restoration::Tell;
use nextgcore_sbi::datetime::epoch_to_rfc3339;
use nextgcore_sbi::types::NfType;
use serde_json::{Map, Value};

use crate::data_store::Loss;

/// TS 23.527 §6.7.1: the consumers of the UDR that restore their data.
const CONSUMERS: &[NfType] = &[NfType::Udm, NfType::Pcf, NfType::Nef];

/// How often consumers are looked for, and how many times: one that started together with
/// the UDR is not at the NRF yet, and one that did not answer is asked again.
const EVERY: Duration = Duration::from_secs(30);
const ROUNDS: usize = 20;

/// The `DataRestorationNotification` (TS 29.504 §6.1.5a.2.2) for `loss`, noticed at
/// `recovery` (seconds since 1970). `udr_info` has the subscribers that this UDR serves:
/// without ranges it is all of them.
fn notification(loss: Loss, udr_info: Option<&Value>, recovery: u64) -> Value {
    let mut body = Map::new();
    for (name, of_the_info) in [
        ("supiRanges", "supiRanges"),
        ("gpsiRanges", "gpsiRanges"),
        ("udrGroupId", "groupId"),
    ] {
        if let Some(value) = udr_info.and_then(|info| info.get(of_the_info)) {
            body.insert(name.to_string(), value.clone());
        }
    }
    // The store also has data of any UE, as the traffic influence of an AF.
    body.insert("anyUeInd".to_string(), true.into());
    if let Some(good) = loss.last_good {
        body.insert("lastReplicationTime".into(), epoch_to_rfc3339(good).into());
    }
    body.insert("recoveryTime".into(), epoch_to_rfc3339(recovery).into());
    Value::Object(body)
}

/// Tell every consumer that asks for it in its NRF profile of `loss`, each once.
pub async fn tell_consumers(loss: Loss, udr_info: Option<&Value>) {
    let Some(nrf_uri) = nextgcore_sbi::context::global_context().get_nrf_uri().await else {
        log::warn!("UDR data was lost, and without an NRF no consumer can be told");
        return;
    };
    let recovery = nextgcore_sbi::datetime::now_epoch_secs();
    let body = notification(loss, udr_info, recovery);
    tell(&nrf_uri, body, EVERY, ROUNDS).await;
}

/// Only the rounds in which the NRF answers count.
async fn tell(nrf_uri: &str, body: Value, every: Duration, rounds: usize) {
    let callback = Callback::NUDR_DATA_RESTORATION;
    let mut tell = Tell::new(NfType::Udr, CONSUMERS, callback, body);
    let mut done = 0;
    while done < rounds {
        match tell.round(nrf_uri).await {
            Ok(_) => done += 1,
            Err(e) => log::warn!("The consumers of the UDR are not told of the data loss yet: {e}"),
        }
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
#[path = "tests/data_restoration.rs"]
mod tests;
