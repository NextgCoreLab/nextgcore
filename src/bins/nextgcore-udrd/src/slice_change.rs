//! The mark of a change of the subscribed slices that the UE has not acknowledged (#3971): the
//! `provisioningTime` of the `Nssai` (TS 29.503 Table 6.1.6.2.2-1), and the resource
//! `ue-update-confirmation-data/subscribed-snssais` that ends it (TS 29.505 §5.2.25B).
//!
//! The subscriber record is changed by whoever provisions it, and does not say when. So the
//! slices are compared with the ones given last whenever they are read: for an NF, or by the
//! provisioning watch. A change while the UE is not registered is found at its next
//! registration. The first read of a subscriber marks nothing.
//!
//! What was given last is in the database ([`nextgcore_dbi::given_slices`]), so that all UDRs
//! at it agree. It is read before the record: slices that differ from it are then newer, also
//! when another UDR reads at the same time. It is written only if nobody else wrote it since,
//! and not at all when nothing changed.

use nextgcore_dbi::given_slices::GivenSlices;
use nextgcore_dbi::given_slices::{forget_given_slices, given_slices, replace_given_slices};
use nextgcore_dbi::subscription::nextgcore_dbi_subscription_data;
use nextgcore_dbi::types::NextgcoreSubscriptionData;
use nextgcore_dbi::{run_blocking, DbiError, DbiResult};
use nextgcore_sbi::log_redact::log_ue;
use serde_json::Value;

const TIME: &str = "provisioningTime";

/// How often a write is tried that others were faster with.
const TRIES: usize = 5;

/// The `nssai` of the am-data of a record.
pub type NssaiOf = fn(&NextgcoreSubscriptionData) -> Option<Value>;

/// `value` with its arrays in one order: the order of the slices is no change.
fn in_order(value: &Value) -> Value {
    match value {
        Value::Array(list) => {
            let mut list: Vec<Value> = list.iter().map(in_order).collect();
            list.sort_by_cached_key(Value::to_string);
            list.into()
        }
        Value::Object(members) => {
            let members = members.iter().map(|(k, v)| (k.clone(), in_order(v)));
            Value::Object(members.collect())
        }
        other => other.clone(),
    }
}

/// `nssai` as it is stored. Without slices it is empty.
fn text_of(nssai: Option<&Value>) -> String {
    nssai
        .map(|nssai| in_order(nssai).to_string())
        .unwrap_or_default()
}

fn open_time(given: &GivenSlices) -> Option<String> {
    let time = given.changed_at.filter(|_| given.is_open)?;
    Some(nextgcore_sbi::datetime::epoch_to_rfc3339(
        u64::try_from(time).ok()?,
    ))
}

fn epoch(time: &Value) -> Option<i64> {
    let time = nextgcore_sbi::datetime::rfc3339_to_epoch(time.as_str()?)?;
    i64::try_from(time).ok()
}

/// `given` after a change to the slices `now`.
fn changed(given: &GivenSlices, now: String) -> GivenSlices {
    let is_open = !now.is_empty();
    let changed_at = match is_open {
        // Never the time of the change before, whose acknowledgement may still come.
        true => {
            let clock = i64::try_from(nextgcore_sbi::datetime::now_epoch_secs()).unwrap_or(0);
            Some(
                given
                    .changed_at
                    .map_or(clock, |before| clock.max(before + 1)),
            )
        }
        false => given.changed_at,
    };
    GivenSlices {
        nssai: now,
        changed_at,
        is_open,
        ack: given.ack.clone(),
    }
}

/// The record of `supi`, and the mark of its slices, which `nssai_of` takes from it. There is
/// none when the UE has them, or has none. `told` are the slices that a consumer has, for a
/// subscriber whose slices were not kept yet.
///
/// The mark is left out when it cannot be read or written; the next read finds the change.
pub async fn record_with_mark(
    supi: &str,
    told: Option<Value>,
    nssai_of: NssaiOf,
) -> DbiResult<(NextgcoreSubscriptionData, Option<String>)> {
    let supi = supi.to_string();
    run_blocking(move || record_with_mark_now(&supi, told.as_ref(), nssai_of)).await
}

fn record_with_mark_now(
    supi: &str,
    told: Option<&Value>,
    nssai_of: NssaiOf,
) -> DbiResult<(NextgcoreSubscriptionData, Option<String>)> {
    let unmarked = |data, why: &dyn std::fmt::Display| {
        let ue = log_ue(supi);
        log::warn!("[{ue}] a change of the slices is not marked now: {why}");
        Ok((data, None))
    };
    for _ in 0..TRIES {
        let given = match given_slices(supi) {
            Ok(given) => given,
            // The record cannot be read either, and the consumer does not wait twice.
            Err(e @ (DbiError::Timeout(_) | DbiError::Busy)) => return Err(e),
            Err(e) => return unmarked(nextgcore_dbi_subscription_data(supi)?, &e),
        };
        let data = match nextgcore_dbi_subscription_data(supi) {
            Err(DbiError::SubscriberNotFound(id)) => {
                if given.is_some() {
                    if let Err(e) = forget_given_slices(supi) {
                        log::warn!("[{}] its slices are still kept: {e}", log_ue(supi));
                    }
                }
                return Err(DbiError::SubscriberNotFound(id));
            }
            read => read?,
        };
        let now = text_of(nssai_of(&data).as_ref());
        let new = match (&given, told) {
            (Some(given), _) if given.nssai == now => return Ok((data, open_time(given))),
            (Some(given), _) => changed(given, now),
            (None, Some(told)) if text_of(Some(told)) != now => {
                changed(&GivenSlices::default(), now)
            }
            (None, _) => GivenSlices {
                nssai: now,
                ..GivenSlices::default()
            },
        };
        match replace_given_slices(supi, given.as_ref(), &new) {
            Ok(true) => return Ok((data, open_time(&new))),
            Ok(false) => {}
            Err(e) => return unmarked(data, &e),
        }
    }
    unmarked(
        nextgcore_dbi_subscription_data(supi)?,
        &"it changes all the time",
    )
}

/// `am_data` with the mark `time` in its slices.
pub fn marked(mut am_data: Value, time: Option<&str>) -> Value {
    if let (Some(time), Some(nssai)) = (time, am_data.get_mut("nssai")) {
        nssai[TIME] = time.into();
    }
    am_data
}

/// Put `time` into the new slices in `changes` of the am-data.
pub fn put_into(changes: &mut [Value], time: &str) {
    let of_slices = changes.iter_mut().filter(|c| c["path"] == "/nssai");
    for new in of_slices.filter_map(|change| change.get_mut("newValue")) {
        new[TIME] = time.into();
    }
}

/// The `NssaiAckData` of `supi`.
pub async fn acknowledgement(supi: &str) -> DbiResult<Option<Value>> {
    let supi = supi.to_string();
    let given = run_blocking(move || given_slices(&supi)).await?;
    let ack = given.and_then(|given| given.ack);
    Ok(ack.and_then(|ack| serde_json::from_str(&ack).ok()))
}

/// What `body` lacks to be an `NssaiAckData`: the member, and whether it is there.
pub fn wrong_member(body: &Value) -> Option<(&'static str, bool)> {
    const STATES: [&str; 5] = [
        "NOT_SENT",
        "SENT_NO_ACK_REQUIRED",
        "WAITING_FOR_ACK",
        "ACK_RECEIVED",
        "NEGATIVE_ACK_RECEIVED",
    ];
    let is_state = |s: &Value| s.as_str().is_some_and(|s| STATES.contains(&s));
    for (member, is_right) in [
        (TIME, epoch(&body[TIME]).is_some()),
        ("ueUpdateStatus", is_state(&body["ueUpdateStatus"])),
    ] {
        if !is_right {
            return Some((member, body.get(member).is_some()));
        }
    }
    None
}

/// Store `ack`, an `NssaiAckData`. `ACK_RECEIVED` with the time of the mark ends it; one for an
/// older change does not. False when no slices of `supi` were given.
pub async fn acknowledge(supi: &str, ack: &Value) -> DbiResult<bool> {
    let supi = supi.to_string();
    let time = epoch(&ack[TIME]).filter(|_| ack["ueUpdateStatus"] == "ACK_RECEIVED");
    let ack = ack.to_string();
    run_blocking(move || {
        for _ in 0..TRIES {
            let Some(given) = given_slices(&supi)? else {
                return Ok(false);
            };
            let mut new = given.clone();
            new.is_open &= time.is_none() || time != given.changed_at;
            new.ack = Some(ack.clone());
            if new == given || replace_given_slices(&supi, Some(&given), &new)? {
                return Ok(true);
            }
        }
        Err(DbiError::Retry)
    })
    .await
}
