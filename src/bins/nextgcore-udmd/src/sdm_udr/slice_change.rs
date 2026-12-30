//! The mark of a change of the subscribed slices that the UE has not acknowledged (#3959), the
//! `provisioningTime` of the `Nssai` (TS 29.503 Table 6.1.6.2.2-1).
//!
//! It tells the AMF that the UE is to be told about the change. The UDR gives it with the slices,
//! until it has the acknowledgement (TS 29.505 §5.2.25B, #3971). So an answer has it as it comes
//! from the UDR, and any UDM can take the acknowledgement. It is not in what the consumers were
//! told ([`Told`]): its end is no change for them.

use super::*;

const TIME: &str = "provisioningTime";

/// The new slices in `change` of the `data_set`.
fn new_slices<'a>(change: &'a mut Value, data_set: &str) -> Option<&'a mut Value> {
    match (data_set, change["path"].as_str()) {
        ("am-data", Some("/nssai")) | ("nssai", Some("")) => change.get_mut("newValue"),
        ("am-data", Some("")) => change.pointer_mut("/newValue/nssai"),
        _ => None,
    }
}

fn take(nssai: Option<&mut Value>) -> Option<String> {
    let time = nssai?.as_object_mut()?.remove(TIME)?;
    time.as_str().map(str::to_string)
}

/// Take the mark out of `changes`, for [`put_into`].
pub(super) fn of_changes(changes: &mut BySet<Vec<Value>>) -> Option<String> {
    let am_data = changes.get_mut("am-data")?.iter_mut();
    let times = am_data.map(|change| take(new_slices(change, "am-data")));
    times.fold(None, |last, time| time.or(last))
}

/// Take the mark out of `docs`, as the UDR gave them.
pub(super) fn of_docs(docs: &mut BySet<Value>) -> Option<String> {
    take(docs.get_mut("am-data")?.get_mut("nssai"))
}

/// Put `time` into the slices in `changes` of the `data_set`.
pub(super) fn put_into(changes: &mut [Value], data_set: &str, time: &str) {
    for change in changes {
        let nssai = new_slices(change, data_set).and_then(Value::as_object_mut);
        if let Some(nssai) = nssai {
            nssai.insert(TIME.to_string(), time.into());
        }
    }
}

/// Tell the UDR that the UE `supi` has acknowledged the change of `time`: `None` when it has
/// taken that, else the answer for the AMF, which sends it again. A UDR that does not have the
/// resource, or the subscriber, has marked nothing.
pub(crate) async fn acknowledge(supi: &str, time: &str) -> Option<SbiResponse> {
    let path = format!(
        "/nudr-dr/v2/subscription-data/{supi}/ue-update-confirmation-data/subscribed-snssais"
    );
    let ack = json!({ TIME: time, "ueUpdateStatus": "ACK_RECEIVED" });
    let answered = match SbiRequest::put(path).with_json_body(&ack) {
        Ok(request) => udr_call(supi, request).await,
        Err(e) => Err(e.to_string()),
    };
    let status = match answered {
        Ok(resp) if matches!(resp.status, 200..=299 | 404) => return None,
        Ok(resp) => Some(resp.status),
        Err(_) => None,
    };
    log::warn!(
        "[{ue}] the UDR did not take the acknowledgement of the slices: {status:?}",
        ue = log_ue(supi)
    );
    Some(crate::upstream::failed("UDR", status))
}
