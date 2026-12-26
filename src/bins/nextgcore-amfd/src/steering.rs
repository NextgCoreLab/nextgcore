//! Steering of roaming during a registration (TS 33.501 §6.14.2.1, #3494).
//!
//! The UDM puts `sorInfo` into the am-data, protected by the AUSF for the UE. The AMF
//! passes it on in the REGISTRATION ACCEPT (step 11) and does not judge what it says. What
//! the UE answers in the REGISTRATION COMPLETE goes to the UDM (step 14), which alone can
//! check it.

use std::time::Duration;

use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message_priority::with_priority;
use nextgcore_sbi::ue_containers::sor_container;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::context::AmfUe;
use crate::sbi_path::{retry_peer_update, SbiError};

/// The IEI of the SOR transparent container (TS 24.501 Tables 8.2.7.1.1 and 8.2.8.1.1).
const SOR_CONTAINER_IEI: u8 = 0x73;
/// "ACK" in the SOR header (figure 9.11.3.51.5): the UE is to acknowledge.
const ACK_REQUESTED: u8 = 0x08;
/// "SOR data type" in the SOR header: an acknowledgement of the UE.
const ACKNOWLEDGEMENT: u8 = 0x01;

/// How many acknowledgements wait for an answer of a UDM at once.
const MAX_ACKNOWLEDGEMENTS: usize = 64;
static ACKNOWLEDGEMENTS: Semaphore = Semaphore::const_new(MAX_ACKNOWLEDGEMENTS);
/// The time limit of one try, and of all tries for one acknowledgement.
const TRY_LIMIT: Duration = Duration::from_secs(10);
const LIMIT: Duration = Duration::from_secs(300);

/// The steering of roaming information of a UE that is on its way.
#[derive(Clone, Default)]
pub struct Steering {
    /// The contents of the container for the next REGISTRATION ACCEPT, with the
    /// `provisioningTime` of the information.
    waiting: Option<(Vec<u8>, String)>,
    /// The `provisioningTime` of the one that the UE got and is to acknowledge.
    unacknowledged: Option<String>,
}

/// Without the container.
impl std::fmt::Debug for Steering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Steering")
            .field("waiting", &self.waiting.is_some())
            .field("unacknowledged", &self.unacknowledged.is_some())
            .finish()
    }
}

/// Take the `sorInfo` out of `am_data`, which the UDM has just given for a registration of
/// `ue`, for the REGISTRATION ACCEPT. It is for this one registration, so it is not kept
/// with the subscription data. Information that cannot be coded is left out: the
/// registration goes on without it.
pub(crate) fn take_from(am_data: &mut Value, ue: &mut AmfUe) {
    let info = am_data.as_object_mut().and_then(|d| d.remove("sorInfo"));
    let waiting = info.and_then(|info| {
        let time = info.get("provisioningTime").and_then(Value::as_str);
        let coded = time
            .ok_or_else(|| "SorInfo.provisioningTime is mandatory".to_string())
            .and_then(|time| Ok((sor_container(&info)?, time.to_string())));
        coded
            .inspect_err(|e| {
                log::warn!("steering of roaming information not sent to a UE: it cannot be coded");
                // It may show a part of the information.
                log::debug!("steering of roaming information not coded: {e}");
            })
            .ok()
    });
    if waiting.is_some() || ue.steering.is_some() {
        ue.steering.get_or_insert_default().waiting = waiting;
    }
}

/// The IE for the REGISTRATION ACCEPT that is built now, if there is something to send. It
/// is given once: a repeated ACCEPT is the stored message. An ACCEPT also ends the wait for
/// the acknowledgement of an earlier one.
pub(crate) fn accept_ie(ue: &mut AmfUe, emergency_registered: bool) -> Vec<u8> {
    let waiting = ue.steering.take().and_then(|s| s.waiting);
    let Some((container, time)) = waiting.filter(|_| !emergency_registered) else {
        return Vec::new();
    };
    let Ok(length) = u16::try_from(container.len()) else {
        return Vec::new();
    };
    if container[0] & ACK_REQUESTED != 0 {
        ue.steering.get_or_insert_default().unacknowledged = Some(time);
    }
    let mut ie = vec![SOR_CONTAINER_IEI];
    ie.extend(length.to_be_bytes());
    ie.extend(container);
    ie
}

/// The `AcknowledgeInfo` (TS 29.503 §6.1.6.2.25) for the UDM, if the REGISTRATION COMPLETE
/// `message` has the acknowledgement that the UE owes. `integrity_checked`: the message
/// passed the check. The UE sends one REGISTRATION COMPLETE, so nothing is owed after it.
pub(crate) fn acknowledgement(
    ue: &mut AmfUe,
    message: &[u8],
    integrity_checked: bool,
) -> Option<Value> {
    let container = container_of(message)?;
    if !integrity_checked {
        log::warn!("the acknowledgement of a UE in an unprotected message is not used");
        return None;
    }
    let owed = ue.steering.as_mut().and_then(|s| s.unacknowledged.take());
    let Some(time) = owed else {
        log::warn!("a UE acknowledges steering of roaming information it was not asked about");
        return None;
    };
    // Figure 9.11.3.51.4: the header and SOR-MAC-I_UE.
    let mac = container.get(1..17);
    let Some(mac) = mac.filter(|_| container[0] & ACKNOWLEDGEMENT != 0) else {
        log::warn!("the SOR transparent container of a UE is no acknowledgement");
        return None;
    };
    // Not as a container: a UDM has to say that it supports that (§6.1.8, feature 7).
    Some(json!({ "provisioningTime": time, "sorMacIue": hex::encode(mac) }))
}

/// The SOR transparent container of a REGISTRATION COMPLETE (from its header on).
fn container_of(message: &[u8]) -> Option<Vec<u8>> {
    let mut ies = bytes::Bytes::copy_from_slice(message.get(3..)?);
    let complete = nextgcore_nas::fiveg::message::RegistrationComplete::decode(&mut ies).ok()?;
    complete.sor_transparent_container.filter(|c| !c.is_empty())
}

/// Give the UDM the acknowledgement `info` of UE `ue` (Nudm_SDM_Info), on a task of its own:
/// nothing waits for it. A failure is tried again, a limited number of times.
pub(crate) fn send_acknowledgement(
    ue: u64,
    supi: String,
    info: Value,
    udm: impl std::future::Future<Output = Producer> + Send + 'static,
    priority: Option<u8>,
) {
    tokio::spawn(with_priority(priority, async move {
        let what = format!("the steering of roaming acknowledgement of UE {ue}");
        let tries = async {
            let udm = udm.await;
            retry_peer_update(&what, || async {
                let _place = ACKNOWLEDGEMENTS.acquire().await;
                let call = crate::sbi_path::call_udm_sdm_sor_ack(&udm, &supi, &info);
                let answer = tokio::time::timeout(TRY_LIMIT, call).await;
                answer.unwrap_or(Err(SbiError::Timeout))
            })
            .await
        };
        if tokio::time::timeout(LIMIT, tries).await.is_err() {
            log::warn!("{what} did not reach the UDM within {LIMIT:?}; giving up");
        }
    }));
}
