//! #3008: the NSAC service area of this SMF (TS 29.536 §4.1A), `smf.nsac_service_area`.
//!
//! With it the PDU sessions are counted at the NSACFs of that area, also those that come from EPS.

use std::time::Duration;

use nextgcore_sbi::nsacf_selection::{nsacf_for, Wanted, ENTIRE_PLMN};
use serde_json::{json, Value};

use crate::nsac_home::HomeCount;
use crate::policy::NsacfEndpoint;

/// How long a session waits for the NRF, less than for one answer of an NF. Two searches can be
/// needed, and the AMF waits for the session. After that it goes on with the NSACF that is known,
/// or is not counted, and the next session has the answer.
const NRF_WAIT: Duration = Duration::from_secs(2);

/// The area of the setting.
pub(crate) fn parse(setting: Option<String>) -> Result<Option<String>, String> {
    match setting.as_deref().map(str::trim) {
        Some("" | ENTIRE_PLMN) => Err("is the name of one NSAC service area; leave it out when \
                                       the network has none"
            .into()),
        area => Ok(area.map(str::to_string)),
    }
}

/// The area that this SMF belongs to.
pub(crate) fn own() -> Option<String> {
    let ctx = crate::context::smf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.nsac_service_area.clone()
}

/// The NSACF that the NRF at `nrf_uri` has for `area` and the slice. `sd` is checked.
pub(crate) async fn nsacf_of(
    area: String,
    nrf_uri: &str,
    sst: u8,
    sd: Option<&str>,
    plmn: Option<(&str, &str)>,
) -> Option<NsacfEndpoint> {
    let nrf = crate::kept_client::kept_client(
        nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(nrf_uri)?,
        None,
    );
    let wanted = Wanted {
        sst,
        sd: sd.and_then(|sd| u32::from_str_radix(sd, 16).ok()),
        plmn: plmn.map(|(mcc, mnc)| (mcc.to_string(), mnc.to_string())),
        area,
    };
    let nsacf = nsacf_for(nrf_uri, &nrf, "SMF", &wanted, NRF_WAIT).await?;
    Some(NsacfEndpoint {
        host: nsacf.host,
        port: nsacf.port,
    })
}

/// The `PduACRequestData` (TS 29.536 §6.1.6.2.7) that counts a PDU session in or out, as
/// `update_flag` says, for the S-NSSAI of the serving PLMN and that of `home`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request(
    update_flag: &str,
    nf_id: &str,
    supi: &str,
    psi: u8,
    sst: u8,
    sd: Option<&str>,
    home: Option<&HomeCount>,
) -> Value {
    let mut snssai = json!({ "sst": sst });
    if let Some(sd) = sd {
        snssai["sd"] = sd.into();
    }
    let operation = json!({ "updateFlag": update_flag, "snssai": snssai });
    let operations = match home {
        Some(home) => home.operations(operation),
        None => vec![operation],
    };
    let mut body = json!({
        "nfId": nf_id,
        "pduACRequestInfo": [{
            "supi": supi,
            "anType": "3GPP_ACCESS",
            "pduSessionId": psi,
            "acuOperationList": operations,
        }],
    });
    if let Some(area) = own() {
        body["nsacServiceArea"] = area.into();
    }
    body
}

#[cfg(test)]
#[path = "nsac_area_tests.rs"]
mod tests;
