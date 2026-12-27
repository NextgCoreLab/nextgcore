//! AMF re-allocation at a registration (TS 23.502 §4.2.2.2.3): the slices of a UE are not all
//! served here, and another AMF of the PLMN serves them. The registration goes on there.
//!
//! The first AMF passes the REGISTRATION REQUEST and the UE context on with an N1MessageNotify
//! (step 7 (A), TS 29.518 §5.2.2.3.5) to the default subscription that the other AMF has at the
//! NRF. The rerouting through the NG-RAN (step 7 (B)) is not used: the UE is authenticated
//! already, and the message for the gNB cannot protect the context.
//!
//! The message has the K_AMF of the UE. So it goes, as in a handover, only to an AMF that the NRF
//! names, by itself and over mutual TLS, and is taken from such a one only. The decisions about
//! the UE are on the NGAP task (`ngap_path/reallocation.rs`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::oneshot;

use super::handover_to_amf::{is_not_sent, seaf_data_json, TargetAmf};
use super::inter_amf_handover::{is_on, Unusable};
use super::*;
use crate::context::Guti5gs;
use crate::ngap_types::GlobalRanNodeId;
use crate::peer_amf::ReceivedSecurity;
use crate::slice_selection::NssfAnswer;
use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::constants::content_type::APPLICATION_5GNAS;

/// The longest that the first AMF waits for the answer. The UE waits for its REGISTRATION ACCEPT
/// meanwhile (T3510, 15 s), and when the other AMF refuses, the registration goes on here.
pub(crate) const ANSWER_WAIT: Duration = Duration::from_secs(4);
/// The longest that the NGAP task of the other AMF takes. With the questions to the NRF it is
/// less than [`ANSWER_WAIT`].
const TAKE_WAIT: Duration = Duration::from_secs(1);
/// The longest that the search for the old AMF takes.
const OLD_AMF_WAIT: Duration = Duration::from_secs(1);

/// The environment variable that lets this AMF take the keys of a UE from anyone. For tests.
pub(crate) const ACCEPT_ANY: &str = "AMF_UNSAFE_ACCEPT_ANY_AMF";

/// Set at the start by [`configure`].
static ACCEPTS_ANY: AtomicBool = AtomicBool::new(false);
static IS_OFFERED: AtomicBool = AtomicBool::new(false);

/// What the start decides: whether this AMF offers to take registrations from others. It does
/// when it can tell who asks: with an NRF, and with mutual TLS (`production`). `accept_any` is
/// the value of [`ACCEPT_ANY`], which is refused in `production`. With `oauth2` in the dev
/// profile the listener lets no such request through: there is no access token for a callback.
pub(crate) fn configure(
    production: bool,
    oauth2: bool,
    has_nrf: bool,
    accept_any: Option<&str>,
) -> Result<(), String> {
    let (accepts_any, is_offered) = decide(production, oauth2, has_nrf, accept_any)?;
    if accepts_any {
        log::warn!(
            "{ACCEPT_ANY} is set: this AMF takes registrations with the keys of the UE from \
             whoever sends them. Unsafe: never use this outside of a test network"
        );
    }
    ACCEPTS_ANY.store(accepts_any, Ordering::Relaxed);
    IS_OFFERED.store(is_offered, Ordering::Relaxed);
    Ok(())
}

/// Whether anyone is accepted, and whether registrations are taken at all.
fn decide(
    production: bool,
    oauth2: bool,
    has_nrf: bool,
    accept_any: Option<&str>,
) -> Result<(bool, bool), String> {
    let accept_any = accept_any.map(|v| v.trim().to_ascii_lowercase());
    let accept_any = accept_any.as_deref().unwrap_or_default();
    let is_set = !matches!(accept_any, "" | "0" | "false" | "no" | "off");
    if is_set && production {
        return Err(format!(
            "{ACCEPT_ANY} is set. The production SBI profile does not allow it: this AMF would \
             take the keys of UEs from anyone. Unset it"
        ));
    }
    let accepts_any = matches!(accept_any, "1" | "true" | "yes" | "on");
    if is_set && !accepts_any {
        return Err(format!("{ACCEPT_ANY}: neither on nor off"));
    }
    Ok((
        accepts_any,
        has_nrf && (production || (accepts_any && !oauth2)),
    ))
}

/// Whether this AMF passes registrations on to others.
pub(crate) fn may_pass_on() -> bool {
    is_on()
}

/// The entry of `defaultNotificationSubscriptions` in the NF profile (TS 29.510 Table
/// 6.1.6.2.4-1), when this AMF takes registrations from others.
pub(crate) fn default_subscription() -> Option<Value> {
    (is_on() && IS_OFFERED.load(Ordering::Relaxed)).then(subscription)
}

fn subscription() -> Value {
    let base = crate::sbi_path::advertised_sbi_base();
    json!({
        "notificationType": "N1_MESSAGES",
        "n1MessageClass": "5GMM",
        "callbackUri":
            format!("{base}/namf-callback/v1/n1-message-notify/{}", own_token().as_str()),
    })
}

/// The secret in the `callbackUri`. Not what the keys are protected by: the NRF gives it to
/// every NF that may ask for the profile.
fn own_token() -> &'static CallbackToken {
    static TOKEN: std::sync::OnceLock<CallbackToken> = std::sync::OnceLock::new();
    TOKEN.get_or_init(CallbackToken::mint)
}

/// Whether the notification without an access token is taken: from an AMF, by its certificate.
pub(super) fn is_from_an_amf(
    token: &str,
    peer: &nextgcore_sbi::callback_auth::VerifiedPeer,
) -> bool {
    peer.has_nf_type("AMF") && own_token().matches(token)
}

// ----------------------------------------------------------------------------------------------
// The first AMF
// ----------------------------------------------------------------------------------------------

/// An N1MessageNotify that is ready to go. No `Debug`: it has the keys.
pub(crate) struct Passed {
    target: TargetAmf,
    request: SbiRequest,
}

/// What became of the registration at the other AMF.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PassedOn {
    /// It goes on there.
    Taken,
    /// The other AMF says no. It has nothing of the UE.
    Refused(String),
    /// The other AMF got nothing.
    NotSent(String),
    /// Nobody knows. The other AMF can have sent a message to the UE.
    Unknown(String),
}

/// What of a registration is not on the record of the UE.
pub(crate) struct PassedWith<'a> {
    /// The complete REGISTRATION REQUEST, in clear text.
    pub(crate) registration_request: &'a [u8],
    pub(crate) ran_ue_ngap_id: u32,
    /// The NG-RAN node, a `GlobalRanNodeId`.
    pub(crate) ran_node: Value,
    /// What the NSSF has selected.
    pub(crate) nssf: &'a NssfAnswer,
    /// The `UeContext` of the old AMF, when it gave one.
    pub(crate) from_old_amf: Option<&'a Value>,
}

impl Passed {
    /// For `ue`, whose NAS COUNTs go on at the other AMF. `path` is that of its `callbackUri`.
    pub(crate) fn new(
        target: TargetAmf,
        path: &str,
        ue: &AmfUe,
        with: &PassedWith<'_>,
    ) -> Option<Self> {
        const MESSAGE: &str = "registrationRequest";
        let supi = ue.supi.as_deref()?;
        let mut ue_context = with.from_old_amf.cloned().unwrap_or_else(|| json!({}));
        // The security context of the old AMF is of no use any more.
        let own = build_ue_context_json(ue, &[]);
        for name in ["mmContextList", "pei"] {
            if let Some(value) = own.get(name) {
                ue_context[name] = value.clone();
            }
        }
        ue_context["supi"] = json!(supi);
        ue_context["seafData"] = seaf_data_json(ue);
        let name = {
            let ctx = amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            // As in the NG SETUP RESPONSE.
            ctx.amf_name.clone().unwrap_or_else(|| "AMF".to_string())
        };
        let mut container = json!({
            "ueContext": ue_context,
            "anType": "3GPP_ACCESS",
            "anN2ApId": with.ran_ue_ngap_id,
            "ranNodeId": with.ran_node,
            "initialAmfName": name,
            "initialAmfN2ApId": ue.id,
            "userLocation": user_location_json(ue),
            "ueContextRequest": ue.ue_context_request,
            "authenticatedInd": true,
        });
        if let Some(cause) = ue.rrc_establishment_cause {
            container["rrcEstCause"] = json!(format!("{cause:02x}"));
        }
        with.nssf.add_to_container(&mut container);
        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "5GMM",
                "n1MessageContent": { "contentId": MESSAGE },
            },
            "registrationCtxtContainer": container,
        });
        let message = bytes::Bytes::copy_from_slice(with.registration_request);
        let request = nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_N1_MESSAGE
            .request(path)
            .with_json_body(&body)
            .ok()?
            .with_part(SbiPart::with_content(MESSAGE, APPLICATION_5GNAS, message));
        Some(Self { target, request })
    }

    /// N1MessageNotify, once: a second one could find the UE there.
    pub(crate) async fn send(self) -> PassedOn {
        let client = self.target.client_without_token(ANSWER_WAIT);
        let answer = tokio::time::timeout(ANSWER_WAIT, client.send_request(self.request)).await;
        match answer {
            Err(_) => PassedOn::Unknown("it does not answer".into()),
            Ok(Err(e)) if is_not_sent(&e) => PassedOn::NotSent(e.to_string()),
            Ok(Err(e)) => PassedOn::Unknown(e.to_string()),
            Ok(Ok(answer)) => match answer.status {
                200..=299 => PassedOn::Taken,
                status @ 300..=499 => PassedOn::Refused(format!("it answers {status}")),
                status => PassedOn::Unknown(format!("it answers {status}")),
            },
        }
    }
}

// ----------------------------------------------------------------------------------------------
// The other AMF
// ----------------------------------------------------------------------------------------------

/// A registration that another AMF passes on. No `Debug`: it has the keys.
pub(crate) struct Received {
    pub(crate) supi: String,
    pub(crate) pei: Option<String>,
    pub(crate) security: ReceivedSecurity,
    /// The complete REGISTRATION REQUEST, in clear text.
    pub(crate) registration_request: Vec<u8>,
    pub(crate) ran_node: GlobalRanNodeId,
    pub(crate) ran_ue_ngap_id: u32,
    /// The gNB knows the first AMF by it.
    pub(crate) first_amf_name: String,
    pub(crate) tai: Tai5gs,
    pub(crate) cell: NgranCgi,
    pub(crate) rrc_establishment_cause: Option<u8>,
    pub(crate) ue_context_request: bool,
    pub(crate) nssf: Option<NssfAnswer>,
    /// Without the keys.
    pub(crate) ue_context: Value,
    /// The old AMF, whose UE context is in `ue_context`.
    pub(crate) old_amf: Option<OldAmf>,
}

/// The AMF that the UE was registered at before.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OldAmf {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The 5G-GUTI that it gave the UE.
    pub(crate) guti: Guti5gs,
}

/// For the NGAP task, with the channel for why it does not take the UE.
type Asked = (Box<Received>, oneshot::Sender<Result<(), &'static str>>);

static ASKED: std::sync::Mutex<Vec<Asked>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn take_asked() -> Vec<Asked> {
    std::mem::take(&mut *ASKED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// POST {callbackUri}: another AMF passes a registration on.
pub(super) async fn notified(token: &str, request: &SbiRequest) -> SbiResponse {
    if !own_token().matches(token) {
        return send_not_found("no subscription with that token", None);
    }
    let production = nextgcore_sbi::security::SbiProfile::resolve().is_production();
    let accept_any = !production && ACCEPTS_ANY.load(Ordering::Relaxed);
    let nrf_uri = nextgcore_sbi::context::global_context().get_nrf_uri().await;
    notified_in(request, nrf_uri.as_deref(), production, accept_any).await
}

/// [`notified`] with the NRF, the profile and the switch given.
pub(crate) async fn notified_in(
    request: &SbiRequest,
    nrf_uri: Option<&str>,
    tls_required: bool,
    accept_any: bool,
) -> SbiResponse {
    let refused = |why: &str| send_error(403, "Forbidden", why, Some("UNSPECIFIED"));
    if !is_on() {
        return refused("Registrations are not taken from other AMFs");
    }
    // The body has the keys of the UE: who sent it is checked before it is read.
    let plmns = crate::peer_amf::own_plmns();
    let sender = crate::peer_amf::verified_peer_amf(request, nrf_uri, &plmns, tls_required).await;
    match sender {
        Ok(sender) => log::info!("AMF {sender} passes a registration on"),
        Err(why) if accept_any => {
            log::warn!("A registration is taken from an unknown sender ({ACCEPT_ANY}): {why}");
        }
        Err(why) => {
            log::warn!("A registration that another AMF passes on is refused: {why}");
            return refused("The sender is not an AMF this one trusts");
        }
    }
    let mut received = match read(request) {
        Ok(received) => received,
        Err(Unusable::Malformed(response)) => return *response,
        Err(Unusable::NotPossible(why)) => {
            log::warn!("A registration that another AMF passes on is refused: {why}");
            return refused(why);
        }
    };
    match old_amf_of(&received).await {
        Ok(old_amf) => received.old_amf = old_amf,
        Err(why) => {
            log::warn!("A registration that another AMF passes on is refused: {why}");
            return refused(why);
        }
    }
    let (answer, mut answered) = oneshot::channel();
    {
        let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
        asked.push((Box::new(received), answer));
    }
    let taken = match tokio::time::timeout(TAKE_WAIT, &mut answered).await {
        Ok(taken) => taken.ok(),
        Err(_) => {
            // The NGAP task takes no UE from a closed channel, so the outcome is known.
            answered.close();
            answered.try_recv().ok()
        }
    };
    match taken.unwrap_or(Err("the registration was not taken in time")) {
        Ok(()) => SbiResponse::no_content(),
        Err(why) => {
            log::warn!("A registration that another AMF passes on is refused: {why}");
            refused(why)
        }
    }
}

/// The old AMF of the UE, when its context came along: it has to be told the outcome (TS 23.502
/// §4.2.2.2.2 step 10). Without that the UE is not taken, and the first AMF goes on, which knows
/// the old one.
async fn old_amf_of(received: &Received) -> Result<Option<OldAmf>, &'static str> {
    // What the first AMF has of its own.
    const OWN: [&str; 3] = ["supi", "pei", "mmContextList"];
    let context = received.ue_context.as_object();
    if !context.is_some_and(|c| c.keys().any(|name| !OWN.contains(&name.as_str()))) {
        return Ok(None);
    }
    let named = crate::ngap_path::guti_of_registration(&received.registration_request);
    let Some(guti) = named.filter(|guti| !is_own(guti)) else {
        return Ok(None);
    };
    let found = crate::sbi_path::discover_peer_amf_by_guami(&guti);
    let found = tokio::time::timeout(OLD_AMF_WAIT, found).await.ok();
    let (host, port) = found
        .flatten()
        .ok_or("the old AMF of the UE is not found")?;
    Ok(Some(OldAmf { host, port, guti }))
}

/// Whether this AMF gave `guti` to a UE.
fn is_own(guti: &Guti5gs) -> bool {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.served_guami.iter().any(|g| {
        g.plmn_id == guti.plmn_id
            && g.amf_id.region == guti.amf_region_id
            && g.amf_id.set == guti.amf_set_id
            && g.amf_id.pointer == guti.amf_pointer
    })
}

fn read(request: &SbiRequest) -> Result<Received, Unusable> {
    let missing = |name: &str| Unusable::Malformed(Box::new(mandatory_ie_missing(name)));
    let incorrect =
        |name: &str, why: &str| Unusable::Malformed(Box::new(mandatory_ie_incorrect(name, why)));
    let mut body = parse_json_body(request).ok_or_else(|| Box::new(malformed_body()))?;
    for member in [
        "/n1MessageContainer",
        "/n1MessageContainer/n1MessageClass",
        "/n1MessageContainer/n1MessageContent",
        "/registrationCtxtContainer",
        "/registrationCtxtContainer/ueContext",
        "/registrationCtxtContainer/anType",
        "/registrationCtxtContainer/anN2ApId",
        "/registrationCtxtContainer/ranNodeId",
        "/registrationCtxtContainer/initialAmfName",
        "/registrationCtxtContainer/userLocation",
    ] {
        if body.pointer(member).is_none() {
            return Err(missing(&member[1..].replace('/', ".")));
        }
    }
    let message = &body["n1MessageContainer"];
    if message["n1MessageClass"] != "5GMM" {
        return Err(Unusable::NotPossible("the message is no 5GMM message"));
    }
    let registration_request = message["n1MessageContent"]["contentId"]
        .as_str()
        .and_then(|id| find_binary_part(request, id))
        .filter(|message| !message.is_empty())
        .ok_or_else(|| {
            incorrect(
                "n1MessageContainer.n1MessageContent",
                "names no binary part of the request",
            )
        })?;

    let mut container = body["registrationCtxtContainer"].take();
    if container["anType"] != "3GPP_ACCESS" {
        return Err(Unusable::NotPossible("the UE is not on 3GPP access"));
    }
    let ran_ue_ngap_id = container["anN2ApId"].as_u64();
    let ran_ue_ngap_id = ran_ue_ngap_id
        .and_then(|id| u32::try_from(id).ok())
        .ok_or_else(|| incorrect("registrationCtxtContainer.anN2ApId", "is no 32-bit ID"))?;
    let ran_node = ng_ran_node_from_json(&container["ranNodeId"]).ok_or_else(|| {
        incorrect(
            "registrationCtxtContainer.ranNodeId",
            "names no gNB and no ng-eNB",
        )
    })?;
    let first_amf_name = container["initialAmfName"].as_str();
    let first_amf_name = first_amf_name
        .filter(|name| crate::ngap_asn1::is_amf_name(name))
        .ok_or_else(|| incorrect("registrationCtxtContainer.initialAmfName", "is no AMF name"))?
        .to_string();
    let location = &container["userLocation"];
    let (access, member, parse): (_, _, fn(&Value) -> Option<NgranCgi>) =
        if location["nrLocation"].is_object() {
            ("nrLocation", "ncgi", parse_ncgi)
        } else if location["eutraLocation"].is_object() {
            ("eutraLocation", "ecgi", parse_ecgi)
        } else {
            return Err(Unusable::NotPossible(
                "the UE is not in an NR or E-UTRA cell",
            ));
        };
    let location = &location[access];
    let name = |member: &str| format!("registrationCtxtContainer.userLocation.{access}.{member}");
    let (plmn_id, tac) = tai_from_json(&location["tai"], &name("tai"))?;
    let cell =
        parse(&location[member]).ok_or_else(|| incorrect(&name(member), "is no cell identity"))?;
    let rrc_establishment_cause = match container.get("rrcEstCause") {
        None => None,
        Some(cause) => {
            let cause = cause.as_str().and_then(|c| u8::from_str_radix(c, 16).ok());
            Some(cause.ok_or_else(|| {
                incorrect("registrationCtxtContainer.rrcEstCause", "is no RRC cause")
            })?)
        }
    };

    let tai = Tai5gs { plmn_id, tac };
    let (integrity, ciphering) = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        if ctx.find_served_tai(&tai).is_none() {
            return Err(Unusable::NotPossible(
                "the TAI of the UE is not served here",
            ));
        }
        crate::ngap_path::allowed_nas_algorithms(&ctx)
    };
    let nssf = NssfAnswer::from_container(&container);
    let ue_context_request = container["ueContextRequest"] == true;
    let mut ue_context = container["ueContext"].take();
    let supi = ue_context["supi"].as_str().filter(|s| !s.is_empty());
    let supi = supi
        .ok_or(Unusable::NotPossible("the UE has no SUPI"))?
        .to_string();
    let pei = ue_context["pei"].as_str().map(str::to_string);
    let security = ReceivedSecurity::read_without_next_hop(&ue_context, &integrity, &ciphering)
        .map_err(Unusable::NotPossible)?;
    // The keys are in `security`, and nowhere else from here on.
    if let Some(context) = ue_context.as_object_mut() {
        context.remove("seafData");
    }
    Ok(Received {
        supi,
        pei,
        security,
        registration_request,
        ran_node,
        ran_ue_ngap_id,
        first_amf_name,
        tai,
        cell,
        rrc_establishment_cause,
        ue_context_request,
        nssf,
        ue_context,
        old_amf: None,
    })
}

#[cfg(test)]
#[path = "amf_reallocation_tests.rs"]
mod tests;
