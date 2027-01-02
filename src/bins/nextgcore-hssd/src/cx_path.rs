//! The Cx interface to the I-CSCF and the S-CSCF (TS 29.228, TS 29.229), with `hss.cx`
//! only: who may register (UAR), the vectors of IMS AKA (MAR), the registrations and the
//! service profile (SAR, see `cx_registration`), and who has a user (LIR).
//!
//! The identities come from the subscriber record: the private one is `<IMSI>@<realm>`,
//! the public ones are `sip:+<number>@<realm>` and `tel:+<number>` for each number, and
//! `sip:<IMSI>@<realm>`, which is barred (TS 23.003 §13.3, §13.4B).
//!
//! The SQN of a vector comes from the record that the UDM uses too. One SEQ serves both,
//! so that no SEQ is given twice, and a vector for IMS has the IND 1, where the UDM has 0
//! (TS 33.102 Annex C.3.4).

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use nextgcore_core::log_ue::log_ue;
use nextgcore_crypt::{milenage, sqn};
use nextgcore_dbi::ims_registration::ImsState;
use nextgcore_dbi::{
    nextgcore_dbi_auth_info, nextgcore_dbi_ims_subscriber, nextgcore_dbi_update_sqn_since,
    DbiError, DbiResult, NextgcoreDbiAuthInfo, NextgcoreImsKey, NextgcoreImsSubscriber,
};
use nextgcore_diameter::applications::{ApplicationId, ApplicationRegistry};
use nextgcore_diameter::avp::Avp;
use nextgcore_diameter::cx::{
    self, auth_scheme, cmd, exp_result, CxResult, ImsAkaVector, LocationInfoRequest,
    MultimediaAuthRequest, Resynchronisation, ServerAssignmentRequest, ServerAssignmentType,
    UserAuthorizationRequest, UserAuthorizationType,
};
use nextgcore_diameter::message::DiameterMessage;
use nextgcore_diameter::peer::peer_name;

use crate::context::{CxYaml, DiamConnection};
use crate::cx_registration::{
    after_mar, after_sar, change_registration, registration_of, service_profile,
};
use crate::fd_path::diam_stats;
use crate::s6a_path::fresh_rand;

const COMMAND_UNSUPPORTED: u32 = 3001;
const APPLICATION_UNSUPPORTED: u32 = 3007;
const SUCCESS: u32 = 2001;
const AUTHORIZATION_REJECTED: u32 = 5003;
const UNABLE_TO_COMPLY: u32 = 5012;

/// The IND of the vectors for IMS.
const IMS_IND: u8 = 1;

/// How many vectors one MAR gives at most.
const MAX_VECTORS: u32 = 5;

/// How often the SQN is read and stored again when somebody else stored it in between, as
/// in the UDM.
const SQN_ATTEMPTS: usize = 5;

/// Initialize Cx interface
pub fn hss_cx_init() -> Result<(), String> {
    log::info!("Initializing HSS Cx interface");
    Ok(())
}

/// Finalize Cx interface
pub fn hss_cx_final() {
    log::info!("Finalizing HSS Cx interface");
}

/// A peer that may send Cx requests.
struct CxPeer {
    identity: String,
    /// The address that its connection has to come from, when one is configured.
    addr: Option<IpAddr>,
}

/// The server side of Cx.
pub struct CxService {
    realm: String,
    s_cscf: String,
    peers: Vec<CxPeer>,
}

/// Why a request gets no positive answer. The text is for the log and has no identity.
pub(crate) struct Refusal {
    pub(crate) result: CxResult,
    why: String,
    /// The S-CSCF that has the user, for the answer.
    pub(crate) server_name: Option<String>,
}

pub(crate) fn refuse(result: CxResult, why: impl Into<String>) -> Refusal {
    Refusal {
        result,
        why: why.into(),
        server_name: None,
    }
}

pub(crate) fn unable(why: impl Into<String>) -> Refusal {
    refuse(CxResult::Base(UNABLE_TO_COMPLY), why)
}

fn unknown_user(why: &str) -> Refusal {
    refuse(CxResult::Cx(exp_result::ERROR_USER_UNKNOWN), why)
}

impl From<cx::BadRequest> for Refusal {
    fn from(bad: cx::BadRequest) -> Self {
        let why = format!("the AVP {} is missing or wrong", bad.failed.code);
        refuse(CxResult::Bad(bad), why)
    }
}

/// The text has no part of a [`DbiError`], because some of them name the subscriber.
pub(crate) fn store_failed(e: &DbiError) -> Refusal {
    unable(match e {
        DbiError::SubscriberNotFound(_) | DbiError::FieldNotFound(_) => {
            "the subscriber has no authentication data"
        }
        _ => "the subscriber store did not answer",
    })
}

/// A public identity of this HSS's domain.
enum PublicIdentity<'a> {
    Number(&'a str),
    /// The one made from the IMSI. It is barred: good for a registration only.
    Imsi(&'a str),
}

impl PublicIdentity<'_> {
    fn is_of(&self, subscriber: &NextgcoreImsSubscriber) -> bool {
        match self {
            Self::Number(number) => subscriber.msisdns.iter().any(|one| one == number),
            Self::Imsi(imsi) => subscriber.imsi == *imsi,
        }
    }

    fn key(&self) -> NextgcoreImsKey<'_> {
        match self {
            Self::Number(number) => NextgcoreImsKey::Msisdn(number),
            Self::Imsi(imsi) => NextgcoreImsKey::Imsi(imsi),
        }
    }
}

/// `text` without `prefix`, whatever the case of the letters.
fn strip_scheme<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (scheme, rest) = text.split_at_checked(prefix.len())?;
    scheme.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

impl CxService {
    /// The service for the settings, or why it cannot start.
    pub fn new(settings: &CxYaml, connections: &[DiamConnection]) -> Result<Self, String> {
        let CxYaml { realm, s_cscf } = settings;
        let host = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
        if realm.is_empty() || !realm.chars().all(host) {
            return Err("hss.cx.realm has to be a domain name".to_string());
        }
        let uri = strip_scheme(s_cscf, "sip:").unwrap_or_default();
        if uri.is_empty() || uri.contains(|c: char| c.is_whitespace() || "<>\"".contains(c)) {
            return Err("hss.cx.s_cscf has to be a SIP URI, as sip:scscf.example.org:6060".into());
        }
        if connections.iter().all(|one| one.identity.is_empty()) {
            return Err(
                "hss.cx needs the I-CSCF and the S-CSCF in hss.diameter.connections: Cx \
                 requests are taken from the peers named there only"
                    .to_string(),
            );
        }
        let peer = |one: &DiamConnection| {
            let addr = match one.addr.as_str() {
                "" => None,
                addr => Some(addr.parse::<IpAddr>().map_err(|_| {
                    format!(
                        "hss.diameter.connections: with hss.cx the addr of {} has to be an IP \
                         address, or absent",
                        one.identity
                    )
                })?),
            };
            Ok(CxPeer {
                identity: one.identity.clone(),
                addr: addr.map(|addr| addr.to_canonical()),
            })
        };
        let named = connections.iter().filter(|one| !one.identity.is_empty());
        let peers = named.map(peer).collect::<Result<_, String>>()?;
        Ok(Self {
            realm: realm.clone(),
            s_cscf: s_cscf.clone(),
            peers,
        })
    }

    /// Whether Cx requests are taken from the peer with this Origin-Host and address.
    pub fn allows(&self, origin_host: &str, addr: IpAddr) -> bool {
        self.peers.iter().any(|peer| {
            peer.identity.eq_ignore_ascii_case(origin_host)
                && peer.addr.is_none_or(|wanted| wanted == addr.to_canonical())
        })
    }

    /// The answer to a Cx request. `allowed` is what [`Self::allows`] said of the peer.
    ///
    /// It reads and writes the subscriber store and so blocks: from async code use
    /// [`CxConnection::answer`].
    pub fn answer(
        &self,
        request: &DiameterMessage,
        allowed: bool,
        origin: (&str, &str),
    ) -> DiameterMessage {
        let stats = diam_stats();
        let answer = |result| cx::create_answer(request, origin.0, origin.1, result);
        if !allowed {
            return answer(CxResult::Base(APPLICATION_UNSUPPORTED));
        }
        let (name, outcome) = match request.header.command_code {
            cmd::USER_AUTHORIZATION => {
                stats.cx.inc_rx_uar();
                let outcome = self.user_authorization(request).map(|(result, s_cscf)| {
                    let mut uaa = answer(result);
                    uaa.add_avp(s_cscf);
                    stats.cx.inc_tx_uaa();
                    uaa
                });
                ("UAR", outcome)
            }
            cmd::MULTIMEDIA_AUTH => {
                stats.cx.inc_rx_mar();
                let outcome = self.multimedia_auth(request).map(|(read, vectors)| {
                    let mut maa = answer(CxResult::Base(SUCCESS));
                    cx::add_vectors(&mut maa, &read, &vectors);
                    stats.cx.inc_tx_maa();
                    maa
                });
                ("MAR", outcome)
            }
            cmd::SERVER_ASSIGNMENT => {
                stats.cx.inc_rx_sar();
                let outcome = self.server_assignment(request).map(|assigned| {
                    let mut saa = answer(assigned.result);
                    saa.add_avp(cx::user_name_avp(&assigned.private));
                    if let Some(profile) = assigned.profile {
                        saa.add_avp(cx::user_data_avp(profile));
                    }
                    stats.cx.inc_tx_saa();
                    saa
                });
                ("SAR", outcome)
            }
            cmd::LOCATION_INFO => {
                stats.cx.inc_rx_lir();
                let outcome = self.location_info(request).map(|(result, s_cscf)| {
                    let mut lia = answer(result);
                    lia.add_avp(s_cscf);
                    stats.cx.inc_tx_lia();
                    lia
                });
                ("LIR", outcome)
            }
            code => {
                log::warn!("Cx: the command {code} is not supported");
                return answer(CxResult::Base(COMMAND_UNSUPPORTED));
            }
        };
        outcome.unwrap_or_else(|refusal| {
            // The same name as for the SUPI in the other lines.
            let imsi = request.user_name().and_then(|name| name.split('@').next());
            let ue = imsi.map_or("-".to_string(), |imsi| log_ue(&format!("imsi-{imsi}")));
            // A call to a user who is not there is nothing unusual.
            let level = match name {
                "LIR" => log::Level::Info,
                _ => log::Level::Warn,
            };
            log::log!(level, "[{ue}] Cx: {name} refused: {}", refusal.why);
            match name {
                "UAR" => stats.cx.inc_rx_uar_error(),
                "MAR" => stats.cx.inc_rx_mar_error(),
                "SAR" => stats.cx.inc_rx_sar_error(),
                _ => stats.cx.inc_rx_lir_error(),
            }
            let mut answer = answer(refusal.result);
            // TS 29.228 Table 6.1.2.2: an SAA has the private identity when it is known.
            if let Some(private) = request.user_name().filter(|_| name == "SAR") {
                answer.add_avp(cx::user_name_avp(private));
            }
            if let Some(uri) = refusal.server_name {
                answer.add_avp(cx::server_name_avp(&uri));
            }
            answer
        })
    }

    /// TS 29.228 §6.1.1.1. A user that no S-CSCF has gets the name of the one to select in
    /// Server-Capabilities, and no Server-Name of its own.
    fn user_authorization(&self, request: &DiameterMessage) -> Result<(CxResult, Avp), Refusal> {
        let read = UserAuthorizationRequest::read(request)?;
        let subscriber = self.subscriber(&read.user_name, &[&read.public_identity])?;
        // Step 4: the identity made from the IMSI is barred, and the numbers are the others
        // that are registered with it.
        if subscriber.msisdns.is_empty() {
            return Err(refuse(
                CxResult::Base(AUTHORIZATION_REJECTED),
                "the subscriber has no number, so each public identity is barred",
            ));
        }
        // Step 6. A name that is stored is one of a registration, of a call to or from a user
        // who is not registered, or of an authentication that is pending.
        let stored = registration_of(&supi_of(&subscriber))?.s_cscf;
        match read.authorization_type {
            UserAuthorizationType::Registration => Ok(match stored {
                // Another name is from before a change of `hss.cx.s_cscf`. That S-CSCF may be
                // gone, and nothing else would ever take the user away from it.
                Some(name) if name == self.s_cscf => (
                    CxResult::Cx(exp_result::SUBSEQUENT_REGISTRATION),
                    cx::server_name_avp(&name),
                ),
                _ => (
                    CxResult::Cx(exp_result::FIRST_REGISTRATION),
                    cx::server_capabilities_avp(&self.s_cscf),
                ),
            }),
            UserAuthorizationType::RegistrationAndCapabilities => Ok((
                CxResult::Base(SUCCESS),
                cx::server_capabilities_avp(&self.s_cscf),
            )),
            UserAuthorizationType::DeRegistration if stored.is_some() => Ok((
                CxResult::Base(SUCCESS),
                cx::server_name_avp(&stored.unwrap_or_default()),
            )),
            UserAuthorizationType::DeRegistration => Err(refuse(
                CxResult::Cx(exp_result::ERROR_IDENTITY_NOT_REGISTERED),
                "deregistration of a user who is not registered",
            )),
        }
    }

    /// TS 29.228 §6.3.1.
    fn multimedia_auth(
        &self,
        request: &DiameterMessage,
    ) -> Result<(MultimediaAuthRequest, Vec<ImsAkaVector>), Refusal> {
        let read = MultimediaAuthRequest::read(request)?;
        let subscriber = self.subscriber(&read.user_name, &[&read.public_identity])?;
        if read.scheme != auth_scheme::IMS_AKA {
            return Err(refuse(
                CxResult::Cx(exp_result::ERROR_AUTH_SCHEME_NOT_SUPPORTED),
                "the authentication scheme is not Digest-AKAv1-MD5",
            ));
        }
        let supi = supi_of(&subscriber);
        // Step 4: the AUTS is for a vector that this S-CSCF got.
        if read.resynchronisation.is_some() {
            let stored = registration_of(&supi)?.s_cscf;
            if stored.as_ref() != Some(&read.server_name) {
                return Err(unable("an AUTS from an S-CSCF that does not have the user"));
            }
        }
        let count = read.number_of_items.min(MAX_VECTORS);
        let vectors = ims_vectors(&supi, count, read.resynchronisation.as_ref())?;
        // Step 5, after the vectors: a user without keys is not assigned.
        change_registration(&supi, |was| Ok(after_mar(was, &read.server_name)))?;
        Ok((read, vectors))
    }

    /// TS 29.228 §6.1.2.1. Charging-Information and the restoration of an S-CSCF are not
    /// supported.
    fn server_assignment(&self, request: &DiameterMessage) -> Result<Assigned, Refusal> {
        use ServerAssignmentType as Kind;
        let read = ServerAssignmentRequest::read(request)?;
        let public: Vec<&str> = read.public_identities.iter().map(String::as_str).collect();
        let subscriber = match &read.user_name {
            Some(private) => self.subscriber(private, &public)?,
            None => self.subscriber_with(&public)?,
        };
        read.one_identity()?;
        let supi = supi_of(&subscriber);
        let kind = read.assignment_type;
        let (was, is) = change_registration(&supi, |was| after_sar(was, kind, &read.server_name))?;
        if was.state != is.state {
            let ue = log_ue(&supi);
            log::info!("[{ue}] Cx: {:?} -> {:?} ({kind:?})", was.state, is.state);
        }
        let wants_profile = matches!(
            kind,
            Kind::NoAssignment | Kind::Registration | Kind::ReRegistration | Kind::UnregisteredUser
        );
        Ok(Assigned {
            result: match kind {
                // The HSS decides not to keep the name: a new registration gets the same one.
                Kind::TimeoutDeregistrationStoreServerName
                | Kind::UserDeregistrationStoreServerName => {
                    CxResult::Cx(exp_result::SERVER_NAME_NOT_STORED)
                }
                _ => CxResult::Base(SUCCESS),
            },
            private: format!("{}@{}", subscriber.imsi, self.realm),
            profile: (wants_profile && !read.has_user_data)
                .then(|| service_profile(&subscriber, &self.realm)),
        })
    }

    /// TS 29.228 §6.1.4.1. No user has services for the time when they are not registered.
    /// For a call from a user that no S-CSCF has, the answer is that to a first registration.
    fn location_info(&self, request: &DiameterMessage) -> Result<(CxResult, Avp), Refusal> {
        let read = LocationInfoRequest::read(request)?;
        let subscriber = self.subscriber_with(&[&read.public_identity])?;
        let registration = registration_of(&supi_of(&subscriber))?;
        let is_served = registration.state != ImsState::NotRegistered || read.originating;
        match registration.s_cscf.filter(|_| is_served) {
            Some(s_cscf) => Ok((CxResult::Base(SUCCESS), cx::server_name_avp(&s_cscf))),
            None if read.originating => Ok((
                CxResult::Cx(exp_result::UNREGISTERED_SERVICE),
                cx::server_capabilities_avp(&self.s_cscf),
            )),
            None => Err(refuse(
                CxResult::Cx(exp_result::ERROR_IDENTITY_NOT_REGISTERED),
                "the user is not registered",
            )),
        }
    }

    /// The subscriber with the private identity, when the public ones are theirs as well
    /// (TS 29.228 §6.1.1.1 and §6.3.1, steps 1 to 3; §6.1.2.1, steps 1 and 2).
    fn subscriber(
        &self,
        private: &str,
        public: &[&str],
    ) -> Result<NextgcoreImsSubscriber, Refusal> {
        let imsi = self
            .user_of(private)
            .filter(|user| all_digits(user) && user.len() <= 15)
            .ok_or_else(|| unknown_user("the private identity is no IMSI of hss.cx.realm"))?;
        let own = ims_user(NextgcoreImsKey::Imsi(imsi))?
            .ok_or_else(|| unknown_user("no subscriber with IMS has the private identity"))?;
        self.all_of(own, public)
    }

    /// The subscriber with the public identities, for a request without a private one.
    fn subscriber_with(&self, public: &[&str]) -> Result<NextgcoreImsSubscriber, Refusal> {
        let (first, others) = public
            .split_first()
            .ok_or_else(|| unknown_user("the request has no identity"))?;
        self.all_of(self.holder(first)?, others)
    }

    /// `own`, when each of the public identities is theirs.
    fn all_of(
        &self,
        own: NextgcoreImsSubscriber,
        public: &[&str],
    ) -> Result<NextgcoreImsSubscriber, Refusal> {
        for uri in public {
            if !self.own_identity(uri)?.is_of(&own) {
                self.holder(uri)?;
                return Err(refuse(
                    CxResult::Cx(exp_result::ERROR_IDENTITIES_DONT_MATCH),
                    "the public identity belongs to another subscriber",
                ));
            }
        }
        Ok(own)
    }

    fn holder(&self, uri: &str) -> Result<NextgcoreImsSubscriber, Refusal> {
        ims_user(self.own_identity(uri)?.key())?
            .ok_or_else(|| unknown_user("no subscriber with IMS has the public identity"))
    }

    fn own_identity<'a>(&self, uri: &'a str) -> Result<PublicIdentity<'a>, Refusal> {
        self.public_identity(uri)
            .ok_or_else(|| unknown_user("the public identity is none of hss.cx.realm"))
    }

    /// `user` of `user@<realm>`.
    fn user_of<'a>(&self, address: &'a str) -> Option<&'a str> {
        let (user, realm) = address.split_once('@')?;
        realm.eq_ignore_ascii_case(&self.realm).then_some(user)
    }

    fn public_identity<'a>(&self, uri: &'a str) -> Option<PublicIdentity<'a>> {
        // The parameters are no part of a public identity (TS 23.003 §13.4).
        let uri = uri.split(';').next().unwrap_or_default();
        let user = match strip_scheme(uri, "tel:") {
            Some(number) => number.strip_prefix('+').map(PublicIdentity::Number),
            None => {
                let user = self.user_of(strip_scheme(uri, "sip:")?)?;
                Some(match user.strip_prefix('+') {
                    Some(number) => PublicIdentity::Number(number),
                    None => PublicIdentity::Imsi(user),
                })
            }
        };
        user.filter(|one| match one {
            PublicIdentity::Number(digits) | PublicIdentity::Imsi(digits) => all_digits(digits),
        })
    }
}

/// What an SAA says.
struct Assigned {
    result: CxResult,
    private: String,
    profile: Option<String>,
}

/// The service for one connection.
#[derive(Clone)]
pub struct CxConnection {
    service: Arc<CxService>,
    addr: IpAddr,
    warned: Arc<AtomicBool>,
}

impl CxConnection {
    pub fn new(service: Arc<CxService>, addr: IpAddr) -> Self {
        let warned = Arc::default();
        Self {
            service,
            addr,
            warned,
        }
    }

    /// Whether the peer is a listed one, with one warning for the connection if not.
    fn allows(&self, origin_host: &str) -> bool {
        let allowed = self.service.allows(origin_host, self.addr);
        if !allowed && !self.warned.swap(true, Ordering::Relaxed) {
            log::warn!(
                "Cx is refused to {} at {}: it is not in hss.diameter.connections, or there \
                 with another addr",
                peer_name(origin_host),
                self.addr
            );
        }
        allowed
    }

    /// What the HSS offers to a peer that offers `theirs`: Cx to a listed one only.
    pub fn offer(
        &self,
        all: &ApplicationRegistry,
        origin_host: &str,
        theirs: &[ApplicationId],
    ) -> ApplicationRegistry {
        let all = all.clone();
        // A peer that does not ask for Cx is no reason for a warning.
        let wanted = theirs.iter().any(|app| app.id == cx::CX_APPLICATION_ID);
        if wanted && self.allows(origin_host) {
            all
        } else {
            all.without_application(cx::CX_APPLICATION_ID)
        }
    }

    /// [`CxService::answer`] on the pool for blocking work.
    pub async fn answer(
        &self,
        request: DiameterMessage,
        origin_host: &str,
        origin: (String, String),
    ) -> Option<DiameterMessage> {
        let allowed = self.allows(origin_host);
        let service = self.service.clone();
        let run = move || service.answer(&request, allowed, (&origin.0, &origin.1));
        tokio::task::spawn_blocking(run)
            .await
            .inspect_err(|_| log::error!("Cx: the task of a request panicked"))
            .ok()
    }
}

fn supi_of(subscriber: &NextgcoreImsSubscriber) -> String {
    format!("imsi-{}", subscriber.imsi)
}

/// A subscriber with IMS.
fn ims_user(key: NextgcoreImsKey<'_>) -> Result<Option<NextgcoreImsSubscriber>, Refusal> {
    let found = nextgcore_dbi_ims_subscriber(key).map_err(|e| store_failed(&e))?;
    Ok(found.filter(|one| one.enabled))
}

/// `count` vectors with a SEQ of its own each, after the resynchronisation if there is one.
fn ims_vectors(
    supi: &str,
    count: u32,
    resynchronisation: Option<&Resynchronisation>,
) -> Result<Vec<ImsAkaVector>, Refusal> {
    ims_vectors_with(
        supi,
        count,
        resynchronisation,
        nextgcore_dbi_update_sqn_since,
    )
}

/// [`ims_vectors`] with the conditional write of the SQN. The stored SQN is the next one to
/// use, as the UDM has it. A vector is made only after the write has taken its SEQ.
fn ims_vectors_with(
    supi: &str,
    count: u32,
    resynchronisation: Option<&Resynchronisation>,
    store: impl Fn(&str, u64, u64) -> DbiResult<bool>,
) -> Result<Vec<ImsAkaVector>, Refusal> {
    for _ in 0..SQN_ATTEMPTS {
        let info = nextgcore_dbi_auth_info(supi).map_err(|e| store_failed(&e))?;
        let opc = milenage_opc(&info)?;
        let stored = info.sqn & sqn::MAX_SQN;
        let first = match resynchronisation {
            None => stored,
            Some((rand, auts)) => {
                let sqn_ms = milenage::milenage_auts(&opc, &info.k, rand, auts)
                    .map_err(|_| unable("the MAC-S of the AUTS is wrong"))?;
                sqn::after_resync(stored, sqn::from_bytes(sqn_ms))
            }
        };
        // The IND of the record stays what it is.
        let next = sqn::with_ind(sqn::advance(first, u64::from(count)), sqn::ind(stored));
        if !store(supi, stored, next).map_err(|e| store_failed(&e))? {
            continue;
        }
        return (0..u64::from(count))
            .map(|step| {
                let sqn = sqn::with_ind(sqn::advance(first, step), IMS_IND);
                let amf = without_separation_bit(info.amf);
                ims_vector(&opc, &info.k, fresh_rand(), sqn, amf)
            })
            .collect();
    }
    Err(unable("the SQN was stored by somebody else each time"))
}

/// The OPc of a subscriber with MILENAGE. The HSS has no other algorithm.
fn milenage_opc(info: &NextgcoreDbiAuthInfo) -> Result<[u8; 16], Refusal> {
    let algorithm = info.algorithm_id.trim();
    if !algorithm.is_empty() && !algorithm.eq_ignore_ascii_case("milenage") {
        return Err(unable("the algorithmId of the subscriber is not MILENAGE"));
    }
    if info.use_opc {
        return Ok(info.opc);
    }
    milenage::milenage_opc(&info.k, &info.op).map_err(|_| unable("OPc cannot be computed"))
}

/// The AMF of a subscriber with the separation bit 0: a vector with 1 is for the access to
/// EPS or 5GS only (TS 33.102 Annex H, TS 33.401 §6.1.2).
fn without_separation_bit([first, second]: [u8; 2]) -> [u8; 2] {
    [first & 0x7f, second]
}

/// The vector for RAND, SQN and AMF (TS 33.102 §6.3.2).
fn ims_vector(
    opc: &[u8; 16],
    k: &[u8; 16],
    rand: [u8; 16],
    sqn: u64,
    amf: [u8; 2],
) -> Result<ImsAkaVector, Refusal> {
    let failed = |_| unable("the vector cannot be computed");
    let sqn = sqn::to_bytes(sqn);
    let (mac_a, _) = milenage::milenage_f1(opc, k, &rand, &sqn, &amf).map_err(failed)?;
    let (xres, ck, ik, ak, _) = milenage::milenage_f2345(opc, k, &rand).map_err(failed)?;
    let mut autn = [0; 16];
    for (octet, (sqn, ak)) in autn.iter_mut().zip(sqn.iter().zip(ak)) {
        *octet = sqn ^ ak;
    }
    autn[6..8].copy_from_slice(&amf);
    autn[8..].copy_from_slice(&mac_a);
    Ok(ImsAkaVector {
        rand,
        autn,
        xres,
        ck,
        ik,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_dbi::ims_registration::{
        ims_registration, replace_ims_registration, ImsRegistration,
    };
    use nextgcore_dbi::test_store;
    use nextgcore_diameter::avp::{find_vendor_avp, AvpData};
    use nextgcore_diameter::{avp_code, s6a, NEXTGCORE_3GPP_VENDOR_ID};
    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;

    const REALM: &str = "ims.mnc001.mcc001.3gppnetwork.org";
    const S_CSCF: &str = "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060";

    /// TS 35.208 test set 1.
    const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
    const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
    const RAND: &str = "23553cbe9637a89d218ae64dae47bf35";

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let octet = |at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("hex");
        std::array::from_fn(octet)
    }

    fn connection(identity: &str, addr: &str) -> DiamConnection {
        DiamConnection {
            identity: identity.to_string(),
            addr: addr.to_string(),
            port: 0,
            tc_timer: 0,
        }
    }

    fn settings() -> CxYaml {
        CxYaml {
            realm: REALM.to_string(),
            s_cscf: S_CSCF.to_string(),
        }
    }

    fn service() -> CxService {
        CxService::new(&settings(), &[connection("cscf.example.org", "")]).expect("a service")
    }

    /// The store, for one test at a time.
    struct Store(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

    impl Store {
        fn new() -> Self {
            let guard = test_store::TEST_STORE_LOCK.blocking_lock();
            test_store::enable();
            Self(guard)
        }

        fn add(&self, imsi: &str, numbers: &[&str], ims: bool) {
            let mut record = nextgcore_dbi::mongodb::bson::doc! {
                "imsi": imsi, "msisdn": numbers.to_vec(),
            };
            if ims {
                record.insert(
                    "ims",
                    nextgcore_dbi::mongodb::bson::doc! { "enabled": true },
                );
            }
            test_store::provision_subscriber_document(&supi(imsi), record);
        }

        fn keys(&self, imsi: &str, sqn: u64, algorithm: Option<&str>) {
            let keys = nextgcore_dbi::subscription::NextgcoreDbiAuthProvision {
                k_hex: K.to_string(),
                opc_hex: Some(OPC.to_string()),
                amf_hex: "b9b9".to_string(),
                sqn,
                algorithm_id: algorithm.map(str::to_string),
                ..Default::default()
            };
            nextgcore_dbi::subscription::nextgcore_dbi_provision_auth_info(&supi(imsi), &keys)
                .expect("keys");
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            test_store::disable();
        }
    }

    fn supi(imsi: &str) -> String {
        format!("imsi-{imsi}")
    }

    const ANNA: &str = "001010000000001";
    const BERT: &str = "001010000000002";
    const PLAIN: &str = "001010000000003";

    fn private(imsi: &str) -> String {
        format!("{imsi}@{REALM}")
    }

    /// Two subscribers with IMS and one without.
    fn three(sqn: u64) -> Store {
        let store = Store::new();
        store.add(ANNA, &["15550001", "15550011"], true);
        store.add(BERT, &["15550002"], true);
        store.add(PLAIN, &["15550003"], false);
        store.keys(ANNA, sqn, None);
        store
    }

    fn vendor(code: u32, data: AvpData) -> Avp {
        Avp::vendor_mandatory(code, NEXTGCORE_3GPP_VENDOR_ID, data)
    }

    fn uar(user: &str, public: &str, kind: Option<i32>) -> DiameterMessage {
        let mut uar = cx::create_uar("s;1", "cscf.example.org", REALM, REALM, public, REALM);
        let user = AvpData::Utf8String(user.to_string());
        uar.add_avp(Avp::mandatory(avp_code::USER_NAME, user));
        if let Some(kind) = kind {
            let kind = AvpData::Enumerated(kind);
            uar.add_avp(vendor(cx::avp::USER_AUTHORIZATION_TYPE, kind));
        }
        uar
    }

    fn mar(
        user: &str,
        public: &str,
        count: u32,
        scheme: &str,
        resync: Option<&[u8]>,
    ) -> DiameterMessage {
        let host = "cscf.example.org";
        let mut mar = cx::create_mar("s;1", host, REALM, REALM, public, user, count, scheme);
        if let Some(data) = resync {
            let data = AvpData::OctetString(data.to_vec().into());
            for avp in &mut mar.avps {
                if avp.code == cx::avp::SIP_AUTH_DATA_ITEM {
                    let mut parts = avp.parse_grouped().expect("grouped");
                    parts.push(vendor(cx::avp::SIP_AUTHORIZATION, data.clone()));
                    avp.data = AvpData::Grouped(parts);
                }
            }
        }
        mar
    }

    fn annas_mar(count: u32, resync: Option<&[u8]>) -> DiameterMessage {
        let public = format!("sip:+15550001@{REALM}");
        mar(&private(ANNA), &public, count, auth_scheme::IMS_AKA, resync)
    }

    /// The Server-Name of each request.
    const OWN: &str = "sip:cscf.example.org";

    fn sar(
        user: Option<&str>,
        public: &[&str],
        kind: ServerAssignmentType,
        s_cscf: &str,
        has_user_data: bool,
    ) -> DiameterMessage {
        let host = "cscf.example.org";
        let mut sar = cx::create_sar("s;1", host, REALM, REALM, "", s_cscf, kind);
        sar.avps.retain(|avp| {
            ![
                cx::avp::PUBLIC_IDENTITY,
                cx::avp::USER_DATA_ALREADY_AVAILABLE,
            ]
            .contains(&avp.code)
        });
        if let Some(user) = user {
            sar.add_avp(cx::user_name_avp(user));
        }
        for public in public {
            let public = AvpData::Utf8String(public.to_string());
            sar.add_avp(vendor(cx::avp::PUBLIC_IDENTITY, public));
        }
        let available = AvpData::Enumerated(i32::from(has_user_data));
        sar.add_avp(vendor(cx::avp::USER_DATA_ALREADY_AVAILABLE, available));
        sar
    }

    fn annas_sar(kind: ServerAssignmentType, s_cscf: &str) -> DiameterMessage {
        let public = format!("sip:+15550001@{REALM}");
        sar(Some(&private(ANNA)), &[&public], kind, s_cscf, false)
    }

    fn lir(public: &str, originating: bool) -> DiameterMessage {
        let mut lir = DiameterMessage::new_request(cmd::LOCATION_INFO, cx::CX_APPLICATION_ID);
        let public = AvpData::Utf8String(public.to_string());
        lir.add_avp(vendor(cx::avp::PUBLIC_IDENTITY, public));
        if originating {
            let originating = AvpData::Enumerated(0);
            lir.add_avp(vendor(cx::avp::ORIGINATING_REQUEST, originating));
        }
        lir
    }

    /// The profile in an SAA.
    fn profile(saa: &DiameterMessage) -> Option<String> {
        let data = saa.find_vendor_avp(cx::avp::USER_DATA, NEXTGCORE_3GPP_VENDOR_ID)?;
        let xml = data.as_octet_string().expect("octets").to_vec();
        Some(String::from_utf8(xml).expect("UTF-8"))
    }

    fn annas_state() -> ImsRegistration {
        ims_registration(&supi(ANNA))
            .expect("read")
            .unwrap_or_default()
    }

    fn anna_is(state: ImsState, s_cscf: Option<&str>, auth_pending: bool) {
        let old = ims_registration(&supi(ANNA)).expect("read");
        let new = ImsRegistration {
            state,
            s_cscf: s_cscf.map(str::to_string),
            auth_pending,
        };
        assert!(replace_ims_registration(&supi(ANNA), old.as_ref(), &new).expect("written"));
    }

    /// Each time another HSS, as after a restart: only the store has the registrations.
    fn ask(request: &DiameterMessage) -> DiameterMessage {
        service().answer(request, true, ("hss.example.org", "example.org"))
    }

    /// Result-Code, Experimental-Result-Code and Server-Name.
    fn outcome(answer: &DiameterMessage) -> (Option<u32>, Option<u32>, Option<&str>) {
        let name = answer
            .find_vendor_avp(cx::avp::SERVER_NAME, NEXTGCORE_3GPP_VENDOR_ID)
            .and_then(Avp::as_utf8_string);
        (
            answer.result_code(),
            s6a::experimental_result_code(answer),
            name,
        )
    }

    /// The Server-Name in Server-Capabilities, which has nothing else.
    fn to_select(answer: &DiameterMessage) -> Option<String> {
        let avp = answer.find_vendor_avp(cx::avp::SERVER_CAPABILITIES, NEXTGCORE_3GPP_VENDOR_ID)?;
        let parts = avp.parse_grouped().expect("grouped");
        assert_eq!(parts.len(), 1, "{parts:?}");
        let name = find_vendor_avp(&parts, cx::avp::SERVER_NAME, NEXTGCORE_3GPP_VENDOR_ID);
        name.and_then(Avp::as_utf8_string).map(str::to_string)
    }

    /// RAND, SQN, AMF and whether the MAC is good, as the USIM sees each vector.
    fn on_the_usim(answer: &DiameterMessage) -> Vec<([u8; 16], u64, [u8; 2])> {
        let (k, opc) = (hex(K), hex(OPC));
        let items = answer.avps.iter();
        items
            .filter(|avp| avp.code == cx::avp::SIP_AUTH_DATA_ITEM)
            .map(|item| {
                let parts = item.parse_grouped().expect("grouped");
                let part = |code| {
                    find_vendor_avp(&parts, code, NEXTGCORE_3GPP_VENDOR_ID)
                        .and_then(Avp::as_octet_string)
                        .expect("octets")
                        .to_vec()
                };
                let challenge = part(cx::avp::SIP_AUTHENTICATE);
                let rand: [u8; 16] = challenge[..16].try_into().expect("RAND");
                let autn: [u8; 16] = challenge[16..].try_into().expect("AUTN");
                let (res, ck, ik, ak, _) =
                    milenage::milenage_f2345(&opc, &k, &rand).expect("f2 to f5");
                assert_eq!(part(cx::avp::SIP_AUTHORIZATION), res);
                assert_eq!(part(cx::avp::CONFIDENTIALITY_KEY), ck);
                assert_eq!(part(cx::avp::INTEGRITY_KEY), ik);
                let sqn: [u8; 6] = std::array::from_fn(|at| autn[at] ^ ak[at]);
                let amf = [autn[6], autn[7]];
                let (mac, _) = milenage::milenage_f1(&opc, &k, &rand, &sqn, &amf).expect("f1");
                assert_eq!(autn[8..], mac);
                (rand, sqn::from_bytes(sqn), amf)
            })
            .collect()
    }

    /// RAND and AUTS of a USIM whose SQN is `sqn`.
    fn auts(sqn: u64) -> Vec<u8> {
        let (k, opc, rand) = (hex(K), hex(OPC), hex(RAND));
        let sqn = sqn::to_bytes(sqn);
        let (_, _, _, _, ak) = milenage::milenage_f2345(&opc, &k, &rand).expect("f5*");
        let (_, mac) = milenage::milenage_f1(&opc, &k, &rand, &sqn, &[0, 0]).expect("f1*");
        let hidden = sqn.iter().zip(ak).map(|(sqn, ak)| sqn ^ ak);
        rand.into_iter().chain(hidden).chain(mac).collect()
    }

    fn stored() -> u64 {
        test_store::stored_sqn(&supi(ANNA)).expect("an SQN")
    }

    /// TS 35.208 §4.3.1 and the sets of f2 to f5: the published values of test set 1.
    #[test]
    fn a_vector_is_the_one_of_the_published_test_set() {
        let (k, opc) = (hex(K), hex(OPC));
        let Ok(vector) = ims_vector(&opc, &k, hex(RAND), 0xff9b_b4d0_b607, [0xb9, 0xb9]) else {
            panic!("no vector");
        };
        assert_eq!(vector.rand, hex(RAND));
        // SQN xor AK, AMF, MAC-A.
        assert_eq!(vector.autn, hex("55f328b43577b9b94a9ffac354dfafb3"));
        assert_eq!(vector.xres, hex("a54211d5e3ba50bf"));
        assert_eq!(vector.ck, hex("b40ba9a3c58b2a05bbf0d987b21bf8cb"));
        assert_eq!(vector.ik, hex("f769bcd751044604127672711c6d3441"));
    }

    #[test]
    fn a_registration_gets_the_s_cscf() {
        let _store = three(0);
        let first = (None, Some(2001), None);
        for public in [
            format!("sip:+15550001@{REALM}"),
            format!("SIP:+15550011@{};user=phone", REALM.to_uppercase()),
            "tel:+15550001".to_string(),
            format!("sip:{ANNA}@{REALM}"),
        ] {
            for kind in [None, Some(0)] {
                let uaa = ask(&uar(&private(ANNA), &public, kind));
                assert_eq!(outcome(&uaa), first, "{public}");
                assert_eq!(to_select(&uaa).as_deref(), Some(S_CSCF));
            }
        }
        let public = format!("sip:+15550001@{REALM}");
        let uaa = ask(&uar(&private(ANNA), &public, Some(2)));
        assert_eq!(outcome(&uaa), (Some(2001), None, None));
        assert_eq!(to_select(&uaa).as_deref(), Some(S_CSCF));
        // Not registered.
        let uaa = ask(&uar(&private(ANNA), &public, Some(1)));
        assert_eq!(outcome(&uaa), (None, Some(5003), None));
        assert_eq!(to_select(&uaa), None);
    }

    /// TS 29.228 §6.1.1.1 and §6.3.1, steps 1 to 3: the same for both requests.
    #[test]
    fn the_two_identities_have_to_be_of_one_subscriber_with_ims() {
        let store = three(0x40);
        store.keys(PLAIN, 0x40, None);
        let (unknown, other) = (Some(5001), Some(5002));
        let own = format!("sip:+15550001@{REALM}");
        for (user, public, wanted) in [
            // The private identity.
            (private("001019999999999"), own.clone(), unknown),
            (private("+15550001"), own.clone(), unknown),
            (ANNA.to_string(), own.clone(), unknown),
            (format!("{ANNA}@example.org"), own.clone(), unknown),
            (private(""), own, unknown),
            // Without IMS, also when both identities are of that subscriber.
            (private(PLAIN), format!("sip:+15550003@{REALM}"), unknown),
            // The public identity.
            (private(ANNA), format!("sip:+15550002@{REALM}"), other),
            (private(ANNA), "tel:+15550002".to_string(), other),
            (private(ANNA), format!("sip:{BERT}@{REALM}"), other),
            (private(ANNA), format!("sip:+15550003@{REALM}"), unknown),
            (private(ANNA), format!("sip:+15559999@{REALM}"), unknown),
            (private(ANNA), format!("sip:15550001@{REALM}"), unknown),
            (private(ANNA), "sip:+15550001@example.org".into(), unknown),
            (private(ANNA), format!("sip:+{ANNA}@{REALM}"), unknown),
            (private(ANNA), "tel:15550001".to_string(), unknown),
            (private(ANNA), "+15550001".to_string(), unknown),
        ] {
            let uaa = ask(&uar(&user, &public, None));
            assert_eq!(outcome(&uaa), (None, wanted, None), "{user} {public}");
            let maa = ask(&mar(&user, &public, 1, auth_scheme::IMS_AKA, None));
            assert_eq!(outcome(&maa), (None, wanted, None), "{user} {public}");
            assert!(on_the_usim(&maa).is_empty());
        }
        assert_eq!(stored(), 0x40, "a refused MAR takes no SEQ");
    }

    /// TS 29.228 §6.1.1.1, step 4.
    #[test]
    fn a_subscriber_with_barred_identities_only_may_not_register() {
        let store = three(0);
        store.add(ANNA, &[], true);
        let uaa = ask(&uar(&private(ANNA), &format!("sip:{ANNA}@{REALM}"), None));
        assert_eq!(outcome(&uaa), (Some(5003), None, None));
    }

    /// The vector has the stored SEQ, the IND of IMS and no separation bit; the record gets
    /// the next SEQ and keeps its IND.
    #[test]
    fn a_vector_takes_the_stored_seq() {
        let _store = three(0x1_0045);
        let maa = ask(&annas_mar(1, None));
        assert_eq!(maa.result_code(), Some(2001));
        let [(first, sqn, amf)] = on_the_usim(&maa)[..] else {
            panic!("not one vector");
        };
        assert_eq!((sqn, amf), (0x1_0041, [0x39, 0xb9]));
        assert_eq!(stored(), 0x1_0065);

        let maa = ask(&annas_mar(1, None));
        let [(second, sqn, _)] = on_the_usim(&maa)[..] else {
            panic!("not one vector");
        };
        assert_eq!(sqn, 0x1_0061);
        assert_ne!(first, second, "a RAND used twice");
    }

    #[test]
    fn each_of_several_vectors_has_its_own_seq() {
        let _store = three(0x100);
        let sqns = |maa: DiameterMessage| on_the_usim(&maa).iter().map(|v| v.1).collect::<Vec<_>>();
        assert_eq!(sqns(ask(&annas_mar(3, None))), [0x101, 0x121, 0x141]);
        assert_eq!(stored(), 0x160);
        // Not more than five.
        assert_eq!(sqns(ask(&annas_mar(u32::MAX, None))).len(), 5);
        assert_eq!(stored(), 0x200);
    }

    #[test]
    fn a_resynchronisation_goes_on_after_the_usim() {
        let _store = three(0x100);
        // The S-CSCF has to be the one that got the vector.
        for other in [None, Some(S_CSCF)] {
            anna_is(ImsState::NotRegistered, other, true);
            let maa = ask(&annas_mar(1, Some(&auts(0x8002))));
            assert_eq!(outcome(&maa), (Some(5012), None, None));
            assert_eq!(stored(), 0x100);
        }
        anna_is(ImsState::NotRegistered, Some(OWN), true);
        let maa = ask(&annas_mar(1, Some(&auts(0x8002))));
        assert_eq!(on_the_usim(&maa)[0].1, 0x8021);
        assert_eq!(stored(), 0x8040);
        // The same AUTS again: the stored SEQ is ahead and stays so.
        let maa = ask(&annas_mar(1, Some(&auts(0x8002))));
        assert_eq!(on_the_usim(&maa)[0].1, 0x8041);
        assert_eq!(stored(), 0x8060);
    }

    #[test]
    fn a_wrong_auts_changes_nothing() {
        let _store = three(0x100);
        anna_is(ImsState::NotRegistered, Some(OWN), true);
        let mut wrong = auts(0x8002);
        wrong[29] ^= 1;
        let maa = ask(&annas_mar(1, Some(&wrong)));
        assert_eq!(outcome(&maa), (Some(5012), None, None));
        assert!(on_the_usim(&maa).is_empty());
        assert_eq!(stored(), 0x100);
    }

    #[test]
    fn another_scheme_or_algorithm_is_refused() {
        let store = three(0x100);
        let public = format!("sip:+15550001@{REALM}");
        for scheme in ["Unknown", "SIP Digest", "Digest-AKAv2-SHA-256"] {
            let maa = ask(&mar(&private(ANNA), &public, 1, scheme, None));
            assert_eq!(outcome(&maa), (None, Some(5006), None), "{scheme}");
        }
        for algorithm in ["tuak", "7"] {
            store.keys(ANNA, 0x100, Some(algorithm));
            let maa = ask(&annas_mar(1, None));
            assert_eq!(outcome(&maa), (Some(5012), None, None), "{algorithm}");
        }
        assert_eq!(stored(), 0x100);
        assert_eq!(annas_state(), ImsRegistration::default());
        store.keys(ANNA, 0x100, Some("MILENAGE"));
        assert_eq!(ask(&annas_mar(1, None)).result_code(), Some(2001));
    }

    #[test]
    fn a_subscriber_without_keys_gets_no_vector() {
        let _store = three(0);
        let public = format!("sip:+15550002@{REALM}");
        let maa = ask(&mar(&private(BERT), &public, 1, auth_scheme::IMS_AKA, None));
        assert_eq!(outcome(&maa), (Some(5012), None, None));
    }

    /// The UDM stores the SQN between the read and the write: the HSS reads again.
    #[test]
    fn a_refused_write_is_tried_five_times() {
        let _store = three(0x100);
        let writes = AtomicUsize::new(0);
        let run = |refusals: usize| {
            writes.store(0, Ordering::Relaxed);
            ims_vectors_with(&supi(ANNA), 1, None, |supi, read, next| {
                if writes.fetch_add(1, Ordering::Relaxed) < refusals {
                    let other = sqn::advance(read, 1);
                    assert!(nextgcore_dbi_update_sqn_since(supi, read, other)?);
                }
                nextgcore_dbi_update_sqn_since(supi, read, next)
            })
        };
        assert!(run(4).is_ok());
        assert_eq!(writes.load(Ordering::Relaxed), 5);
        assert_eq!(stored(), 0x1a0, "four steps of the UDM and one of the HSS");

        let Err(refusal) = run(usize::MAX) else {
            panic!("a vector without a stored SQN");
        };
        assert!(matches!(refusal.result, CxResult::Base(UNABLE_TO_COMPLY)));
        assert_eq!(writes.load(Ordering::Relaxed), 5);
    }

    /// The UDM's way to a vector: read, take the SQN with the IND 0, store the next one.
    fn udm_takes_one() -> Option<u64> {
        let read = nextgcore_dbi_auth_info(&supi(ANNA)).expect("keys").sqn;
        let sqn = sqn::with_ind(read, 0);
        nextgcore_dbi_update_sqn_since(&supi(ANNA), sqn, sqn::advance(sqn, 1))
            .expect("a write")
            .then_some(sqn)
    }

    #[test]
    fn the_udm_and_the_hss_never_give_one_seq_twice() {
        let _store = three(0x100);
        let given = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        let sqn = udm_takes_one();
                        given.lock().expect("given").extend(sqn);
                    }
                });
                scope.spawn(|| {
                    for _ in 0..200 {
                        let sqns = on_the_usim(&ask(&annas_mar(2, None)));
                        let sqns = sqns.into_iter().map(|v| v.1);
                        given.lock().expect("given").extend(sqns);
                    }
                });
            }
        });
        let given = given.into_inner().expect("given");
        let seqs: HashSet<u64> = given.iter().map(|sqn| sqn >> 5).collect();
        assert!(given.len() >= 400, "{} vectors", given.len());
        assert_eq!(seqs.len(), given.len(), "a SEQ given twice");
        assert_eq!(stored() >> 5, 8 + given.len() as u64, "a SEQ left out");
    }

    #[test]
    fn a_command_that_is_not_served_is_unsupported() {
        let push = DiameterMessage::new_request(cmd::PUSH_PROFILE, cx::CX_APPLICATION_ID);
        let answer = ask(&push);
        assert_eq!(outcome(&answer), (Some(3001), None, None));
        assert!(answer.header.is_error());
    }

    /// A registration from its first request to the last one.
    #[test]
    fn a_registration_is_kept_until_it_ends() {
        use ServerAssignmentType as Kind;
        let _store = three(0);
        let number = format!("sip:+15550001@{REALM}");
        let may_register = |kind| outcome_of(&ask(&uar(&private(ANNA), &number, kind)));
        let s_cscf = |name: &str| Some(name.to_string());
        let mar = |name: &str| {
            let mut mar = annas_mar(1, None);
            mar.avps.retain(|avp| avp.code != cx::avp::SERVER_NAME);
            mar.add_avp(cx::server_name_avp(name));
            mar
        };
        let where_is = |public: &str| outcome_of(&ask(&lir(public, false)));
        let gone = (None, Some(5003), None);

        let select = s_cscf(&format!("select {S_CSCF}"));
        let first = (None, Some(2001), select.clone());
        assert_eq!(may_register(None), first);
        assert_eq!(where_is("tel:+15550001"), gone);
        assert_eq!(ask(&mar(S_CSCF)).result_code(), Some(2001));
        // The challenge goes through the I-CSCF again. Nobody can call the user yet.
        assert_eq!(may_register(None), (None, Some(2002), s_cscf(S_CSCF)));
        assert_eq!(may_register(Some(1)), (Some(2001), None, s_cscf(S_CSCF)));
        assert_eq!(where_is("tel:+15550001"), gone);

        let saa = ask(&annas_sar(Kind::Registration, S_CSCF));
        assert_eq!(outcome(&saa), (Some(2001), None, None));
        assert_eq!(saa.user_name(), Some(private(ANNA).as_str()));
        let xml = profile(&saa).expect("a profile");
        assert!(xml.contains("<Identity>tel:+15550011</Identity>"), "{xml}");
        assert_eq!(may_register(None), (None, Some(2002), s_cscf(S_CSCF)));
        assert_eq!(may_register(Some(2)), (Some(2001), None, select));
        // Each public identity of the user is registered.
        for public in [&number, "tel:+15550011", &format!("sip:{ANNA}@{REALM}")] {
            assert_eq!(where_is(public), (Some(2001), None, s_cscf(S_CSCF)));
        }
        // A registration again, while the HSS has the user as registered.
        assert_eq!(ask(&mar(S_CSCF)).result_code(), Some(2001));
        let again = ask(&annas_sar(Kind::Registration, S_CSCF));
        assert_eq!(outcome(&again), (Some(2001), None, None));
        // Another S-CSCF takes the user over, and the first one then has no say.
        assert_eq!(ask(&mar(OWN)).result_code(), Some(2001));
        assert_eq!(where_is(&number), (Some(2001), None, s_cscf(OWN)));
        let late = ask(&annas_sar(Kind::TimeoutDeregistration, S_CSCF));
        assert_eq!(outcome(&late), (None, Some(5005), Some(OWN)));
        assert_eq!(late.user_name(), Some(private(ANNA).as_str()));
        assert_eq!(profile(&late), None);
        let saa = ask(&annas_sar(Kind::Registration, OWN));
        assert_eq!(outcome(&saa), (Some(2001), None, None));

        assert_eq!(may_register(Some(1)), (Some(2001), None, s_cscf(OWN)));
        let saa = ask(&annas_sar(Kind::UserDeregistration, OWN));
        assert_eq!(outcome(&saa), (Some(2001), None, None));
        assert_eq!(profile(&saa), None);
        assert_eq!(where_is(&number), gone);
        assert_eq!(may_register(Some(1)), gone);
        assert_eq!(may_register(None), first);
    }

    /// [`outcome`], with "select" before a name in Server-Capabilities.
    fn outcome_of(answer: &DiameterMessage) -> (Option<u32>, Option<u32>, Option<String>) {
        let (base, experimental, name) = outcome(answer);
        let select = to_select(answer);
        assert!(name.is_none() || select.is_none(), "two names");
        let select = select.map(|name| format!("select {name}"));
        (base, experimental, name.map(str::to_string).or(select))
    }

    /// The S-CSCF of `hss.cx` may be another one than the one that had the user.
    #[test]
    fn a_registration_goes_to_the_s_cscf_of_the_settings() {
        let _store = three(0);
        let number = format!("sip:+15550001@{REALM}");
        anna_is(ImsState::Registered, Some("sip:old.example.org"), false);
        let uaa = ask(&uar(&private(ANNA), &number, None));
        assert_eq!(outcome(&uaa), (None, Some(2001), None));
        assert_eq!(to_select(&uaa).as_deref(), Some(S_CSCF));
        let uaa = ask(&uar(&private(ANNA), &number, Some(1)));
        let old = Some("sip:old.example.org");
        assert_eq!(outcome(&uaa), (Some(2001), None, old));
    }

    /// Which assignment types give the profile, and what the others answer.
    #[test]
    fn the_profile_is_for_an_s_cscf_that_needs_it() {
        use ServerAssignmentType as Kind;
        let _store = three(0);
        let number = format!("sip:+15550001@{REALM}");
        let success = (Some(2001), None, None);
        for (kind, wanted, has_profile) in [
            (Kind::NoAssignment, success, true),
            (Kind::Registration, success, true),
            (Kind::ReRegistration, success, true),
            (Kind::UnregisteredUser, success, true),
            (Kind::TimeoutDeregistration, success, false),
            (Kind::UserDeregistration, success, false),
            (
                Kind::TimeoutDeregistrationStoreServerName,
                (None, Some(2004), None),
                false,
            ),
            (
                Kind::UserDeregistrationStoreServerName,
                (None, Some(2004), None),
                false,
            ),
            (Kind::AdministrativeDeregistration, success, false),
            (Kind::AuthenticationFailure, success, false),
            (Kind::AuthenticationTimeout, success, false),
            (Kind::DeregistrationTooMuchData, success, false),
        ] {
            for has_user_data in [false, true] {
                anna_is(ImsState::Registered, Some(OWN), false);
                let private = private(ANNA);
                let saa = ask(&sar(Some(&private), &[&number], kind, OWN, has_user_data));
                assert_eq!(outcome(&saa), wanted, "{kind:?}");
                let gets_it = has_profile && !has_user_data;
                assert_eq!(profile(&saa).is_some(), gets_it, "{kind:?}");
                assert_eq!(saa.user_name(), Some(private.as_str()));
            }
        }
    }

    /// TS 29.228 §6.1.2.1, steps 1 to 3, and Table 6.1.2.1.
    #[test]
    fn a_sar_is_for_one_subscriber_with_ims() {
        use ServerAssignmentType as Kind;
        let _store = three(0);
        let (anna, bert, plain) = (private(ANNA), private(BERT), private(PLAIN));
        let (one, two) = ("tel:+15550001", "tel:+15550011");
        let (berts, plains) = ("tel:+15550002", "tel:+15550003");
        let (ok, unknown) = ((Some(2001), None), (None, Some(5001)));
        let other = (None, Some(5002));
        for (user, public, kind, wanted) in [
            (Some(&anna), &[one][..], Kind::Registration, ok),
            (Some(&bert), &[one], Kind::Registration, other),
            (Some(&anna), &[berts], Kind::Registration, other),
            (Some(&anna), &[plains], Kind::Registration, unknown),
            (Some(&plain), &[plains], Kind::Registration, unknown),
            (Some(&anna), &["tel:+1"], Kind::Registration, unknown),
            // Several identities: for a deregistration only, and all of one subscriber.
            (
                Some(&anna),
                &[one, two],
                Kind::Registration,
                (Some(5009), None),
            ),
            (
                Some(&anna),
                &[one, two],
                Kind::NoAssignment,
                (Some(5009), None),
            ),
            (Some(&anna), &[one, berts], Kind::Registration, other),
            (Some(&anna), &[one, two], Kind::UserDeregistration, ok),
            (Some(&anna), &[one, berts], Kind::UserDeregistration, other),
            (None, &[one, two], Kind::UserDeregistration, ok),
            (None, &[one, berts], Kind::UserDeregistration, other),
            (None, &[plains], Kind::UserDeregistration, unknown),
            // Without an identity of one kind.
            (Some(&anna), &[], Kind::UserDeregistration, ok),
            (Some(&anna), &[], Kind::Registration, (Some(5005), None)),
            (None, &[], Kind::UserDeregistration, (Some(5005), None)),
            (None, &[one], Kind::Registration, (Some(5005), None)),
            (
                None,
                &[one],
                Kind::AuthenticationFailure,
                (Some(5005), None),
            ),
            (None, &[one], Kind::UnregisteredUser, ok),
            (None, &[one], Kind::NoAssignment, ok),
        ] {
            anna_is(ImsState::Registered, Some(OWN), false);
            let saa = ask(&sar(user.map(String::as_str), public, kind, OWN, false));
            let (base, experimental, _) = outcome(&saa);
            let of = user.is_some();
            assert_eq!((base, experimental), wanted, "{of} {public:?} {kind:?}");
            if wanted == ok {
                // Also when the request has only the public one.
                assert_eq!(saa.user_name(), Some(anna.as_str()));
            } else {
                assert_eq!(profile(&saa), None);
                assert_eq!(annas_state().state, ImsState::Registered, "changed");
                let bert = ims_registration(&supi(BERT)).expect("read");
                assert_eq!(bert, None);
            }
        }
    }

    /// TS 29.228 §6.1.4.1.
    #[test]
    fn a_call_finds_the_s_cscf() {
        let _store = three(0);
        let gone = (None, Some(5003), None);
        let found = (Some(2001), None, Some(OWN));
        let unassigned = (None, Some(2003), None);
        for (state, s_cscf, to, from) in [
            (ImsState::NotRegistered, None, gone, unassigned),
            (ImsState::NotRegistered, Some(OWN), gone, found),
            (ImsState::Registered, Some(OWN), found, found),
            (ImsState::Unregistered, Some(OWN), found, found),
        ] {
            anna_is(state, s_cscf, false);
            let public = format!("sip:+15550001@{REALM}");
            assert_eq!(outcome(&ask(&lir(&public, false))), to, "{state:?}");
            let lia = ask(&lir(&public, true));
            assert_eq!(outcome(&lia), from, "{state:?}");
            let select = (from == unassigned).then_some(S_CSCF);
            assert_eq!(to_select(&lia).as_deref(), select, "{state:?}");
        }
        for public in [
            "tel:+15559999",
            "tel:+15550003",
            "sip:+15550001@example.org",
        ] {
            let lia = ask(&lir(public, false));
            assert_eq!(outcome(&lia), (None, Some(5001), None), "{public}");
        }
    }

    #[test]
    fn only_a_listed_peer_is_allowed() {
        let peers = [
            connection("icscf.example.org", ""),
            connection("scscf.example.org", "10.0.0.6"),
            connection("six.example.org", "2001:DB8:0:0::6"),
        ];
        let service = CxService::new(&settings(), &peers).expect("a service");
        let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
        for (host, addr, allowed) in [
            ("icscf.example.org", "10.0.0.9", true),
            ("ICSCF.example.org", "10.0.0.9", true),
            ("scscf.example.org", "10.0.0.6", true),
            ("scscf.example.org", "::ffff:10.0.0.6", true),
            ("scscf.example.org", "10.0.0.7", false),
            ("six.example.org", "2001:db8::6", true),
            ("six.example.org", "2001:db8::7", false),
            ("mme.example.org", "10.0.0.6", false),
            ("", "10.0.0.6", false),
        ] {
            assert_eq!(service.allows(host, ip(addr)), allowed, "{host} {addr}");
        }
    }

    #[test]
    fn a_peer_that_is_not_allowed_gets_nothing() {
        let _store = three(0x100);
        let refused = service().answer(&annas_mar(1, None), false, ("hss", "realm"));
        assert_eq!(outcome(&refused), (Some(3007), None, None));
        assert!(refused.header.is_error());
        assert_eq!(stored(), 0x100);
    }

    #[test]
    fn wrong_settings_are_named() {
        let peers = [connection("cscf.example.org", "")];
        let with = |realm: &str, s_cscf: &str| CxYaml {
            realm: realm.to_string(),
            s_cscf: s_cscf.to_string(),
        };
        for (settings, peers, named) in [
            (settings(), &[][..], "hss.diameter.connections"),
            (settings(), &[connection("", "10.0.0.6")], "hss.cx needs"),
            (
                settings(),
                &[connection("a.org", "scscf.svc")],
                "addr of a.org",
            ),
            (
                settings(),
                &[connection("a.org", "10.0.0")],
                "addr of a.org",
            ),
            (with("", S_CSCF), &peers, "hss.cx.realm"),
            (with("user@ims.org", S_CSCF), &peers, "hss.cx.realm"),
            (with(REALM, ""), &peers, "hss.cx.s_cscf"),
            (with(REALM, "scscf.ims.org"), &peers, "hss.cx.s_cscf"),
            (with(REALM, "sip:"), &peers, "hss.cx.s_cscf"),
            (with(REALM, "sip:a b"), &peers, "hss.cx.s_cscf"),
        ] {
            let Err(why) = CxService::new(&settings, peers) else {
                panic!("{settings:?} taken");
            };
            assert!(why.contains(named), "{why}");
        }
    }

    /// Nothing of the keys, the vectors, the numbers or the IMSI is in a log line.
    #[test]
    fn a_log_line_has_no_key_and_no_identity() {
        nextgcore_core::test_log::init();
        let store = three(0x100);
        let everything = nextgcore_core::test_log::watch("nextgcore_hssd::cx_path");
        let mut secrets = vec![
            K.to_string(),
            OPC.to_string(),
            ANNA.to_string(),
            BERT.to_string(),
            "+1555".to_string(),
            "1555000".to_string(),
        ];
        let public = format!("sip:+15550001@{REALM}");
        ask(&uar(&private(ANNA), &public, None));
        ask(&uar(&private(ANNA), "tel:+15550002", None));
        ask(&uar(&private("+15550001"), &public, None));
        let maa = ask(&annas_mar(1, None));
        let parts = maa
            .find_avp(cx::avp::SIP_AUTH_DATA_ITEM)
            .and_then(|item| item.parse_grouped().ok())
            .expect("an item");
        for part in &parts {
            if let Some(data) = part.as_octet_string() {
                secrets.push(data.iter().map(|b| format!("{b:02x}")).collect());
                secrets.push(format!("{:?}", data.to_vec()));
            }
        }
        ask(&annas_mar(1, Some(&auts(0)[..29])));
        ask(&annas_mar(1, Some(&[7; 30])));
        store.keys(ANNA, 0, Some("tuak"));
        ask(&annas_mar(1, None));
        ask(&mar(
            &private(BERT),
            "tel:+15550002",
            1,
            auth_scheme::IMS_AKA,
            None,
        ));

        for public in [public.as_str(), "tel:+15550002", "tel:+15559999"] {
            use ServerAssignmentType as Kind;
            for kind in [Kind::Registration, Kind::UserDeregistration] {
                ask(&sar(Some(&private(ANNA)), &[public], kind, S_CSCF, false));
                ask(&sar(Some(&private(ANNA)), &[public], kind, OWN, false));
            }
            ask(&lir(public, false));
        }

        let lines = everything.records();
        assert!(lines.iter().any(|line| line.contains("-> Registered")));
        assert!(lines.len() >= 6, "{lines:?}");
        for line in &lines {
            for secret in &secrets {
                assert!(!line.contains(secret.as_str()), "{line}");
            }
        }
        // The name is the one that the other lines have for the SUPI.
        let name = log_ue(&supi(ANNA));
        assert!(lines.iter().any(|line| line.contains(&name)), "{lines:?}");
    }
}
