//! A connection that names a subscriber by a 5G-GUTI in an unprotected REGISTRATION
//! REQUEST is not that subscriber until it proves it (TS 24.501 §5.5.1.2.8 f)).
//!
//! In each test here a registered UE, the owner, holds everything a teardown acts on: a
//! PDU session, policy associations, an NSACF admission, an EPS bearer identity, a page
//! and an event subscription. Another connection, the claimant, sends a plain
//! REGISTRATION REQUEST with the owner's 5G-GUTI, and its registration ends in one of the
//! ways it can. Stand-ins for the UDM, SMF, PCF, NSACF and the event consumer record what
//! the AMF asks of them; `the_owners_own_deregistration_reaches_every_stand_in` shows that
//! each of them would have recorded a teardown of the owner.

use super::handler_tests::{
    decode_sent, hold_session, page_for, switch_off_deregistration_request, uplink_nas_transport,
    Sent, ASSOC,
};
use super::initial_registration_tests::AusfEnvGuard;
use super::integrity_failure_tests::{protect_uplink, PcfEnv};
use super::plain_5gmm_gate_tests::{authenticating_ausf, authentication_response};
use super::*;
use std::sync::atomic::AtomicU16;

/// Points the AMF's UDM calls at a stand-in while held. Taken under `SmfEnvGuard`.
struct UdmEnv;

impl UdmEnv {
    fn set(port: u16) -> Self {
        std::env::set_var("UDM_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDM_SBI_PORT", port.to_string());
        Self
    }
}

impl Drop for UdmEnv {
    fn drop(&mut self) {
        std::env::remove_var("UDM_SBI_ADDR");
        std::env::remove_var("UDM_SBI_PORT");
    }
}

/// The AMF under test and its peers. Fields drop in this order: the endpoints before the
/// locks that cover them.
pub(super) struct Rig {
    pub(super) server: NgapServer,
    nf_port: u16,
    /// `METHOD URI` of each request to the UDM, SMF and PCF.
    pub(super) seen: Arc<std::sync::Mutex<Vec<String>>>,
    pub(super) nsacf_port: u16,
    /// (updateFlag, SST) of each request to the NSACF.
    pub(super) counted: Arc<std::sync::Mutex<Vec<(String, u8)>>>,
    _peers: [nextgcore_sbi::server::SbiServer; 3],
    _udm: UdmEnv,
    _pcf: PcfEnv,
    _ausf_env: AusfEnvGuard,
    _strategy: tokio::sync::MutexGuard<'static, ()>,
    _pages: tokio::sync::MutexGuard<'static, ()>,
    _positioning: Option<tokio::sync::MutexGuard<'static, ()>>,
    _deregistrations: tokio::sync::MutexGuard<'static, ()>,
    _smf: super::SmfEnvGuard,
    _nsac: tokio::sync::MutexGuard<'static, ()>,
    _guamis: super::ServedGuamiGuard,
    _downlinks: tokio::sync::MutexGuard<'static, ()>,
    _ctx: tokio::sync::MutexGuard<'static, ()>,
    _sweep: tokio::sync::MutexGuard<'static, ()>,
}

/// The registered UE whose 5G-GUTI the claimant names.
struct Owner {
    id: u64,
    ran: u32,
    tmsi: u32,
    supi: String,
    /// As the owner, or somebody who recorded its messages, has the security context.
    keys: AmfUe,
    held: String,
    events: mpsc::Receiver<String>,
    _sink: nextgcore_sbi::server::SbiServer,
    _subscription: crate::namf_server::EventSubscriptionGuard,
}

const PSI: u8 = 5;

fn supi_of(n: u32) -> String {
    format!("imsi-99970{n:010}")
}

fn sm_ref(id: u64) -> String {
    format!("sm-{id}")
}

impl Rig {
    pub(super) async fn new() -> Self {
        Self::with(false).await
    }

    /// [`Self::new`], for a test that uses the positioning downlink queue.
    pub(super) async fn with_positioning() -> Self {
        Self::with(true).await
    }

    async fn with(positioning: bool) -> Self {
        let sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
        let ctx = crate::test_support::CONTEXT_GUARD.lock().await;
        let downlinks = crate::test_support::CONNECTED_DOWNLINK_LOCK.lock().await;
        let nsac = crate::nsac::NSAC_TEST_LOCK.lock().await;
        crate::nsac::clear_for_test();
        crate::context::amf_context_init(64, 1024, 4096);
        let guamis = super::serve_only_local_guami();
        let (nf, nf_port, seen) = super::recording_nf().await;
        let smf = super::SmfEnvGuard::acquire(nf_port).await;
        let (ausf, ausf_port) = authenticating_ausf().await;
        let ausf_env = AusfEnvGuard::acquire(ausf_port).await;
        let deregistrations = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
        let positioning = match positioning {
            true => Some(crate::test_support::POSITIONING_DL_LOCK.lock().await),
            false => None,
        };
        let pages = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
        let strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        let (nsacf, nsacf_port, counted) =
            crate::nsac::tests::nsacf(&[], Arc::new(AtomicU16::new(204))).await;
        Self {
            server: capturing_ngap_server().await,
            nf_port,
            seen,
            nsacf_port,
            counted,
            _peers: [nf, ausf, nsacf],
            _udm: UdmEnv::set(nf_port),
            _pcf: PcfEnv::set(nf_port),
            _ausf_env: ausf_env,
            _strategy: strategy,
            _pages: pages,
            _positioning: positioning,
            _deregistrations: deregistrations,
            _smf: smf,
            _nsac: nsac,
            _guamis: guamis,
            _downlinks: downlinks,
            _ctx: ctx,
            _sweep: sweep,
        }
    }

    /// Register owner `n`, CM-IDLE and being paged.
    async fn owner(&mut self, n: u32) -> Owner {
        let (id, ran, tmsi) = (27_000_000 + u64::from(n), 2_700_000 + n, 0x2700_0000 + n);
        let supi = supi_of(n);
        let guti = super::guti_from(&super::local_guami(), tmsi);
        let mut ctx = UeNasContext::new(id, ran, ASSOC, false);
        ctx.registered = true;
        ctx.cm_idle = true;
        ctx.suci = format!("suci-0-999-70-0-0-0-{n:010}");
        ctx.policy_association_id = Some(format!("am-{id}"));
        ctx.ue_policy_association_id = Some(format!("uep-{id}"));
        let ue = &mut ctx.amf_ue;
        ue.id = id;
        ue.suci = Some(ctx.suci.clone());
        ue.supi = Some(supi.clone());
        ue.uecm_dereg_token = Some(format!("token-{id}"));
        ue.pei = Some(format!("imeisv-{n:016}"));
        ue.current_guti = guti.clone();
        ue.next_guti = guti;
        ue.current_m_tmsi = Some(tmsi);
        ue.access_type = ACCESS_TYPE_3GPP;
        ue.security_context_available = true;
        ue.selected_int_algorithm = 2;
        ue.selected_enc_algorithm = 2;
        ue.kamf = [n as u8; 32];
        ue.knas_int = [0x11; 16];
        ue.knas_enc = [0x22; 16];
        ue.ul_count = 4;
        ue.ul_count_established = true;
        ue.dl_count = 7;
        ue.assigned_ebis.push(crate::context::AssignedEbi {
            revocation: None,
            ebi: 5,
            pdu_session_id: PSI,
            arp: crate::context::EbiArp {
                priority_level: 8,
                preempt_cap: "NOT_PREEMPT".to_string(),
                preempt_vuln: "PREEMPTABLE".to_string(),
            },
        });
        let keys = ctx.amf_ue.clone();
        self.server.ue_auth_state.insert(id, ctx);
        hold_session(&mut self.server, id, PSI, &sm_ref(id), self.nf_port);
        crate::nsac::record(crate::nsac::Admission {
            supi: supi.clone(),
            access_type: "3GPP_ACCESS".to_string(),
            snssai: crate::nsac::tests::snssai(1),
            nf_id: "amf-unconfirmed".to_string(),
            nsacf_host: "127.0.0.1".to_string(),
            nsacf_port: self.nsacf_port,
            home: None,
            home_only: false,
        });
        assert!(crate::context::amf_self()
            .read()
            .expect("ctx")
            .paging_add(page_for(id, tmsi, PSI)));
        let subscription = format!("unconfirmed-{id}");
        let (sink, events) = super::event_sink_for(
            &subscription,
            &supi,
            &[
                "REGISTRATION_STATE_REPORT",
                "LOSS_OF_CONNECTIVITY",
                "COMMUNICATION_FAILURE_REPORT",
            ],
        )
        .await;
        Owner {
            id,
            ran,
            tmsi,
            held: self.held(id),
            supi,
            keys,
            events,
            _sink: sink,
            _subscription: crate::namf_server::EventSubscriptionGuard::id(subscription),
        }
    }

    /// What the AMF holds for UE `id`.
    fn held(&self, id: u64) -> String {
        let Some(s) = self.server.ue_auth_state.get(id) else {
            return "nothing".to_string();
        };
        let u = &s.amf_ue;
        format!(
            "assoc={} ran={} idle={} registered={} supi={:?} suci={:?} pei={:?} guti={:?}/{:?} \
             ul={}/{} dl={} sec={} kamf={:?} am={:?} uep={:?} ebis={:?} session={:?}",
            s.association_id,
            s.ran_ue_ngap_id,
            s.cm_idle,
            s.registered,
            u.supi,
            u.suci,
            u.pei,
            u.current_guti,
            u.next_guti,
            u.ul_count,
            u.ul_count_established,
            u.dl_count,
            u.security_context_available,
            u.kamf,
            s.policy_association_id,
            s.ue_policy_association_id,
            u.assigned_ebis,
            self.server.sm_context_refs.get(&(id, PSI)),
        )
    }

    pub(super) fn sent(&mut self) -> Vec<Sent> {
        take_sent_ngap(&mut self.server)
            .iter()
            .map(|(_, pdu)| decode_sent(pdu))
            .collect()
    }

    /// The message types of the plain downlink NAS messages sent.
    fn plain_downlinks(&mut self) -> Vec<u8> {
        self.sent()
            .into_iter()
            .filter_map(|s| match s {
                Sent::DownlinkNas { nas_pdu, .. } => {
                    assert_eq!(nas_pdu[1], security_header::PLAIN_NAS_MESSAGE);
                    Some(nas_pdu[2])
                }
                _ => None,
            })
            .collect()
    }

    /// A new connection sends `nas` in an INITIAL UE MESSAGE on `assoc`; its UE id.
    pub(super) async fn connect(&mut self, assoc: u64, n: u32, nas: Vec<u8>) -> (u64, u32) {
        let location = test_user_location(0x74, 0x0005_1200);
        self.connect_from(assoc, n, nas, location, false).await
    }

    /// [`Self::connect`] from `location`, with the RedCap Indication IE when `redcap`.
    pub(super) async fn connect_from(
        &mut self,
        assoc: u64,
        n: u32,
        nas: Vec<u8>,
        location: crate::ngap_types::UserLocationInformation,
        redcap: bool,
    ) -> (u64, u32) {
        let (id, ran) = (27_500_000 + u64::from(n), 2_750_000 + n);
        self.sent();
        self.server.forced_amf_ue_ngap_id = Some(id);
        let msg = crate::ngap_types::InitialUeMessage {
            ran_ue_ngap_id: ran,
            nas_pdu: nas,
            user_location_info: location,
            rrc_establishment_cause: crate::ngap_types::RrcEstablishmentCause::MoSignalling,
            ue_context_request: None,
            allowed_nssai: Vec::new(),
        };
        let more = if redcap {
            vec![crate::gnb_pdus::REDCAP_INDICATION]
        } else {
            Vec::new()
        };
        let msg = crate::gnb_pdus::initial_ue_message_with(&msg, &more);
        self.server
            .handle_initial_ue_message(assoc, &msg)
            .await
            .expect("INITIAL UE MESSAGE handled");
        (id, ran)
    }

    /// The claimant: a new connection that names `owner` and is being authenticated.
    async fn claim(&mut self, owner: &Owner) -> (u64, u32) {
        self.claim_on(ASSOC, owner).await
    }

    async fn claim_on(&mut self, assoc: u64, owner: &Owner) -> (u64, u32) {
        let (id, ran) = self
            .connect(assoc, (owner.id % 1000) as u32, naming(owner.tmsi))
            .await;
        assert_eq!(
            self.plain_downlinks(),
            vec![message_type::AUTHENTICATION_REQUEST],
            "identified without an IDENTITY REQUEST, and authenticated"
        );
        let s = self.server.ue_auth_state.get(id).expect("claimant");
        assert_eq!(
            s.claimed_identity.as_ref().map(|c| c.supi.as_str()),
            Some(owner.supi.as_str()),
            "precondition: the claimant names the owner"
        );
        // What every teardown, lookup and event goes by.
        assert!(
            s.amf_ue.supi.is_none() && s.amf_ue.pei.is_none(),
            "an identity that is only named is not the connection's"
        );
        (id, ran)
    }

    /// The claimant failed as the owner, and is asked for its SUCI: that of subscriber `n`
    /// (< 100), who is authenticated.
    async fn identify(&mut self, id: u64, ran: u32, n: u8) {
        assert_eq!(self.plain_downlinks(), vec![message_type::IDENTITY_REQUEST]);
        // The 5GS mobile identity of `as_itself`: LV-E at octet 5 of the request.
        let response = plain(message_type::IDENTITY_RESPONSE, &as_itself(n)[4..19]);
        self.uplink(id, ran, &response).await;
        assert_eq!(
            self.plain_downlinks(),
            vec![message_type::AUTHENTICATION_REQUEST]
        );
    }

    pub(super) async fn uplink(&mut self, id: u64, ran: u32, nas: &[u8]) {
        self.server
            .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, nas))
            .await
            .expect("UPLINK NAS TRANSPORT handled");
    }

    /// Requests at the UDM, SMF and PCF about `owner`.
    fn requests_about(&self, owner: &Owner) -> Vec<String> {
        let tags = [
            owner.supi.clone(),
            sm_ref(owner.id),
            format!("am-{}", owner.id),
            format!("uep-{}", owner.id),
        ];
        let seen = self.seen.lock().expect("seen");
        seen.iter()
            .filter(|r| tags.iter().any(|t| r.contains(t.as_str())))
            .cloned()
            .collect()
    }

    fn page_and_ebi(&self, owner: &Owner) -> (bool, usize) {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().expect("ctx");
        (
            guard.paging_find(owner.id).is_some(),
            guard
                .amf_ue_find_by_supi(&owner.supi)
                .map_or(0, |u| u.assigned_ebis.len()),
        )
    }

    /// Nothing was done to `owner`, here or at any peer, and it is still the UE its SUPI
    /// and its 5G-GUTI resolve to.
    async fn assert_untouched(&mut self, owner: &mut Owner) {
        settle_offloaded_sbi(&mut self.server).await;
        // A window for what is sent off the caller's path, as in `nsac::tests::decreases`.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            self.requests_about(owner),
            Vec::<String>::new(),
            "UDM/SMF/PCF"
        );
        assert_eq!(*self.counted.lock().expect("nsacf"), vec![], "NSACF");
        assert!(
            crate::nsac::is_admitted(&owner.supi, "3GPP_ACCESS", &crate::nsac::tests::snssai(1)),
            "the NSACF admission stays"
        );
        if let Ok(event) = owner.events.try_recv() {
            panic!("the event consumer was told of the owner: {event}");
        }
        assert_eq!(self.held(owner.id), owner.held, "the owner's context");
        assert_eq!(self.page_and_ebi(owner), (true, 1), "page and EBI");
        let ctx = crate::context::amf_self();
        let guard = ctx.read().expect("ctx");
        let guti = super::guti_from(&super::local_guami(), owner.tmsi);
        assert_eq!(
            (
                guard.amf_ue_find_by_supi(&owner.supi).map(|u| u.id),
                guard.amf_ue_find_by_guti(&guti).map(|u| u.id),
            ),
            (Some(owner.id), Some(owner.id)),
            "SUPI and 5G-GUTI resolve to the owner"
        );
    }

    /// The claimant's context is gone, and so is its connection when `released`.
    fn assert_claimant_gone(&mut self, id: u64, released: bool) {
        assert!(!self.server.ue_auth_state.contains(id), "the claimant ends");
        if released {
            assert!(
                self.sent().contains(&Sent::Other(Some(41))),
                "UE CONTEXT RELEASE COMMAND"
            );
        }
    }

    fn finish(mut self, owner: &Owner, others: &[u64]) {
        crate::context::amf_self()
            .read()
            .expect("ctx")
            .paging_remove(owner.id);
        self.server.forget_ue(owner.id);
        for id in others {
            self.server.forget_ue(*id);
        }
        crate::nsac::clear_for_test();
    }
}

/// A plain initial REGISTRATION REQUEST naming the 5G-GUTI with `tmsi`.
pub(super) fn naming(tmsi: u32) -> Vec<u8> {
    let mut nas = registration_request_with_guti(
        &super::guti_from(&super::local_guami(), tmsi),
        crate::gmm_build::registration_type::INITIAL,
    );
    // UE security capability: 5G-EA0..3, 5G-IA0..3.
    nas.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]);
    nas
}

/// A plain initial REGISTRATION REQUEST with the SUCI of subscriber `n` (< 100).
pub(super) fn as_itself(n: u8) -> Vec<u8> {
    super::plain_5gmm_gate_tests::registration_request(n)
}

fn plain(message: u8, rest: &[u8]) -> Vec<u8> {
    let mut nas = vec![0x7E, security_header::PLAIN_NAS_MESSAGE, message];
    nas.extend_from_slice(rest);
    nas
}

/// A DEREGISTRATION REQUEST, 3GPP access, not switch-off.
fn deregistration_request() -> Vec<u8> {
    let mut nas = switch_off_deregistration_request();
    nas[3] = 0x01;
    nas
}

/// A port nothing listens on, and that no other test can be given.
pub(super) fn dead_port() -> u16 {
    nextgcore_sbi::test_support::refused_port()
}

fn wrong_authentication_response() -> Vec<u8> {
    let mut nas = authentication_response();
    nas[5] ^= 0xFF;
    nas
}

/// The control for every "nothing happened" below: a deregistration of the owner on its
/// own connection, integrity protected, is seen by every stand-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owners_own_deregistration_reaches_every_stand_in() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(1).await;
    rig.server.ue_auth_state.with_mut(owner.id, |s| {
        s.cm_idle = false;
        s.secure_exchange = true;
    });
    let nas = protect_uplink(
        &owner.keys,
        &deregistration_request(),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        5,
    );
    rig.uplink(owner.id, owner.ran, &nas).await;

    settle_offloaded_sbi(&mut rig.server).await;
    let id = owner.id;
    for wanted in [
        format!(
            "PATCH /nudm-uecm/v1/{}/registrations/amf-3gpp-access",
            owner.supi
        ),
        format!(
            "POST /nsmf-pdusession/v1/sm-contexts/{}/release",
            sm_ref(id)
        ),
        format!("DELETE /npcf-am-policy-control/v1/policies/am-{id}"),
        format!("DELETE /npcf-ue-policy-control/v1/policies/uep-{id}"),
    ] {
        assert!(
            super::nf_saw(&rig.seen, &wanted).await,
            "{wanted}: {:?}",
            rig.seen
        );
    }
    assert_eq!(
        crate::nsac::tests::decreases(&rig.counted, 1).await,
        vec![1]
    );
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), owner.events.recv())
            .await
            .expect("DEREGISTERED and LOSS_OF_CONNECTIVITY")
            .expect("open");
    }
    assert_eq!(rig.page_and_ebi(&owner), (false, 0));
    assert_eq!(rig.held(id), "nothing");
    let Some(Sent::DownlinkNas { nas_pdu, .. }) = rig.sent().into_iter().next() else {
        panic!("a DEREGISTRATION ACCEPT");
    };
    assert_eq!(
        nas_pdu[1],
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        "under the UE's own context"
    );
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_off_deregistration_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(2).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &switch_off_deregistration_request())
        .await;
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

/// Without switch-off the claimant is sent a DEREGISTRATION ACCEPT, plain (TS 24.501
/// §4.4.4.2): the owner's keys and downlink NAS COUNT are not used for it. Nobody was
/// registered on the connection, so no event reports a deregistration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deregistration_is_accepted_without_the_owners_keys() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(3).await;
    let (id, ran) = rig.claim(&owner).await;
    let reports = crate::namf_server::registration_state_reports_on_this_thread();
    rig.uplink(id, ran, &deregistration_request()).await;
    assert_eq!(
        crate::namf_server::registration_state_reports_on_this_thread(),
        reports,
        "no DEREGISTERED report of an unidentified UE"
    );
    let sent = rig.sent();
    let Some(Sent::DownlinkNas { nas_pdu, .. }) = sent.first() else {
        panic!("a DEREGISTRATION ACCEPT first: {sent:?}");
    };
    assert_eq!(
        nas_pdu[..3],
        plain(message_type::DEREGISTRATION_ACCEPT_FROM_UE, &[])[..]
    );
    assert!(sent.contains(&Sent::Other(Some(41))), "{sent:?}");
    rig.assert_claimant_gone(id, false);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

/// TS 24.501 §5.5.2.3: a DEREGISTRATION ACCEPT answers a DEREGISTRATION REQUEST of the
/// network. The AMF sent none, so the message does nothing, not even to the claimant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deregistration_accept_nobody_asked_for_is_discarded() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(4).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(
        id,
        ran,
        &plain(message_type::DEREGISTRATION_ACCEPT_TO_UE, &[]),
    )
    .await;
    assert_eq!(rig.sent(), vec![], "nothing is sent");
    assert!(
        rig.server
            .ue_auth_state
            .get(id)
            .is_some_and(|s| s.retx.is_some_and(|r| r.timer == NasProcTimer::T3560)),
        "the authentication goes on"
    );
    rig.assert_untouched(&mut owner).await;

    // The same on a registered UE's own connection, integrity protected.
    rig.server.ue_auth_state.with_mut(owner.id, |s| {
        s.cm_idle = false;
        s.secure_exchange = true;
    });
    let accept = protect_uplink(
        &owner.keys,
        &plain(message_type::DEREGISTRATION_ACCEPT_TO_UE, &[]),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        5,
    );
    rig.uplink(owner.id, owner.ran, &accept).await;
    assert_eq!(rig.sent(), vec![], "nothing is sent");
    assert!(rig.server.ue_auth_state.contains(owner.id));
    rig.finish(&owner, &[id]);
}

/// The answer to a DEREGISTRATION REQUEST the network did send ends the registration,
/// also when another procedure has taken the retransmission slot T3522 was in, and only
/// until the UE completes a new registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deregistration_accept_that_was_asked_for_is_processed() {
    let mut rig = Rig::new().await;
    for (n, answered) in [(5, true), (6, false)] {
        let owner = rig.owner(n).await;
        rig.server.ue_auth_state.with_mut(owner.id, |s| {
            s.cm_idle = false;
            s.secure_exchange = true;
        });
        rig.server
            .send_network_initiated_deregistration(owner.id, false, None)
            .await
            .expect("sent");
        rig.sent();
        rig.server.arm_retx(
            owner.id,
            NasProcTimer::T3555,
            Vec::new(),
            crate::ngap_path::RetxNas::Plain,
        );
        let protected = |message: u8, count: u32| {
            protect_uplink(
                &owner.keys,
                &plain(message, &[]),
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                count,
            )
        };
        if !answered {
            let complete = protected(message_type::REGISTRATION_COMPLETE, 5);
            rig.uplink(owner.id, owner.ran, &complete).await;
            rig.sent();
        }
        let accept = protected(message_type::DEREGISTRATION_ACCEPT_TO_UE, 6);
        rig.uplink(owner.id, owner.ran, &accept).await;
        assert_eq!(
            rig.server.ue_auth_state.contains(owner.id),
            !answered,
            "answered={answered}"
        );
        assert_eq!(
            rig.sent().contains(&Sent::Other(Some(41))),
            answered,
            "answered={answered}: UE CONTEXT RELEASE COMMAND"
        );
        rig.server.forget_ue(owner.id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_authentication_response_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(7).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &wrong_authentication_response()).await;
    rig.identify(id, ran, 7).await;
    rig.uplink(id, ran, &wrong_authentication_response()).await;
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_authentication_failures_end_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(8).await;
    let (id, ran) = rig.claim(&owner).await;
    let failure = plain(message_type::AUTHENTICATION_FAILURE, &[20]);
    rig.uplink(id, ran, &failure).await;
    rig.identify(id, ran, 8).await;
    rig.uplink(id, ran, &failure).await;
    assert_eq!(
        rig.plain_downlinks(),
        vec![message_type::AUTHENTICATION_REQUEST],
        "one more attempt"
    );
    rig.uplink(id, ran, &failure).await;
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_authentication_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(9).await;
    let (id, _) = rig.claim(&owner).await;
    rig.server.ue_auth_state.with_mut(id, |s| {
        let retx = s.retx.as_mut().expect("T3560 runs");
        assert_eq!(retx.timer, NasProcTimer::T3560);
        retx.retries = 100;
        retx.deadline = Instant::now() - Duration::from_secs(1);
    });
    rig.server.process_nas_timers().await.expect("timers");
    super::handler_tests::keep_sent_to(&mut rig.server, id);
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_security_mode_reject_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(10).await;
    let (id, ran) = rig.claim(&owner).await;
    let reject = plain(message_type::SECURITY_MODE_REJECT, &[24]);
    // It answers nothing during the authentication.
    rig.uplink(id, ran, &reject).await;
    assert_eq!(rig.sent(), vec![]);
    assert!(rig.server.ue_auth_state.contains(id));
    rig.assert_untouched(&mut owner).await;

    rig.server.ue_auth_state.with_mut(id, |s| {
        s.retx.as_mut().expect("T3560 runs").nas = RetxNas::Protected {
            plain: vec![0x7E, 0x00, message_type::SECURITY_MODE_COMMAND],
            sht: security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
        };
    });
    rig.uplink(id, ran, &reject).await;
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_association_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(11).await;
    let assoc = 27_011;
    let (id, _) = rig.claim_on(assoc, &owner).await;
    rig.server.reset_ue_associations_of(assoc, "loss").await;
    rig.assert_claimant_gone(id, false);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_context_release_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(12).await;
    let (id, ran) = rig.claim(&owner).await;
    let request =
        crate::gnb_pdus::ue_context_release_request(&crate::ngap_types::UeContextReleaseRequest {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id: ran,
            cause: crate::ngap_types::Cause::RadioNetwork(
                crate::ngap_types::CauseRadioNetwork::RadioConnectionWithUeLost,
            ),
        });
    rig.server
        .handle_ue_context_release(ASSOC, &request)
        .await
        .expect("handled");
    let complete = crate::gnb_pdus::ue_context_release_complete(
        &crate::ngap_types::UeContextReleaseComplete {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id: ran,
        },
    );
    rig.server
        .handle_ue_context_release_complete(ASSOC, &complete)
        .await
        .expect("handled");
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_implicit_deregistration_ends_only_the_claimant() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(13).await;
    let (id, _) = rig.claim(&owner).await;
    rig.server.implicit_deregistration(id).await;
    rig.assert_claimant_gone(id, false);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

/// The claimant registers again, as itself, and authenticates: it becomes the subscriber
/// it proved to be. An initial registration supersedes that subscriber's earlier one
/// (§5.5.1.2.8 f)), not the owner's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_registration_as_itself_drops_the_claim() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(14).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &as_itself(14)).await;
    assert_eq!(
        rig.plain_downlinks(),
        vec![message_type::AUTHENTICATION_REQUEST]
    );
    let s = rig.server.ue_auth_state.get(id).expect("claimant");
    assert!(s.claimed_identity.is_none(), "the claim is dropped");
    assert!(
        !s.amf_ue.security_context_available && s.amf_ue.knas_int == [0; 16],
        "and the owner's security context with it"
    );
    rig.uplink(id, ran, &authentication_response()).await;
    let supi = rig
        .server
        .ue_auth_state
        .get(id)
        .and_then(|s| s.amf_ue.supi.clone())
        .expect("authenticated");
    assert_ne!(supi, owner.supi);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// A connection that is one subscriber's does not become another's: a registration on it
/// that names the owner's 5G-GUTI is identified by SUCI, and changes nothing it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_connection_cannot_name_another_subscriber() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(15).await;
    let (id, ran) = rig.connect(ASSOC, 15, as_itself(15)).await;
    rig.uplink(id, ran, &authentication_response()).await;
    rig.sent();
    let before = rig.server.ue_auth_state.get(id).expect("UE").amf_ue;
    rig.uplink(id, ran, &naming(owner.tmsi)).await;
    assert_eq!(
        rig.plain_downlinks(),
        vec![message_type::IDENTITY_REQUEST],
        "identified by SUCI"
    );
    let after = rig.server.ue_auth_state.get(id).expect("UE");
    assert_eq!(
        (
            after.amf_ue.supi.clone(),
            after.amf_ue.kamf,
            after.amf_ue.knas_int
        ),
        (before.supi.clone(), before.kamf, before.knas_int)
    );
    assert!(after.claimed_identity.is_none());
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// The IDENTITY RESPONSE's SUCI, not an earlier claim, is what is authenticated then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suci_in_an_identity_response_replaces_the_claim() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(16).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.server.ue_auth_state.with_mut(id, |s| {
        s.identity_requested = Some(mobile_identity_type::SUCI);
        s.retx.as_mut().expect("a timer runs").timer = NasProcTimer::T3570;
    });
    // The 5GS mobile identity of `as_itself`: LV-E at octet 5 of the request.
    let request = as_itself(16);
    let len = usize::from(u16::from_be_bytes([request[4], request[5]]));
    let response = plain(message_type::IDENTITY_RESPONSE, &request[4..6 + len]);
    rig.uplink(id, ran, &response).await;
    rig.uplink(id, ran, &authentication_response()).await;
    let supi = rig
        .server
        .ue_auth_state
        .get(id)
        .and_then(|s| s.amf_ue.supi.clone())
        .expect("authenticated");
    assert_ne!(supi, owner.supi);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// TS 33.501 §10.2.2: with no AUSF reachable an emergency registration goes on
/// unauthenticated, under 5G-IA0, where every message "verifies". The claim is dropped,
/// so neither that nor the deregistration that follows makes the claimant the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unauthenticated_emergency_registration_never_confirms_the_claim() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(17).await;
    rig.server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    std::env::set_var("AUSF_SBI_PORT", dead_port().to_string());
    let request = registration_request_with_guti(
        &super::guti_from(&super::local_guami(), owner.tmsi),
        crate::gmm_build::registration_type::EMERGENCY,
    );
    let (id, ran) = rig.connect(ASSOC, 17, request).await;
    rig.sent();
    let s = rig.server.ue_auth_state.get(id).expect("goes on");
    assert!(s.amf_ue.unauthenticated_emergency, "precondition");
    assert!(s.claimed_identity.is_none() && s.amf_ue.supi.is_none());
    let nas = protect_uplink(
        &s.amf_ue,
        &deregistration_request(),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        0,
    );
    rig.uplink(id, ran, &nas).await;
    rig.assert_claimant_gone(id, true);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[]);
}

/// TS 24.501 §4.4.3.2: a NAS COUNT is accepted once per security context. The owner sends
/// a protected message on its own connection while the claimant is being authenticated;
/// the claimant sends a recording of it. Its MAC is right and its COUNT is used, so it
/// proves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_message_of_the_owner_does_not_confirm_the_claim() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(18).await;
    rig.server.ue_auth_state.with_mut(owner.id, |s| {
        s.cm_idle = false;
        s.secure_exchange = true;
    });
    let (id, ran) = rig.claim(&owner).await;
    let recorded = protect_uplink(
        &owner.keys,
        &plain(message_type::CONFIGURATION_UPDATE_COMPLETE, &[]),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        5,
    );
    rig.uplink(owner.id, owner.ran, &recorded).await;
    owner.held = rig.held(owner.id);
    assert!(owner.held.contains("ul=5/true"), "{}", owner.held);

    rig.uplink(id, ran, &recorded).await;
    let s = rig.server.ue_auth_state.get(id).expect("claimant");
    assert!(s.claimed_identity.is_some() && s.amf_ue.supi.is_none());
    assert!(!s.secure_exchange);

    // Nor does an older one, sent before the claim was made.
    let older = protect_uplink(
        &owner.keys,
        &deregistration_request(),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        4,
    );
    rig.uplink(id, ran, &older).await;
    let s = rig.server.ue_auth_state.get(id).expect("claimant");
    assert!(s.amf_ue.supi.is_none());
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// Once the owner has another security context, or none here, a message under the one the
/// claim was made with proves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_security_context_does_not_confirm_the_claim() {
    let mut rig = Rig::new().await;
    for (n, gone) in [(19, false), (20, true)] {
        let owner = rig.owner(n).await;
        let (id, ran) = rig.claim(&owner).await;
        if gone {
            rig.server.forget_ue(owner.id);
        } else {
            rig.server.ue_auth_state.with_mut(owner.id, |s| {
                s.amf_ue.kamf = [0xEE; 32];
                s.amf_ue.knas_int = [0xEE; 16];
            });
        }
        let nas = protect_uplink(
            &owner.keys,
            &deregistration_request(),
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            5,
        );
        rig.uplink(id, ran, &nas).await;
        let s = rig.server.ue_auth_state.get(id).expect("claimant");
        assert!(s.amf_ue.supi.is_none(), "gone={gone}");
        assert!(!s.amf_ue.security_context_available, "gone={gone}");
        assert_eq!(rig.requests_about(&owner), Vec::<String>::new());
        // It can still be authenticated.
        rig.uplink(id, ran, &authentication_response()).await;
        let s = rig.server.ue_auth_state.get(id).expect("claimant");
        assert_eq!(s.amf_ue.supi.as_deref(), Some(owner.supi.as_str()));
        rig.server.forget_ue(id);
        rig.server.forget_ue(owner.id);
    }
}

/// A held context with 5G-IA0 proves nobody's identity, so its keys are not taken: a
/// "protected" message on the claimant's connection is not verified by them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_context_without_integrity_does_not_confirm_the_claim() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(21).await;
    rig.server.ue_auth_state.with_mut(owner.id, |s| {
        s.amf_ue.selected_int_algorithm = 0;
        s.amf_ue.selected_enc_algorithm = 0;
        // So that nothing but the algorithm is in the way.
        s.amf_ue.unauthenticated_emergency = true;
    });
    owner.keys.selected_int_algorithm = 0;
    owner.keys.selected_enc_algorithm = 0;
    let (id, ran) = rig.claim(&owner).await;
    rig.server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.unauthenticated_emergency = true;
    });
    let nas = protect_uplink(
        &owner.keys,
        &deregistration_request(),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        5,
    );
    rig.uplink(id, ran, &nas).await;
    assert!(rig
        .server
        .ue_auth_state
        .get(id)
        .is_none_or(|s| s.amf_ue.supi.is_none()));
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// The genuine UE on a new connection: a message that passes the integrity check under
/// the held context confirms it. The held context moves to the new connection, and the UE is
/// then deregistered as itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_message_confirms_the_claim() {
    let mut rig = Rig::new().await;
    let owner = rig.owner(22).await;
    let (id, ran) = rig.claim(&owner).await;
    let protected = |message: &[u8], count: u32| {
        protect_uplink(
            &owner.keys,
            message,
            security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            count,
        )
    };
    let first = protected(&plain(message_type::CONFIGURATION_UPDATE_COMPLETE, &[]), 5);
    rig.uplink(id, ran, &first).await;
    let s = rig.server.ue_auth_state.get(id).expect("UE");
    assert!(s.claimed_identity.is_none() && s.secure_exchange);
    assert_eq!(
        (
            s.amf_ue.supi.clone(),
            s.amf_ue.pei.clone(),
            s.suci,
            s.amf_ue.current_guti.tmsi,
            s.amf_ue.next_guti.tmsi,
        ),
        (
            Some(owner.supi.clone()),
            owner.keys.pei.clone(),
            owner.keys.suci.clone().unwrap_or_default(),
            owner.tmsi,
            owner.tmsi,
        )
    );
    assert_eq!(rig.held(owner.id), "nothing");
    let held = rig.held(id);
    assert!(held.contains("registered=true") && held.contains("ul=5/true"));
    assert!(held.contains(&format!("session={:?}", Some(sm_ref(owner.id)))));

    rig.uplink(id, ran, &protected(&deregistration_request(), 6))
        .await;
    let purge = format!(
        "PATCH /nudm-uecm/v1/{}/registrations/amf-3gpp-access",
        owner.supi
    );
    assert!(super::nf_saw(&rig.seen, &purge).await, "{:?}", rig.seen);
    rig.assert_claimant_gone(id, true);
    rig.finish(&owner, &[]);
}

/// The genuine UE without its security context: the authentication confirms the claim. A
/// SUCI the connection sent before the claim was never proven and is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authentication_confirms_the_claim() {
    let mut rig = Rig::new().await;
    for (n, with_suci) in [(23, true), (24, false)] {
        let owner = rig.owner(n).await;
        if !with_suci {
            rig.server
                .ue_auth_state
                .with_mut(owner.id, |s| s.amf_ue.suci = None);
        }
        let (id, ran) = rig.connect(ASSOC, n, as_itself(n as u8)).await;
        rig.uplink(id, ran, &naming(owner.tmsi)).await;
        if with_suci {
            rig.uplink(id, ran, &authentication_response()).await;
        } else {
            // The stand-in AUSF names no SUPI and there is no SUCI to read one from.
            rig.server
                .ue_auth_state
                .with_mut(id, |s| s.authenticated_as(&owner.supi));
        }
        let s = rig.server.ue_auth_state.get(id).expect("UE");
        assert_eq!(s.amf_ue.supi, Some(owner.supi.clone()));
        assert_eq!(s.amf_ue.pei, owner.keys.pei);
        assert_eq!(s.amf_ue.current_guti.tmsi, owner.tmsi);
        let suci = if with_suci {
            owner.keys.suci.clone().unwrap_or_default()
        } else {
            String::new()
        };
        assert_eq!(s.suci, suci, "with_suci={with_suci}");
        rig.server.forget_ue(id);
        rig.server.forget_ue(owner.id);
    }
}

/// Authenticated as somebody else than claimed: nothing of the claim is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authentication_as_another_subscriber_drops_the_claim() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(25).await;
    let (id, _) = rig.claim(&owner).await;
    let other = supi_of(900_025);
    rig.server
        .ue_auth_state
        .with_mut(id, |s| s.authenticated_as(&other));
    let s = rig.server.ue_auth_state.get(id).expect("UE");
    assert_eq!(s.amf_ue.supi, Some(other));
    assert!(s.claimed_identity.is_none() && s.amf_ue.pei.is_none());
    assert_ne!(s.amf_ue.current_guti.tmsi, owner.tmsi);
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// A context the old AMF transferred is a claim too (TS 23.502 §4.2.2.2.2 step 5). The
/// connection's deregistration purges nobody at the UDM, a UE that authenticates as
/// somebody else does not get the context, and a connection that already is somebody
/// else's does not take the identity. Each time the old AMF is told NOT_TRANSFERRED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transferred_context_is_handed_back_unless_its_subscriber_authenticates() {
    let mut rig = Rig::new().await;
    let supi = supi_of(26);
    let (change_sink, change_port, _change) = notify_sink().await;
    let (peer, peer_port, mut status) = super::old_amf_1731(&supi, change_port).await;
    for (step, tmsi) in (0u32..3).map(|step| (step, 0x2700_1000 + step)) {
        let id = 27_600_000 + u64::from(step);
        if step < 2 {
            super::transferred_ue_1731(&mut rig.server, id, tmsi, peer_port).await;
            let s = rig.server.ue_auth_state.get(id).expect("UE");
            assert!(s.amf_ue.supi.is_none() && s.amf_ue.pei.is_none());
        }
        match step {
            0 => rig.uplink(id, 55, &deregistration_request()).await,
            1 => {
                rig.server
                    .ue_auth_state
                    .with_mut(id, |s| s.authenticated_as(&supi_of(900_026)));
                rig.server.commit_context_transfer(id, Vec::new());
            }
            _ => {
                let mut ue = UeNasContext::new(id, 55, ASSOC, false);
                ue.amf_ue.supi = Some(supi_of(900_027));
                let foreign = super::foreign_guti_1731(tmsi);
                ue.amf_ue.old_guti = foreign.clone();
                rig.server.ue_auth_state.insert(id, ue);
                std::env::set_var("AMF_PEER_SBI_ADDR", "127.0.0.1");
                std::env::set_var("AMF_PEER_SBI_PORT", peer_port.to_string());
                let kind = crate::gmm_build::registration_type::MOBILITY_UPDATING;
                let request = registration_request_with_guti(&foreign, kind);
                let identified = rig
                    .server
                    .resolve_registration_by_guti(id, &request, kind)
                    .await;
                std::env::remove_var("AMF_PEER_SBI_ADDR");
                std::env::remove_var("AMF_PEER_SBI_PORT");
                assert!(!identified, "identified by SUCI");
                let s = rig.server.ue_auth_state.get(id).expect("UE");
                assert_eq!(s.amf_ue.supi, Some(supi_of(900_027)));
            }
        }
        let (_, told) = super::next_status_1731(&mut status, &format!("step {step}")).await;
        assert_eq!(told, "NOT_TRANSFERRED", "step {step}");
        assert!(super::taken_over_1731(&supi).is_empty(), "step {step}");
        rig.server.forget_ue(id);
    }
    let seen = rig.seen.lock().expect("seen").clone();
    assert!(!seen.iter().any(|r| r.contains(&supi)), "{seen:?}");
    peer.stop().await.expect("peer stop");
    change_sink.stop().await.expect("sink stop");
}

/// The release of an NG connection ends what belonged to it, on a context that is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_release_of_the_connection_drops_the_claim() {
    let mut rig = Rig::new().await;
    let owner = rig.owner(27).await;
    let (id, _) = rig.claim(&owner).await;
    let mut s = rig.server.ue_auth_state.get(id).expect("claimant");
    s.network_deregistration_pending = true;
    abort_on_ng_release(id, &mut s);
    assert!(s.claimed_identity.is_none() && !s.amf_ue.security_context_available);
    assert!(!s.network_deregistration_pending);
    rig.finish(&owner, &[id]);
}

/// A UE authenticated on this connection that names its own 5G-GUTI, still held for its
/// earlier registration, keeps the keys of the authentication.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_ue_naming_its_own_guti_keeps_its_new_keys() {
    let mut rig = Rig::new().await;
    let owner = rig.owner(28).await;
    let id = 27_500_028;
    let mut ue = UeNasContext::new(id, 2_750_028, ASSOC, false);
    ue.authenticated_as(&owner.supi);
    ue.amf_ue.kamf = [0xAB; 32];
    // Authenticated, the security mode control not run yet.
    ue.amf_ue.security_context_available = false;
    rig.server.ue_auth_state.insert(id, ue);
    rig.server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.old_guti = super::guti_from(&super::local_guami(), owner.tmsi);
    });
    assert!(
        rig.server
            .resolve_registration_by_guti(
                id,
                &naming(owner.tmsi),
                crate::gmm_build::registration_type::INITIAL
            )
            .await
    );
    let after = rig.server.ue_auth_state.get(id).expect("UE");
    assert!(after.claimed_identity.is_none(), "nothing left to prove");
    assert_eq!(after.amf_ue.kamf, [0xAB; 32]);
    assert!(!after.amf_ue.security_context_available);
    assert_eq!(after.amf_ue.current_guti.tmsi, owner.tmsi);
    rig.finish(&owner, &[id]);
}

/// A connection in unauthenticated emergency service has a 5G-IA0 context. A claim made
/// on it later leaves that context alone, and no message under it confirms the claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_on_an_unauthenticated_connection_is_not_confirmed_by_5g_ia0() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(29).await;
    rig.server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    let live = std::env::var("AUSF_SBI_PORT").expect("set by the rig");
    std::env::set_var("AUSF_SBI_PORT", dead_port().to_string());
    let mut request = as_itself(29);
    request[3] = 0x70 | crate::gmm_build::registration_type::EMERGENCY;
    let (id, ran) = rig.connect(ASSOC, 29, request).await;
    std::env::set_var("AUSF_SBI_PORT", live);
    let before = rig
        .server
        .ue_auth_state
        .get(id)
        .expect("goes on")
        .amf_ue
        .clone();
    assert!(before.unauthenticated_emergency && before.security_context_available);
    rig.sent();

    rig.uplink(id, ran, &naming(owner.tmsi)).await;
    let s = rig.server.ue_auth_state.get(id).expect("UE");
    let claim = s.claimed_identity.as_ref().expect("claimed");
    assert_eq!(claim.keys_of, None);
    assert_eq!(s.amf_ue.kamf, before.kamf, "its own context stays");
    let nas = protect_uplink(
        &s.amf_ue,
        &plain(message_type::CONFIGURATION_UPDATE_COMPLETE, &[]),
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        0,
    );
    rig.uplink(id, ran, &nas).await;
    let s = rig.server.ue_auth_state.get(id).expect("UE");
    assert!(s.secure_exchange, "precondition: the message verified");
    assert!(s.amf_ue.supi.is_none());
    rig.assert_untouched(&mut owner).await;
    rig.finish(&owner, &[id]);
}

/// `message` as `owner` protects it with uplink COUNT `count`.
fn protected(owner: &Owner, message: &[u8], count: u32) -> Vec<u8> {
    protect_uplink(
        &owner.keys,
        message,
        security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
        count,
    )
}

fn update_complete() -> Vec<u8> {
    plain(message_type::CONFIGURATION_UPDATE_COMPLETE, &[])
}

impl Rig {
    /// The owner is CM-CONNECTED on `assoc`, with its session's user plane set up.
    fn connected(&mut self, owner: &mut Owner, assoc: u64) {
        self.server.ue_auth_state.with_mut(owner.id, |s| {
            s.cm_idle = false;
            s.secure_exchange = true;
            s.association_id = assoc;
        });
        self.server.mark_up_active(owner.id, PSI);
        owner.held = self.held(owner.id);
    }

    /// The records that hold the owner's K_AMF as their own, not as part of a claim.
    fn records_of(&self, owner: &Owner) -> Vec<u64> {
        self.server
            .ue_auth_state
            .ids_matching(|s| s.amf_ue.kamf == owner.keys.kamf && s.claimed_keys_of().is_none())
    }
}

/// The owner's connection. Not [`ASSOC`], so that what is sent on it can be told apart.
const OWNERS_GNB: u64 = 27_002;

/// The held UE is CM-CONNECTED and went on using its context after the claim. The move ends
/// its connection and its user plane, and each direction goes on from the higher COUNT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_context_of_a_connected_ue_moves_with_its_counts() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(30).await;
    rig.connected(&mut owner, OWNERS_GNB);
    let (id, ran) = rig.claim(&owner).await;
    let status = plain(message_type::GMM_STATUS, &[0x6F]);
    let before = rig.server.protect_nas(owner.id, &status).expect("held");
    assert_eq!(before[6], 7);
    assert_eq!(rig.server.protect_nas(id, &status), None, "only a claim");
    rig.server
        .handle_uplink_nas_transport(
            OWNERS_GNB,
            &uplink_nas_transport(
                owner.id,
                owner.ran,
                &protected(&owner, &update_complete(), 5),
            ),
        )
        .await
        .expect("handled");
    rig.sent();

    let message = protected(&owner, &update_complete(), 6);
    rig.uplink(id, ran, &message).await;
    assert_eq!(rig.held(owner.id), "nothing");
    assert_eq!(rig.records_of(&owner), vec![id]);
    let on_old: Vec<_> = take_sent_ngap(&mut rig.server)
        .into_iter()
        .filter(|(assoc, _)| *assoc == OWNERS_GNB)
        .filter_map(|(_, pdu)| super::decoded_release_command(&pdu))
        .map(|(ue, ran, _)| (ue, ran))
        .collect();
    assert_eq!(on_old, vec![(owner.id, Some(owner.ran))]);
    settle_offloaded_sbi(&mut rig.server).await;
    let deactivate = format!("/sm-contexts/{}/modify", sm_ref(owner.id));
    assert!(super::nf_saw(&rig.seen, &format!("POST /nsmf-pdusession/v1{deactivate}")).await);
    assert!(rig.server.up_active.is_empty());

    let after = rig.server.protect_nas(id, &status).expect("the UE's");
    assert_eq!(after[6], 8, "a downlink COUNT not used before");
    let s = rig.server.ue_auth_state.get(id).expect("UE");
    assert_eq!(s.amf_ue.ul_count, 6);
    assert!(s.registered && !s.cm_idle && s.association_id == ASSOC);
    // One COUNT is accepted once, on whichever connection.
    rig.uplink(id, ran, &protected(&owner, &deregistration_request(), 6))
        .await;
    assert!(rig.held(id).contains("registered=true"));

    // The Release Complete of the old connection changes nothing.
    let held = rig.held(id);
    rig.server
        .apply_release_complete(OWNERS_GNB, Some(owner.id), Some(owner.ran), None)
        .await
        .expect("handled");
    assert_eq!(rig.held(id), held);
    rig.finish(&owner, &[id]);
}

/// The registration on the new connection does not succeed: the UE stays registered with the
/// context it had, on its new connection, and goes to CM-IDLE with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_context_outlasts_a_failed_authentication() {
    let mut rig = Rig::new().await;
    let owner = rig.owner(31).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &protected(&owner, &update_complete(), 5))
        .await;
    let wrong = protected(&owner, &wrong_authentication_response(), 6);
    rig.uplink(id, ran, &wrong).await;
    rig.server
        .apply_release_complete(ASSOC, Some(id), Some(ran), None)
        .await
        .expect("handled");
    assert_eq!(rig.records_of(&owner), vec![id]);
    let held = rig.held(id);
    for part in ["idle=true", "registered=true", "ul=6/true", "sec=true"] {
        assert!(held.contains(part), "{part}: {held}");
    }
    assert!(held.contains(&format!("session={:?}", Some(sm_ref(owner.id)))));
    rig.finish(&owner, &[id]);
}

/// The held UE has a handover in preparation, in 5GS or to EPS. The target and the SMF are
/// told before the context moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_in_preparation_is_cancelled_before_the_move() {
    const TARGET: u64 = 27_003;
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(32).await;
    rig.connected(&mut owner, OWNERS_GNB);
    rig.server
        .handover_target_assoc
        .insert(owner.id, (TARGET, 77));
    rig.server
        .handover_prepared_psis
        .insert(owner.id, vec![PSI]);
    crate::n26_path::record_pending_forward_relocation_for_test(
        0x0027_0032,
        crate::n26_path::PendingForwardRelocation {
            amf_ue_ngap_id: owner.id,
            dl_count_used: 0,
            peer: "127.0.0.1:2123".parse().expect("address"),
        },
    );
    let (id, ran) = rig.claim(&owner).await;
    rig.sent();
    rig.uplink(id, ran, &protected(&owner, &update_complete(), 5))
        .await;
    assert_eq!(rig.records_of(&owner), vec![id]);
    let released: Vec<_> = take_sent_ngap(&mut rig.server)
        .into_iter()
        .filter_map(|(assoc, pdu)| {
            super::decoded_release_command(&pdu).map(|(ue, ran, _)| (assoc, ue, ran))
        })
        .collect();
    assert_eq!(
        released,
        vec![
            (TARGET, owner.id, Some(77)),
            (OWNERS_GNB, owner.id, Some(owner.ran)),
        ]
    );
    assert!(rig.server.handover_target_assoc.is_empty());
    assert!(rig.server.handover_prepared_psis.is_empty());
    assert!(crate::n26_path::take_fivegs_to_eps_relocation(owner.id).is_none());
    settle_offloaded_sbi(&mut rig.server).await;
    let modify = format!("/sm-contexts/{}/modify", sm_ref(owner.id));
    let updates = rig.requests_about(&owner);
    assert_eq!(
        updates.iter().filter(|r| r.ends_with(&modify)).count(),
        2,
        "CANCELLED and DEACTIVATED: {updates:?}"
    );
    rig.finish(&owner, &[id]);
}

/// SMF answers that were under way when the context moved are applied to it, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_smf_answer_finds_the_moved_ue() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(33).await;
    rig.connected(&mut owner, OWNERS_GNB);
    // A SERVICE REQUEST on the old connection waits for its session's activation.
    let join = rig.server.open_smf_join(
        owner.id,
        &[PSI],
        JoinThen::ConnectedServiceRequest {
            association_id: OWNERS_GNB,
            ran_ue_ngap_id: owner.ran,
            sessions: vec![(PSI, sm_ref(owner.id), crate::nsac::tests::snssai(1))],
            accept: ConnectedAccept {
                pdu_session_status: None,
                reactivation_result: Some(0),
            },
        },
    );
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &protected(&owner, &update_complete(), 5))
        .await;
    settle_offloaded_sbi(&mut rig.server).await;
    rig.sent();
    let updates = |rig: &Rig| {
        let all = rig.requests_about(&owner);
        all.iter().filter(|r| r.ends_with("/modify")).count()
    };
    assert_eq!(updates(&rig), 1, "DEACTIVATED at the end of the connection");
    let activated = SmfAnswer::JoinPart {
        join,
        psi: PSI,
        answer: JoinAnswer::Activated(Ok(vec![1])),
    };
    rig.server
        .apply_smf_answer(activated)
        .await
        .expect("applied");
    settle_offloaded_sbi(&mut rig.server).await;
    assert_eq!(rig.sent(), vec![], "nothing for a connection that ended");
    assert_eq!(updates(&rig), 2, "the activation is rolled back");

    let lost = |sm_ref: String| SmfAnswer::SmContextLost {
        amf_ue_ngap_id: owner.id,
        psi: PSI,
        sm_ref,
    };
    rig.server
        .apply_smf_answer(lost("another".to_string()))
        .await
        .expect("applied");
    assert!(rig.server.sm_context_refs.contains_key(&(id, PSI)));
    rig.server
        .apply_smf_answer(lost(sm_ref(owner.id)))
        .await
        .expect("applied");
    assert!(!rig.server.sm_context_refs.contains_key(&(id, PSI)));
    rig.finish(&owner, &[id]);
}

/// At any time during the move exactly one record is the subscriber's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_record_is_the_subscribers_during_the_move() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(34).await;
    rig.connected(&mut owner, OWNERS_GNB);
    let (id, ran) = rig.claim(&owner).await;
    let store = Arc::clone(&rig.server.ue_auth_state);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (supi, stopped) = (owner.supi.clone(), Arc::clone(&stop));
    let watcher = std::thread::spawn(move || {
        let mut seen = std::collections::BTreeSet::new();
        while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
            seen.insert(store.find_all_by_supi(&supi).len());
        }
        seen
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    rig.uplink(id, ran, &protected(&owner, &update_complete(), 5))
        .await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = watcher.join().expect("watcher");
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![1]);
    assert_eq!(rig.records_of(&owner), vec![id]);
    rig.finish(&owner, &[id]);
}

/// The held UE has not completed its registration. The end of its connection ends its record,
/// so there is nothing to move: the new connection has no keys and is authenticated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_that_ends_with_its_connection_does_not_move() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(36).await;
    rig.connected(&mut owner, OWNERS_GNB);
    let is_incomplete = |s: &mut UeNasContext| s.registered = false;
    rig.server.ue_auth_state.with_mut(owner.id, is_incomplete);
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &protected(&owner, &deregistration_request(), 5))
        .await;
    assert_eq!(rig.held(owner.id), "nothing");
    let s = rig.server.ue_auth_state.get(id).expect("goes on");
    assert!(!s.registered && s.amf_ue.supi.is_none() && !s.secure_exchange);
    assert!(!s.amf_ue.security_context_available);
    assert!(rig.server.protect_nas(id, &update_complete()).is_none());
    rig.uplink(id, ran, &authentication_response()).await;
    let s = rig.server.ue_auth_state.get(id).expect("UE");
    assert_eq!(s.amf_ue.supi.as_deref(), Some(owner.supi.as_str()));
    rig.server.forget_ue(id);
    crate::nsac::clear_for_test();
}

/// TS 24.501 §5.5.2.3.5 c): the held UE is being de-registered by the network, and sends a
/// DEREGISTRATION REQUEST on its new connection: that ends its registration there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_deregistrations_are_complete_on_the_new_connection() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(35).await;
    rig.connected(&mut owner, OWNERS_GNB);
    rig.server
        .send_network_initiated_deregistration(owner.id, false, None)
        .await
        .expect("sent");
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &protected(&owner, &deregistration_request(), 5))
        .await;
    assert_eq!(rig.records_of(&owner), Vec::<u64>::new());
    rig.assert_claimant_gone(id, false);
    crate::nsac::clear_for_test();
}

/// Two connections name one held UE. The first that proves it gets the context. The other one
/// has nothing left to prove it with, and its end leaves the UE alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_of_two_connections_that_proves_it_gets_the_context() {
    const OTHER: u64 = 27_004;
    let mut rig = Rig::new().await;
    let owner = rig.owner(37).await;
    let (first, first_ran) = rig.claim(&owner).await;
    let (other, other_ran) = rig.connect(OTHER, 437, naming(owner.tmsi)).await;
    rig.uplink(first, first_ran, &protected(&owner, &update_complete(), 5))
        .await;
    assert_eq!(rig.records_of(&owner), vec![first]);
    let held = rig.held(first);
    let nas = protected(&owner, &deregistration_request(), 6);
    rig.server
        .handle_uplink_nas_transport(OTHER, &uplink_nas_transport(other, other_ran, &nas))
        .await
        .expect("handled");
    let s = rig.server.ue_auth_state.get(other).expect("claims");
    assert!(s.amf_ue.supi.is_none() && !s.amf_ue.security_context_available);
    rig.server
        .apply_release_complete(OTHER, Some(other), Some(other_ran), None)
        .await
        .expect("handled");
    assert!(!rig.server.ue_auth_state.contains(other));
    assert_eq!(rig.held(first), held);
    assert_eq!(rig.records_of(&owner), vec![first]);
    rig.finish(&owner, &[first]);
}

/// The held UE's re-authentication is given up with its connection, and it has its former
/// K_AMF again. A message under the K_AMF that was given up moves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_that_changes_when_its_connection_ends_does_not_move() {
    let mut rig = Rig::new().await;
    let mut owner = rig.owner(38).await;
    rig.connected(&mut owner, OWNERS_GNB);
    let former = owner.keys.kamf;
    rig.server.ue_auth_state.with_mut(owner.id, |s| {
        let context = s.clone();
        s.reauth_rollback = Some(Box::new(ReauthRollback {
            context,
            emergency: None,
            requested_capability_id: None,
            authenticated: true,
        }));
        s.amf_ue.kamf = [0x38; 32];
    });
    let (id, ran) = rig.claim(&owner).await;
    rig.uplink(id, ran, &protected(&owner, &deregistration_request(), 5))
        .await;
    let held = rig.server.ue_auth_state.get(owner.id).expect("held");
    assert!(held.registered && held.cm_idle && held.amf_ue.kamf == former);
    assert!(rig.server.sm_context_refs.contains_key(&(owner.id, PSI)));
    let s = rig.server.ue_auth_state.get(id).expect("goes on");
    assert!(!s.amf_ue.security_context_available && s.amf_ue.supi.is_none());
    rig.finish(&owner, &[id]);
}

/// A CM-IDLE record that is not registered has nothing to move either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_without_a_registration_does_not_move() {
    let mut rig = Rig::new().await;
    let owner = rig.owner(39).await;
    let (id, ran) = rig.claim(&owner).await;
    rig.server
        .ue_auth_state
        .with_mut(owner.id, |s| s.registered = false);
    rig.uplink(id, ran, &protected(&owner, &update_complete(), 5))
        .await;
    assert!(rig.server.ue_auth_state.contains(owner.id));
    let s = rig.server.ue_auth_state.get(id).expect("goes on");
    assert!(!s.amf_ue.security_context_available && !s.registered);
    rig.finish(&owner, &[id]);
}
