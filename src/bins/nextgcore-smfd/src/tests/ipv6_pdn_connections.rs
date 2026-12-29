//! PDN connections with IPv6 that start in EPS (#3542), over the S5/S8 socket. The last two tests
//! have a real UPF, one with packets.

use super::ipv6_sessions::{
    create, from_smf_rules, in_use, is_advertisement, shortages, tunnel_to, Configured, Gnb,
    RealUpf, BOTH, EITHER, POOLS, V6_ONLY,
};
use super::iupf_e2e_tests::{bind_2152, has_net};
use super::*;
use crate::cp_tunnel::CpTunnel;
use crate::gtp_build::gtp2_message_type as kind;
use crate::gtp_path::S5S8Server;
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::ie::Gtp2Ie;
use nextgcore_gtp::v2::ProtocolOptions;
use nextgcore_gtp::v2::{
    Gtp2ApnIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2CauseIe, Gtp2FTeidIe, Gtp2Header,
    Gtp2IeType, Gtp2IndicationIe, Gtp2Message, Gtp2PaaIe,
};
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const V4_ONLY: &str = "[]";
pub(super) const SGW_U: (u32, Ipv4Addr) = (0x3542, Ipv4Addr::LOCALHOST);

/// An SGW-C, and the PGW-C it talks to.
pub(super) struct Sgw {
    pub(super) pgw: Arc<S5S8Server>,
    socket: tokio::net::UdpSocket,
    sequence: std::cell::Cell<u32>,
    /// Its control TEID in a Modify Bearer Request, for a connection that it takes over.
    pub(super) takes_over: std::cell::Cell<Option<u32>>,
    /// Its options are the extended ones; whether it says that it supports them (#3775).
    pub(super) extended: std::cell::Cell<(bool, bool)>,
    /// Its Handover Indication, and in a Create Session Request its Unauthenticated IMSI flag
    /// (#3707).
    pub(super) handover: std::cell::Cell<(bool, bool)>,
    /// The UE has a 5GSM cause for the PGW-C in the answers to its requests, in the Bearer Context
    /// or in the message (#3827).
    pub(super) ue_refuses: std::cell::Cell<Option<(bool, u8)>>,
}

/// An accepted Create Session Response.
#[derive(Debug, PartialEq)]
struct Accepted {
    cause: u8,
    pdn_type: u8,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

impl Sgw {
    pub(super) async fn new() -> Self {
        let any = "127.0.0.1:0";
        Self {
            pgw: S5S8Server::open(any.parse().unwrap(), 1).await.unwrap(),
            socket: tokio::net::UdpSocket::bind(any).await.unwrap(),
            sequence: 1.into(),
            takes_over: None.into(),
            extended: (false, false).into(),
            handover: (false, false).into(),
            ue_refuses: None.into(),
        }
    }

    /// A request, and the next message of the PGW-C, which has its sequence number.
    pub(super) async fn ask(
        &self,
        kind: u8,
        teid: u32,
        fill: impl FnOnce(&mut Gtp2Message),
    ) -> Gtp2Message {
        let sequence = self.sequence.replace(self.sequence.get() + 1);
        let mut msg = Gtp2Message::new(Gtp2Header::new(kind, teid, sequence));
        fill(&mut msg);
        let to = self.pgw.local_addr();
        self.socket.send_to(&msg.encode(), to).await.unwrap();
        let mut buf = [0u8; 4096];
        let wait = Duration::from_secs(10);
        let got = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await;
        let (len, _) = got.expect("an answer").unwrap();
        let answer = Gtp2Message::decode(&mut bytes::Bytes::copy_from_slice(&buf[..len])).unwrap();
        assert_eq!(answer.header.sequence_number, sequence);
        answer
    }

    pub(super) async fn send(&self, message: &Gtp2Message) {
        let to = self.pgw.local_addr();
        self.socket.send_to(&message.encode(), to).await.unwrap();
    }

    pub(super) fn port(&self) -> u16 {
        self.socket.local_addr().unwrap().port()
    }

    /// The next request of the PGW-C.
    pub(super) async fn is_asked(&self) -> Gtp2Message {
        let mut buf = [0u8; 4096];
        let wait = Duration::from_secs(5);
        let got = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await;
        let (len, _) = got.expect("a request").unwrap();
        Gtp2Message::decode(&mut bytes::Bytes::copy_from_slice(&buf[..len])).unwrap()
    }

    /// The answer to `asked`, which is for the bearer `ebi`: it is accepted.
    pub(super) async fn accepts(
        &self,
        asked: &Gtp2Message,
        teid: u32,
        ebi: u8,
        sgw_u: (u32, Ipv4Addr),
    ) {
        self.answers(asked, teid, ebi, sgw_u, 16).await;
    }

    /// The same with the cause `cause`.
    pub(super) async fn answers(
        &self,
        asked: &Gtp2Message,
        teid: u32,
        ebi: u8,
        sgw_u: (u32, Ipv4Addr),
        cause: u8,
    ) {
        self.answers_both(asked, teid, ebi, sgw_u, (cause, cause))
            .await;
    }

    /// The same with a cause for the message and one for the bearer.
    pub(super) async fn answers_both(
        &self,
        asked: &Gtp2Message,
        teid: u32,
        ebi: u8,
        sgw_u: (u32, Ipv4Addr),
        (cause, of_bearer): (u8, u8),
    ) {
        let answer = asked.header.message_type + 1;
        let mut msg = Gtp2Message::new(Gtp2Header::new(answer, teid, asked.header.sequence_number));
        msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(ebi);
        bearer.set_cause(&Gtp2CauseIe::new(of_bearer));
        if asked.header.message_type == kind::CREATE_BEARER_REQUEST {
            bearer.set_fteid(2, &Gtp2FTeidIe::new_ipv4(4, sgw_u.0, sgw_u.1.octets()));
        }
        if let Some((in_bearer, cause)) = self.ue_refuses.get() {
            let options = ProtocolOptions::new(false, &[0x80, 0, 0x22, 1, cause]).unwrap();
            match in_bearer {
                true => bearer.add_ie(options.to_ie()),
                false => msg.add_ie(options.to_ie()),
            }
        }
        msg.add_bearer_context(0, &bearer);
        let to = self.pgw.local_addr();
        self.socket.send_to(&msg.encode(), to).await.unwrap();
    }

    /// Whether the PGW-C has asked for nothing more.
    pub(super) async fn has_no_request(&self) -> bool {
        let mut buf = [0u8; 4096];
        let wait = Duration::from_millis(100);
        let got = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await;
        got.is_err()
    }

    /// A Create Session Request of the UE `ue` for its bearer 5.
    pub(super) async fn create(
        &self,
        ue: u8,
        pdn_type: u8,
        dual: bool,
        sgw_u: (u32, Ipv4Addr),
        pco: &[u8],
    ) -> Gtp2Message {
        self.ask(kind::CREATE_SESSION_REQUEST, 0, |msg| {
            let mut add = |t: Gtp2IeType, v: &[u8]| msg.add_ie(Gtp2Ie::from_slice(t as u8, 0, v));
            add(Gtp2IeType::Imsi, &[0x09, 0x91, 0x07, 0, 0, 0x54, 0x23, ue]);
            add(Gtp2IeType::RatType, &[6]);
            add(Gtp2IeType::ServingNetwork, &[0x99, 0xf9, 0x07]);
            let uli = [0x18, 0x99, 0xf9, 0x07, 0, 1, 0x99, 0xf9, 0x07, 0, 0, 0, 1];
            add(Gtp2IeType::Uli, &uli);
            add(Gtp2IeType::PdnType, &[pdn_type]);
            if !pco.is_empty() {
                match self.extended.get().0 {
                    true => add(Gtp2IeType::Epco, pco),
                    false => add(Gtp2IeType::Pco, pco),
                }
            }
            let mut apn = bytes::BytesMut::new();
            Gtp2ApnIe::from_string("internet").encode(&mut apn, 0);
            msg.add_ie(Gtp2Ie::decode(&mut apn.freeze()).unwrap());
            msg.add_ie(Gtp2FTeidIe::new_ipv4(7, 0x100 + u32::from(ue), [127, 0, 0, 1]).to_ie(0));
            msg.add_ie(Gtp2PaaIe::ipv4([0; 4]).to_ie(0));
            let flags = Gtp2IndicationIe {
                daf: dual,
                epcosi: self.extended.get().1,
                hi: self.handover.get().0,
                uimsi: self.handover.get().1,
                ..Default::default()
            };
            msg.add_ie(flags.to_ie(0));
            let mut bearer = Gtp2BearerContextIe::new();
            bearer.set_ebi(5);
            bearer.set_bearer_qos(&Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
            bearer.set_fteid(2, &Gtp2FTeidIe::new_ipv4(4, sgw_u.0, sgw_u.1.octets()));
            msg.add_bearer_context(0, &bearer);
        })
        .await
    }

    /// The downlink goes to another SGW-U, or to another endpoint of it.
    pub(super) async fn modify(&self, teid: u32, sgw_u: (u32, Ipv4Addr)) {
        assert_eq!(self.asked_to_modify(teid, sgw_u).await, 16);
    }

    /// The cause of the answer to a Modify Bearer Request.
    pub(super) async fn asked_to_modify(&self, teid: u32, sgw_u: (u32, Ipv4Addr)) -> u8 {
        self.asked_to_modify_bearers(teid, &[(5, sgw_u.0, sgw_u.1)])
            .await
            .0
    }

    /// The same for several bearers (EBI, TEID, address), with the EBI and cause of each Bearer
    /// Context of the answer.
    pub(super) async fn asked_to_modify_bearers(
        &self,
        teid: u32,
        bearers: &[(u8, u32, Ipv4Addr)],
    ) -> (u8, Vec<(u8, u8)>) {
        let answer = self.ask(kind::MODIFY_BEARER_REQUEST, teid, |msg| {
            if let Some(own) = self.takes_over.get() {
                msg.add_ie(Gtp2FTeidIe::new_ipv4(7, own, [127, 0, 0, 1]).to_ie(0));
            }
            let flags = Gtp2IndicationIe {
                hi: self.handover.get().0,
                epcosi: self.extended.get().1,
                ..Default::default()
            };
            if flags != Gtp2IndicationIe::default() {
                msg.add_ie(flags.to_ie(0));
            }
            for (ebi, teid, address) in bearers {
                let mut bearer = Gtp2BearerContextIe::new();
                bearer.set_ebi(*ebi);
                bearer.set_fteid(1, &Gtp2FTeidIe::new_ipv4(4, *teid, address.octets()));
                msg.add_bearer_context(0, &bearer);
            }
        });
        let answer = answer.await;
        let contexts = answer.get_ies(Gtp2IeType::BearerContext as u8).into_iter();
        let outcome = contexts.map(|ie| {
            let bearer = Gtp2BearerContextIe::decode(&ie.value).unwrap();
            let cause = bearer.cause().unwrap().expect("a cause for each bearer");
            (bearer.ebi().unwrap(), cause.cause)
        });
        (cause(&answer), outcome.collect())
    }

    pub(super) async fn delete(&self, teid: u32) {
        assert_eq!(self.asked_to_delete(teid).await, 16);
    }

    /// The cause of the answer to a Delete Session Request.
    pub(super) async fn asked_to_delete(&self, teid: u32) -> u8 {
        let answer = self.ask(kind::DELETE_SESSION_REQUEST, teid, |msg| {
            msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Ebi as u8, 0, &[5]));
            msg.add_ie(Gtp2Ie::from_slice(78, 0, &[0x80, 0, 0x0d, 0]));
        });
        let answer = answer.await;
        // #3775: what the UE sent is no answer to it.
        assert_eq!(ProtocolOptions::of(&answer), None);
        cause(&answer)
    }
}

impl Drop for Sgw {
    fn drop(&mut self) {
        self.pgw.close();
    }
}

pub(super) fn cause(answer: &Gtp2Message) -> u8 {
    answer.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0]
}

fn accepted(answer: &Gtp2Message) -> Accepted {
    let paa = answer.get_ie(Gtp2IeType::Paa as u8, 0).expect("a PAA");
    let paa = Gtp2PaaIe::decode(&paa.value).unwrap();
    Accepted {
        cause: cause(answer),
        pdn_type: paa.pdn_type,
        v4: paa.ipv4_addr.map(Ipv4Addr::from),
        v6: paa.ipv6_addr.map(Ipv6Addr::from),
    }
}

/// The TEID of the PGW-C for the connection.
pub(super) fn teid_of(answer: &Gtp2Message) -> u32 {
    let ie = answer.get_ie(Gtp2IeType::FTeid as u8, 1).unwrap();
    Gtp2FTeidIe::decode(&ie.value).unwrap().teid
}

fn session(answer: &Gtp2Message) -> context::SmfSess {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    ctx.sess_find_by_teid(teid_of(answer)).unwrap()
}

/// The prefix of the connection that `answer` accepts.
fn prefix_of(answer: &Gtp2Message) -> Ipv6Addr {
    session(answer).address().v6.unwrap()
}

/// The /64 number `n` of the pool, with the interface identifier that the UE gets.
fn paa(n: u16) -> Option<Ipv6Addr> {
    Some(Ipv6Addr::new(0x2001, 0xdb8, 7, n, 0, 0, 0, 2))
}

/// The type and the addresses by what the APN may have, the tunnel that goes with a prefix, and
/// nothing left of either at the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdn_connection_gets_the_type_it_may_have_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, V4_ONLY);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let before = shortages();
    let mut prefixes = 0;
    for (n, (types, asked, dual, want)) in (1..).zip([
        (V4_ONLY, IPV4, false, Ok((IPV4, 16))),
        (V4_ONLY, IPV4V6, true, Ok((IPV4, 18))),
        (V4_ONLY, IPV6, false, Err(83)),
        (V6_ONLY, IPV6, false, Ok((IPV6, 16))),
        (V6_ONLY, IPV4V6, true, Ok((IPV6, 18))),
        (V6_ONLY, IPV4, false, Err(83)),
        (BOTH, IPV4V6, true, Ok((IPV4V6, 16))),
        (BOTH, IPV4V6, false, Ok((IPV4, 19))),
        (EITHER, IPV4V6, true, Ok((IPV4, 19))),
        (BOTH, 5, false, Err(83)),
    ]) {
        super::ipv6_sessions::types(types);
        stand_in.clear_seen();
        let answer = sgw.create(n, asked, dual, SGW_U, &[]).await;
        let (pdn_type, accept) = match want {
            Err(refused) => {
                assert_eq!(cause(&answer), refused, "{types} {asked}");
                assert!(stand_in.establishment_bodies().is_empty());
                assert_eq!(in_use(), (0, vec![]));
                continue;
            }
            Ok(want) => want,
        };
        let got = accepted(&answer);
        assert_eq!((got.pdn_type, got.cause), (pdn_type, accept), "{types}");
        assert_eq!(got.v4.is_some(), pdn_type != IPV6);
        let six = pdn_type != IPV4;
        prefixes += u16::from(six);
        assert_eq!(got.v6, six.then(|| paa(prefixes).unwrap()));

        // The UPF has both addresses, and the way to this router; the session has its ends.
        let sess = session(&answer);
        let bodies = stand_in.establishment_bodies();
        assert_eq!(from_smf_rules(&bodies[0]), usize::from(six));
        let ends: Vec<_> = sess.router.into_iter().collect();
        assert_eq!(
            (ends.len(), tunnel.open_for_test()),
            (usize::from(six), (ends, usize::from(six)))
        );
        assert_eq!(in_use().1.len(), usize::from(six));

        sgw.delete(teid_of(&answer)).await;
        assert_eq!((in_use(), tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    assert_eq!(shortages(), before);
}

/// What is missing now: the other IP version with cause 18, never 19, and a refusal when the UE
/// asked for that one alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shortage_gives_the_other_ip_version_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    // One prefix, and five IPv4 addresses.
    let few = "[{subnet: 10.60.0.0/29}, {subnet: '2001:db8:7::/63'}]";
    let _config = Configured::new(few, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let before = shortages();
    let since = || {
        let now = shortages();
        [0, 1, 2].map(|n| now[n] - before[n])
    };
    let create = |ue, asked, dual| sgw.create(ue, asked, dual, SGW_U, &[]);
    let kind_of = |answer: &Gtp2Message| {
        let got = accepted(answer);
        (got.pdn_type, got.cause)
    };

    assert_eq!(kind_of(&create(1, IPV4V6, true).await), (IPV4V6, 16));
    assert_eq!(kind_of(&create(2, IPV4V6, true).await), (IPV4, 18));
    // Without the flag it would be 19 if there were a prefix for a second connection.
    assert_eq!(kind_of(&create(3, IPV4V6, false).await), (IPV4, 18));
    assert_eq!(cause(&create(4, IPV6, false).await), 84);
    assert_eq!(since(), [0, 2, 0]);

    // No UPF has shown its tunnel.
    let _none = tunnel_to(&stand_in.client, false).await;
    assert_eq!(kind_of(&create(5, IPV4V6, true).await), (IPV4, 18));
    assert_eq!(cause(&create(6, IPV6, false).await), 73);
    assert_eq!(since(), [0, 2, 2]);

    // No IPv4 address is left.
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    assert_eq!(kind_of(&create(7, IPV4, false).await), (IPV4, 16));
    assert_eq!(cause(&create(8, IPV4, false).await), 84);
    assert_eq!(cause(&create(8, IPV4V6, true).await), 84);
    smf_self().write().unwrap().ipv6_pool = {
        let pools = serde_yaml::from_str::<Vec<address_pools::SessionYaml>>(POOLS).unwrap();
        ipv6_pools::Ipv6Pools::new(&address_pools::parse(&pools, true).unwrap().1)
    };
    assert_eq!(kind_of(&create(8, IPV4V6, true).await), (IPV6, 18));
    assert_eq!(since()[0], 2);
}

/// A connection that the UPF does not take leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_pdn_connection_leaves_no_prefix_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    stand_in.omit_router_end(true);
    let answer = sgw.create(0x21, IPV4V6, true, SGW_U, &[]).await;
    assert_eq!(cause(&answer), 100);
    let settled = || in_use() == (0, vec![]);
    super::session_release::until("the session is deleted", settled).await;
    assert_eq!(tunnel.open_for_test().1, 0);
}

/// The prefix of a connection whose UPF is lost is kept until the next association, and rests
/// from then on, as in 5GS (#2668).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdn_connection_of_a_lost_upf_keeps_its_prefix_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let answer = sgw.create(0x31, IPV4V6, true, SGW_U, &[]).await;
    assert_eq!(cause(&answer), 16);
    let prefix = in_use().1;
    assert_eq!(prefix.len(), 1);

    stand_in.client.teardown_association("a test").await;
    // Another test may have left the process a PGW-C: that one has told no SGW that answers.
    if let Some(server) = crate::gtp_path::s5s8_server() {
        server.abandon_outstanding_for_test().await;
    }
    let port = sgw.socket.local_addr().unwrap().port();
    restoration::release_epc_pdn_connections_via(&sgw.pgw, port, "a test").await;
    assert_eq!(
        (in_use(), tunnel.open_for_test().1),
        ((0, prefix.clone()), 0)
    );
    let resting = || smf_self().read().unwrap().ipv6_pool.resting();
    assert!(resting().is_empty());
    stand_in.client.associate().await.unwrap();
    assert_eq!(in_use(), (0, vec![]));
    assert_eq!(resting()[0].0, prefix[0]);
}

/// A PDN connection does not outlive the SMF. With a state file the next one deletes it at the
/// UPF, and its addresses wait for that: the IPv4 one is free then, and the prefix rests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_smf_deletes_the_pdn_connections_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let answer = sgw.create(0x35, IPV4V6, true, SGW_U, &[]).await;
    let sess = session(&answer);
    let expected = n4_release::Pending {
        smf_seid: sess.smf_n4_seid,
        upf_seids: vec![sess.upf_n4_seid],
        establishment: None,
        upf: stand_in.client.recovery_time_stamp_key(),
        address: sess.ipv4_addr,
        prefix: Some(prefix_of(&answer)),
        away: false,
    };
    let state = || smf_self().read().unwrap().state_for_test();
    let written = || {
        let all = state()["pendingN4Deletions"].take();
        let mut all: Vec<n4_release::Pending> = serde_json::from_value(all).unwrap();
        all.retain(|p| p.smf_seid == sess.smf_n4_seid);
        all
    };
    assert_eq!(written(), std::slice::from_ref(&expected));
    // One that moves to 5GS has an SM context, which the file has.
    let of_context = |seids: Option<(u64, u64)>| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        for (map, seid) in [
            (&ctx.cp_n4_seids, seids.map(|s| s.0)),
            (&ctx.pfcp_sessions, seids.map(|s| s.1)),
        ] {
            let mut map = map.write().unwrap();
            match seid {
                Some(seid) => map.insert("3542-a".into(), seid),
                None => map.remove("3542-a"),
            };
        }
    };
    of_context(Some((sess.smf_n4_seid, sess.upf_n4_seid)));
    assert_eq!(written(), []);
    of_context(None);

    let mut next = context::SmfContext::new().into_global_for_test();
    next.init(64, 256, 512);
    let pools = serde_yaml::from_str::<Vec<address_pools::SessionYaml>>(POOLS).unwrap();
    let (v4, v6) = address_pools::parse(&pools, true).unwrap();
    next.ipv4_pool = address_pools::Ipv4Pools::new(&v4);
    next.ipv6_pool = ipv6_pools::Ipv6Pools::new(&v6);
    next.restore_for_test(&state());
    assert!(n4_release::snapshot().contains(&expected));
    assert_eq!(next.ipv6_pool.allocated(), [prefix_of(&answer)]);
    assert!(!next.ipv4_pool.take(sess.ipv4_addr.unwrap()));
    assert!(!next.ipv6_pool.take(prefix_of(&answer)));
}

/// The UE is told that its connection can move to 5GS, whatever the type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdn_connection_of_each_type_can_move_to_5gs_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    // The UE's PDU session ID, 7 (TS 24.008 Table 10.5.154: 001AH).
    let pco = [0x80, 0x00, 0x1a, 0x01, 0x07];
    for (ue, asked) in [(0x41, IPV4), (0x42, IPV4V6), (0x43, IPV6)] {
        let answer = sgw.create(ue, asked, true, SGW_U, &pco).await;
        assert_eq!((cause(&answer), session(&answer).eps_psi), (16, Some(7)));
        let given = answer.get_ie(Gtp2IeType::Pco as u8, 0).expect("a PCO");
        assert_ne!(given.value[..], pco, "the 5GS parameters");
    }
}

/// #3775: the UE's options do not come back to it. It gets the mapped 5GS parameters for its PDU
/// session ID, in an ePCO when it can have one (TS 29.274 Table 7.2.2-1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_options_of_the_ue_do_not_come_back_3775() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let sgw = Sgw::new().await;
    // PAP (C023H), a DNS server, and the PDU session ID 7.
    let without = [&[0x80, 0xc0, 0x23, 3][..], b"pap", &[0, 0x0d, 0]].concat();
    let with = [&without[..], &[0, 0x1a, 1, 7]].concat();
    // Longer than the 4096 octets that were read of a request before.
    let fill = [&[0xff, 0x00, 0xff][..], &[0; 255]].concat().repeat(20);
    let long = [&without[..], &fill, &[0, 0x1a, 1, 7]].concat();
    for (n, (options, as_epco, flag, answered)) in [
        (&without, false, false, None),
        (&without, true, true, None),
        (&with, false, false, Some(false)),
        (&with, false, true, Some(true)),
        (&with, true, false, Some(true)),
        (&long, true, true, Some(true)),
    ]
    .into_iter()
    .enumerate()
    {
        sgw.extended.set((as_epco, flag));
        let ue = 0x71 + n as u8;
        let answer = sgw.create(ue, IPV4, false, SGW_U, options).await;
        assert_eq!(cause(&answer), 16, "case {n}");
        let given = ProtocolOptions::of(&answer);
        let kind = given.as_ref().map(|o| o.extended());
        assert_eq!(kind, answered, "case {n}");
        // #3811: a later message for the UE has the same kind.
        assert_eq!(session(&answer).extended_options, as_epco || flag);
        if let Some(given) = given {
            // The S-NSSAI (0x1b), the Session-AMBR, the QoS rules and flow descriptions.
            let contents = given.contents();
            let has = |id| crate::eps_iwk::pco_container(contents, id).is_some();
            assert_eq!([0x1b, 0x1d, 0x1c, 0x1f].map(has), [true; 4], "case {n}");
            assert_eq!([0xc023, 0x0d, 0x1a].map(has), [false; 3], "case {n}");
        }
        sgw.delete(teid_of(&answer)).await;
    }
}

/// The router's packets follow the downlink: after a change of it the UE is told its prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_downlink_gets_an_advertisement_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOLS, BOTH);
    let upf = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = upf.local_addr().unwrap().port();
    let any = "127.0.0.1:0".parse().unwrap();
    let tunnel = CpTunnel::bind_toward(any, Ipv4Addr::LOCALHOST, port).await;
    let tunnel = tunnel.unwrap();
    tunnel.works_for_test(&stand_in.client, true).await;
    cp_tunnel::set_global(Some(tunnel.clone()));
    let sgw = Sgw::new().await;
    let answer = sgw.create(0x51, IPV6, false, SGW_U, &[]).await;
    let six = in_use().1[0];
    // Where this test reads what the stand-in would get.
    let ends = cp_tunnel::Ends {
        upf: Ipv4Addr::LOCALHOST,
        ..session(&answer).router.unwrap()
    };
    tunnel.restore(ends, router_of(six, Default::default()));
    sgw.modify(teid_of(&answer), (0x3543, Ipv4Addr::LOCALHOST))
        .await;
    let mut buf = [0u8; 2048];
    // Before the first one that comes by itself.
    let got = tokio::time::timeout(Duration::from_secs(2), upf.recv(&mut buf)).await;
    let len = got.expect("an advertisement").unwrap();
    assert_eq!(buf[4..8], stand_in::N4_STAND_IN_TEID.to_be_bytes());
    assert!(is_advertisement(&buf[8..len], six));
}

/// Neither address is in the log at info and above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_has_no_address_of_a_pdn_connection_3542() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    assert!(nextgcore_core::test_log::init());
    let stand_in = stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let pools = "[{subnet: 10.78.88.0/24}, {subnet: '2001:db8:7888::/48'}]";
    let _config = Configured::new(pools, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let watches = ["10.78.88.", "2001:db8:7888:"].map(nextgcore_core::test_log::watch);
    let first = sgw.create(0x61, IPV4V6, true, SGW_U, &[]).await;
    assert_eq!(accepted(&first).v4, Some(Ipv4Addr::new(10, 78, 88, 2)));
    // The same UE and bearer again: the first connection is deleted.
    let second = sgw.create(0x61, IPV4V6, true, SGW_U, &[]).await;
    sgw.delete(teid_of(&second)).await;
    sgw.create(0x62, IPV4V6, true, SGW_U, &[]).await;
    let port = sgw.socket.local_addr().unwrap().port();
    restoration::release_epc_pdn_connections_via(&sgw.pgw, port, "a test").await;
    for watch in watches {
        let mut lines = watch.records();
        lines.retain(|r| !r.starts_with("DEBUG ") && !r.starts_with("TRACE "));
        assert_eq!(lines, Vec::<String>::new());
    }
}

/// With a real UPF: the UE's solicitation is answered through the SGW-U, also after a change of
/// that, its packets go out, and the answers come back.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_solicitation_is_answered_in_eps_through_a_real_upf_3542() {
    const TEST: &str = "a_solicitation_is_answered_in_eps_through_a_real_upf_3542";
    if ![41, 42, 43].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    smf_context_init(64, 256, 512);
    iupf::set(None);
    let _config = Configured::new(POOLS, BOTH);
    let real = RealUpf::start().await;
    let sgw = Sgw::new().await;
    for (ue, asked) in [(0x71, IPV4V6), (0x72, IPV6)] {
        let (socket, ip) = bind_2152(42).await;
        let first = Gnb(socket, ip, 0x700 + u32::from(ue));
        let answer = sgw.create(ue, asked, true, (first.2, first.1), &[]).await;
        assert_eq!(cause(&answer), 16);
        let six = in_use().1[0];
        let bearer = answer.bearer_context(0).unwrap().unwrap();
        let uplink = bearer.fteid(2).unwrap().unwrap().teid;
        let to = (real.upf.ip, 2152);
        let solicitation = ndp::packet(
            "fe80::2".parse().unwrap(),
            "ff02::2".parse().unwrap(),
            vec![133, 0, 0, 0, 0, 0, 0, 0],
        );
        // No PDU Session Container in EPS.
        let from_sgw = |packet: &[u8]| {
            nextgcore_upfd::data_plane::build_relay_gpdu(uplink, None, packet).unwrap()
        };
        let ask = from_sgw(&solicitation);
        let advertised = |p: &[u8]| is_advertisement(p, six);
        first.0.send_to(&ask, to).await.unwrap();
        first.gets("the prefix, asked for", advertised).await;

        let (socket, ip) = bind_2152(42).await;
        let second = Gnb(socket, ip, 0x780 + u32::from(ue));
        sgw.modify(teid_of(&answer), (second.2, second.1)).await;
        second.gets("the prefix, unasked", advertised).await;
        second.0.send_to(&ask, to).await.unwrap();
        second
            .gets("the prefix at the second SGW-U", advertised)
            .await;

        let own = Ipv6Addr::from_bits(six.to_bits() | 0x1234_5678_9abc_def0);
        let server: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
        let out = super::ipv6_sessions::udp(own, server);
        second.0.send_to(&from_sgw(&out), to).await.unwrap();
        assert_eq!(
            super::iupf_e2e_tests::n6_read(real.upf.n6.1).await,
            Some(out)
        );
        let back = super::ipv6_sessions::udp(server, own);
        let n6 = real.upf.n6.1;
        let sent = unsafe { libc::write(n6, back.as_ptr().cast(), back.len()) };
        assert_eq!(sent, back.len() as isize);
        second.gets("the server's packet", |p| p == back).await;

        sgw.delete(teid_of(&answer)).await;
        assert_eq!((in_use(), real.tunnel.open_for_test().1), ((0, vec![]), 0));
    }
    drop(sgw);
    real.stop().await;
}

/// With a real UPF: an SMF that is killed leaves its PDN connections there. The next one deletes
/// them, with an association in which the UPF keeps its sessions and with one in which it does
/// not. Until then nobody gets the address, and after that a new connection works with it.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_address_of_before_a_restart_works_again_3542() {
    const TEST: &str = "the_address_of_before_a_restart_works_again_3542";
    if ![41, 42, 43].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    iupf::set(None);
    let pools = "[{subnet: 10.61.0.0/29}, {subnet: '2001:db8:7::/48'}]";
    let _config = Configured::new(pools, BOTH);
    {
        // One IPv4 address is left.
        let ctx = smf_self();
        let pool = &ctx.read().unwrap().ipv4_pool;
        let all: Vec<_> = std::iter::from_fn(|| pool.allocate()).collect();
        assert!(pool.release(all[0]));
    }
    let real = RealUpf::start().await;
    let client = pfcp_path::n4_clients().remove(0);
    let sgw = Sgw::new().await;
    let at_upf = |sess: &context::SmfSess| {
        let seid = sess.upf_n4_seid;
        real.upf.dp.sessions.find_by_seid(seid).is_some()
    };
    let recorded = |sess: &context::SmfSess| n4_release::is_recorded(sess.smf_n4_seid);
    for kept in [false, true] {
        if kept {
            // A PDU session, for which the SMF asks the UPF to keep its sessions.
            let request = create("imsi-001010000035421", 5, Some(IPV6), "INITIAL_REQUEST");
            assert_eq!(handle_sm_context_create(&request).await.status, 201);
        }
        let answer = sgw.create(0x73, IPV4V6, true, SGW_U, &[]).await;
        let (old, got) = (session(&answer), accepted(&answer));
        assert_eq!((got.cause, got.v4), (16, old.ipv4_addr), "{kept}");
        wait_until(|| at_upf(&old)).await;

        // The SMF is killed, and the next one reads the file.
        {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let left = ctx.state_for_test()["pendingN4Deletions"].take();
            let left: Vec<n4_release::Pending> = serde_json::from_value(left).unwrap();
            assert_eq!(left.len(), 1);
            ctx.sess_remove(old.id).unwrap();
            assert!(ctx.ipv4_pool.take(old.ipv4_addr.unwrap()));
            assert!(ctx.ipv6_pool.take(old.address().v6.unwrap()));
            n4_release::restore(left, &ctx, |_| false);
        }
        let none_left = sgw.create(0x74, IPV4, false, SGW_U, &[]).await;
        assert_eq!(cause(&none_left), 84, "the UPF still has it");
        assert!(at_upf(&old) && recorded(&old));

        client.associate().await.unwrap();
        wait_until(|| !recorded(&old)).await;
        assert!(!recorded(&old), "{kept}");
        wait_until(|| !at_upf(&old)).await;
        assert!(!at_upf(&old), "{kept}: deleted at the UPF");

        let answer = sgw.create(0x74, IPV4, false, SGW_U, &[]).await;
        let (new, got) = (session(&answer), accepted(&answer));
        assert_eq!((got.cause, got.v4), (16, old.ipv4_addr), "{kept}");
        wait_until(|| at_upf(&new)).await;
        assert!(at_upf(&new));
        sgw.delete(teid_of(&answer)).await;
        // The tunnel is tried again in the new association.
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while !real.tunnel.works(&client).await {
            assert!(std::time::Instant::now() < end, "the UPF's tunnel works");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    drop(sgw);
    real.stop().await;
}
