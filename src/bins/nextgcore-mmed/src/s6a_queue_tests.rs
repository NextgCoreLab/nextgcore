//! #3792: an HSS that does not answer one UE.

use super::*;
use crate::context::mme_self;
use crate::fd_path::{
    mme_fd_connect, mme_fd_final_async, mme_fd_init_async, ApnConfiguration, EUtranVector,
    SubscriptionData, S6A_TEST_LOCK,
};
use nextgcore_diameter::avp::{Avp, AvpData};
use nextgcore_diameter::config::DiameterConfig;
use nextgcore_diameter::message::DiameterMessage;
use nextgcore_diameter::peer::DiameterPeer;
use nextgcore_diameter::s6a;
use nextgcore_diameter::transport::DiameterListener;
use std::time::Duration;

const VENDOR_3GPP: u32 = 10415;
const NETWORK_FAILURE: u8 = 17;

struct Attach {
    enb_id: u64,
    enb_ue_id: u64,
    mme_ue_id: u64,
}

/// A UE with the IMSI `n`, whose S6a request number is 1.
fn attach(n: u32) -> Attach {
    let ctx = mme_self();
    let enb_id = ctx.enb_add(format!("127.0.0.1:{}", 37920 + n).parse().unwrap());
    let enb_ue_id = ctx.enb_ue_add(enb_id, 0x37_9200 + n);
    let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
    ctx.enb_ue_associate_mme_ue(enb_ue_id, mme_ue_id);
    ctx.mme_ue_set_imsi(mme_ue_id, &imsi(n));
    let mut pool = ctx.mme_ue_pool.write().unwrap();
    pool.get_mut(&mme_ue_id).unwrap().s6a_request = 1;
    drop(pool);
    crate::s1ap_path::tap_enb_for_test(enb_id);
    Attach {
        enb_id,
        enb_ue_id,
        mme_ue_id,
    }
}

fn imsi(n: u32) -> String {
    format!("0010100037920{n:02}")
}

impl Attach {
    fn asker(&self) -> Asker {
        Asker {
            mme_ue_id: self.mme_ue_id,
            number: 1,
            enb_ue_id: Some(self.enb_ue_id),
        }
    }

    fn air(&self) -> PendingS6aRequest {
        PendingS6aRequest::AuthenticationInformation {
            mme_ue_id: self.mme_ue_id,
            number: 1,
            enb_ue_id: self.enb_ue_id,
        }
    }

    fn ulr(&self) -> PendingS6aRequest {
        PendingS6aRequest::UpdateLocation {
            mme_ue_id: self.mme_ue_id,
            number: 1,
            enb_ue_id: self.enb_ue_id,
            initial_attach: true,
        }
    }

    /// Whether the UE got this EMM message (type and next octet).
    fn got(&self, octets: &[u8]) -> bool {
        let sent = crate::s1ap_path::take_tapped_for_test(self.enb_id);
        let has = |pdu: &Vec<u8>| pdu.windows(octets.len()).any(|w| w == octets);
        sent.iter().any(has)
    }

    fn has_vector(&self) -> bool {
        let ue = mme_self().mme_ue_find_by_id(self.mme_ue_id).unwrap();
        ue.xres_len != 0
    }

    fn apns(&self) -> usize {
        let ue = mme_self().mme_ue_find_by_id(self.mme_ue_id).unwrap();
        ue.num_of_session
    }

    fn end(self) {
        mme_self().mme_ue_remove(self.mme_ue_id);
        mme_self().enb_ue_remove(self.enb_ue_id);
    }
}

fn vector() -> EUtranVector {
    EUtranVector {
        rand: [0x11; 16],
        xres: vec![0xaa; 8],
        autn: [0x22; 16],
        kasme: [0x44; 32],
    }
}

fn subscription() -> SubscriptionData {
    SubscriptionData {
        apn_configs: vec![ApnConfiguration {
            service_selection: "internet".to_string(),
            pdn_type: 1,
            qci: 9,
            arp_priority_level: 8,
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// The AIA or ULA for `request`.
fn answer_to(request: &DiameterMessage) -> DiameterMessage {
    let mut answer = DiameterMessage::new_answer(request);
    answer.add_avp(Avp::mandatory(268, AvpData::Unsigned32(2001)));
    answer.add_avp(match request.header.command_code {
        s6a::cmd::AUTHENTICATION_INFORMATION => Avp::vendor_mandatory(
            1413,
            VENDOR_3GPP,
            AvpData::Grouped(vec![s6a::build_e_utran_vector_avp(None, &vector())]),
        ),
        _ => s6a::build_subscription_data_avp(&subscription()),
    });
    answer
}

/// An HSS that never answers the first UE, and the others at once.
async fn hss(request_timeout: u32) -> tokio::task::JoinHandle<()> {
    let listener = DiameterListener::bind(([127, 0, 0, 1], 0).into())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let config = |name: &str| DiameterConfig {
        diameter_id: name.to_string(),
        diameter_realm: "localdomain".to_string(),
        request_timeout,
        ..Default::default()
    };
    let hss = config("hss.localdomain");
    let task = tokio::spawn(async move {
        let transport = listener.accept().await.unwrap();
        let mut peer = DiameterPeer::new_responder(transport, &hss);
        peer.start().await.unwrap();
        let _cer = peer.next_event().await.unwrap();
        while let Ok(request) = peer.recv_raw().await {
            let user = request.find_avp(1).and_then(|a| a.as_utf8_string());
            if user.is_some_and(|user| *user != *imsi(1)) {
                peer.send_message(&answer_to(&request)).await.unwrap();
            }
        }
    });
    mme_fd_init_async(config("mme.localdomain"), addr)
        .await
        .unwrap();
    mme_fd_connect().await.unwrap();
    task
}

async fn end(hss: tokio::task::JoinHandle<()>) {
    hss.abort();
    mme_fd_final_async().await;
    *crate::fd_path::s6a_config().lock().await = None;
}

/// The main loop, until `done`.
async fn main_loop(queue: &mut S6aQueue, done: impl Fn() -> bool) {
    let run = async {
        while !done() {
            let work = queue.next().await;
            queue.run(mme_self(), Some(work));
        }
    };
    tokio::time::timeout(Duration::from_secs(8), run)
        .await
        .expect("in time");
}

/// While the request of one UE is open, the other one gets its answer. The first one is told when
/// the time of its request is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_hss_holds_only_the_ue_that_waits_3792() {
    let _s6a = S6A_TEST_LOCK.lock().await;
    let hss = hss(3).await;
    let (tx, rx) = unbounded_channel();
    let mut queue = S6aQueue::new(rx, 8);
    let (silent, other) = (attach(1), attach(2));

    for (request, reject) in [(Attach::air as fn(&Attach) -> _, 0), (Attach::ulr, 1)] {
        let start = std::time::Instant::now();
        tx.send(request(&silent)).unwrap();
        tx.send(request(&other)).unwrap();
        main_loop(&mut queue, || match reject {
            0 => other.has_vector(),
            _ => other.apns() == 1,
        })
        .await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the other UE waited"
        );
        assert!(!silent.got(&[0x07, 0x44]), "its request is still open");
        let rejected = || silent.got(&[0x07, 0x44, NETWORK_FAILURE]);
        main_loop(&mut queue, rejected).await;
        assert!(start.elapsed() >= Duration::from_secs(3));
    }
    assert!(!silent.has_vector() && silent.apns() == 0);
    assert_eq!(queue.open.available_permits(), 8);

    end(hss).await;
    silent.end();
    other.end();
}

fn aia(asker: Asker) -> S6aAnswer {
    let aia = AiaMessage {
        result_code: 2001,
        e_utran_vector: vector(),
        ..Default::default()
    };
    S6aAnswer::Authentication(asker, Ok(aia))
}

fn ula(asker: Asker) -> S6aAnswer {
    let ula = UlaMessage {
        result_code: 2001,
        subscription_data: subscription(),
        ..Default::default()
    };
    S6aAnswer::UpdateLocation(asker, Ok(ula))
}

/// A late answer is not used when another request followed, or when the attach lost its S1
/// connection. An answer is used once.
#[test]
fn a_late_answer_is_for_the_attach_that_asked_3792() {
    let ctx = mme_self();
    let ue = attach(3);
    let number = |n| {
        let mut pool = ctx.mme_ue_pool.write().unwrap();
        pool.get_mut(&ue.mme_ue_id).unwrap().s6a_request = n;
    };
    let unused = |why: &str| {
        take(ctx, aia(ue.asker()));
        take(ctx, ula(ue.asker()));
        assert!(!ue.has_vector() && ue.apns() == 0, "{why}");
        assert!(!ue.got(&[0x07, 0x52]), "{why}");
    };
    number(2);
    unused("a new request");
    number(1);

    let connection = ctx.enb_ue_add(ue.enb_id, 0x37_92ff);
    ctx.enb_ue_associate_mme_ue(connection, ue.mme_ue_id);
    unused("another S1 connection");
    ctx.enb_ue_associate_mme_ue(ue.enb_ue_id, ue.mme_ue_id);
    let gone = ctx.enb_ue_pool.write().unwrap().remove(&ue.enb_ue_id);
    unused("no S1 connection");
    ctx.enb_ue_pool
        .write()
        .unwrap()
        .insert(ue.enb_ue_id, gone.unwrap());

    take(ctx, aia(ue.asker()));
    assert!(ue.has_vector());
    assert!(ue.got(&[0x07, 0x52]), "AUTHENTICATION REQUEST");
    take(ctx, ula(ue.asker()));
    assert_eq!(ue.apns(), 1);
    ctx.enb_ue_remove(connection);
    ue.end();
}

/// One request more than the limit fails at once. An answer makes room.
#[tokio::test]
async fn the_number_of_open_requests_is_limited_3792() {
    let _s6a = S6A_TEST_LOCK.lock().await;
    let hss = hss(30).await;
    let (tx, rx) = unbounded_channel();
    let mut queue = S6aQueue::new(rx, 1);
    let (silent, other) = (attach(1), attach(4));
    tx.send(silent.air()).unwrap();
    tx.send(other.air()).unwrap();
    main_loop(&mut queue, || other.got(&[0x07, 0x44, NETWORK_FAILURE])).await;
    assert!(!other.has_vector());

    let mut queue = S6aQueue::new(queue.requests, 1);
    for _ in 0..2 {
        tx.send(other.ulr()).unwrap();
        main_loop(&mut queue, || other.apns() == 1).await;
        let mut pool = mme_self().mme_ue_pool.write().unwrap();
        pool.get_mut(&other.mme_ue_id).unwrap().num_of_session = 0;
    }
    end(hss).await;
    silent.end();
    other.end();
}
