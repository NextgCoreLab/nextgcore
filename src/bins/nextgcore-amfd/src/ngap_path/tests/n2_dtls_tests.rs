//! `amf.ngap.security` (#2688) in the server: which gNB may set NG up, and with the kernel
//! backend on Linux the whole way of a gNB with DTLS.

use super::metrics_tests::scraped;
use super::ng_interface_tests::{associated, setup_request};
use super::*;
use crate::n2_security::tests::Files;

const REFUSED: &str = "amf_n2_identity_refused_total";

/// The cause of an NG SETUP FAILURE.
fn failure_cause(pdu: &[u8]) -> Option<ngap_gen::Cause> {
    let ngap_gen::NGAP_PDU::UnsuccessfulOutcome(o) = nextgcore_ngap_gen::decode(pdu).ok()? else {
        return None;
    };
    let ngap_gen::UnsuccessfulOutcomeValue::Id_NGSetup(failure) = o.value else {
        return None;
    };
    let ies = failure.protocol_i_es.0.into_iter();
    ies.map(|ie| ie.value).find_map(|ie| match ie {
        ngap_gen::NGSetupFailureProtocolIEs_EntryValue::Id_Cause(cause) => Some(cause),
        _ => None,
    })
}

fn unspecified() -> Option<ngap_gen::Cause> {
    let cause = ngap_gen::CauseMisc(ngap_gen::CauseMisc::UNSPECIFIED);
    Some(ngap_gen::Cause::Misc(cause))
}

/// What NG SETUP RESPONSE needs, until it is dropped.
struct Served {
    guamis: Vec<crate::context::Guami>,
    plmns: Vec<crate::context::PlmnSupport>,
}

impl Served {
    fn start() -> Self {
        serve_tai_999_70_tac_1();
        let plmn_id = PlmnId::new("999", "70");
        let guami = crate::context::Guami {
            plmn_id: plmn_id.clone(),
            ..Default::default()
        };
        let plmn = crate::context::PlmnSupport {
            plmn_id,
            num_of_s_nssai: 1,
            s_nssai: vec![crate::context::SNssai { sst: 1, sd: None }],
        };
        let mut served = Self {
            guamis: vec![guami],
            plmns: vec![plmn],
        };
        served.swap();
        served
    }

    fn swap(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        std::mem::swap(&mut ctx.served_guami, &mut self.guamis);
        ctx.num_of_served_guami = ctx.served_guami.len();
        std::mem::swap(&mut ctx.plmn_support, &mut self.plmns);
        ctx.num_of_plmn_support = ctx.plmn_support.len();
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.swap();
    }
}

/// A gNB in `gnbs` has to come with its certificate, also where DTLS is only allowed. Another
/// one may come without.
// CONTEXT_GUARD serialises the tests of the global context, across the awaits on purpose.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_gnb_without_dtls_is_refused_2688() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let _served = Served::start();
    let files = Files::new("listed");
    let mut server = capturing_ngap_server().await;
    let before = scraped(REFUSED);
    for (association, listed, accepted) in [(26_880, 1, false), (26_881, 2, true)] {
        let gnbs = format!("mode: allowed, gnbs: [{{name: a.example, gnb_id: {listed}}}]");
        server.n2_dtls = Some(files.dtls(&gnbs));
        associated(&server, association).await;
        let request = setup_request(1);
        let handled = server.handle_ng_setup_request(association, &request);
        handled.await.expect("handled");
        let sent = take_sent_ngap(&mut server);
        assert_eq!(sent.len(), 1);
        let session = &server.sessions.read().await[&association];
        assert_eq!(session.gnb.state.ng_setup_success, accepted);
        if accepted {
            assert_eq!(sent[0].1[..2], [0x20, 21], "NG SETUP RESPONSE");
        } else {
            assert_eq!(failure_cause(&sent[0].1), unspecified());
            assert!(!session.gnb.gnb_id_presence, "no identity is kept");
            let NgSetupTried::Refused(group, value) = session.setup_tried else {
                panic!("{:?}", session.setup_tried);
            };
            assert!(ng_setup_failure_text(group, value).contains("gnbs"));
        }
    }
    assert_eq!(scraped(REFUSED), before + 1.0);
}

/// DTLS over a transport without SCTP-AUTH would be worse than it looks.
#[tokio::test]
async fn dtls_with_the_userspace_backend_stops_the_start_2688() {
    let files = Files::new("userspace");
    let (etx, _erx) = mpsc::channel(1);
    let server = NgapServer::with_sctp_config(
        "127.0.0.1:0".parse().unwrap(),
        SctpBackend::Userspace,
        NgapSctpConfig::default(),
        Some(files.dtls("mode: allowed")),
        etx,
    );
    let error = server.await.err().expect("refused").to_string();
    assert!(error.contains("--sctp-backend kernel"), "{error}");
}

#[cfg(all(feature = "kernel-sctp", target_os = "linux"))]
mod kernel {
    use super::*;
    use nextgcore_sctp::dtls::Credentials;
    use nextgcore_sctp::kernel_dtls::DtlsAssociation;
    use nextgcore_sctp::{KernelSctpSocket, NGAP_PPID};

    const SOON: Duration = Duration::from_secs(6);

    /// `first` is the number of the first association: the tests of this process share the UE
    /// store, and the end of an association releases the UEs stored under its number.
    async fn start(dtls: Option<N2Dtls>, max_associations: u32, first: u64) -> NgapServer {
        let (etx, erx) = mpsc::channel(64);
        std::mem::forget(erx);
        let sctp = NgapSctpConfig {
            max_associations,
            ..NgapSctpConfig::default()
        };
        let bind = "127.0.0.1:0".parse().unwrap();
        let server = NgapServer::with_sctp_config(bind, SctpBackend::Kernel, sctp, dtls, etx);
        let mut server = server.await.expect("the kernel has SCTP-AUTH");
        if let NgapTransport::Kernel(s) = &mut server.transport {
            s.number_associations_from(first);
        }
        server
    }

    fn connect(server: &NgapServer, auth: bool) -> nextgcore_sctp::Result<KernelSctpSocket> {
        let addr = server.local_addr();
        tokio::task::block_in_place(|| match auth {
            true => KernelSctpSocket::client_with_auth(addr, None),
            false => KernelSctpSocket::client(addr, None),
        })
    }

    /// The gNB with a certificate for `name`, under DTLS.
    async fn gnb(server: &NgapServer, files: &Files, name: &str) -> DtlsAssociation {
        let (certificate, key) = files.issue(name);
        let now = std::time::SystemTime::now();
        let (certificate, key) = (certificate.as_bytes(), key.as_bytes());
        let own = Credentials::from_pem(certificate, key, files.ca_pem().as_bytes(), now).unwrap();
        let config = own.client("amf.example").unwrap();
        let sock = connect(server, true).expect("connects");
        let gnb = DtlsAssociation::connect(sock, &config, NGAP_PPID).await;
        gnb.unwrap_or_else(|e| panic!("DTLS: {e}"))
    }

    /// Runs the N2 loop until `done` is.
    async fn serve_until<T>(
        server: &mut NgapServer,
        done: impl std::future::Future<Output = T>,
    ) -> T {
        let serving = async {
            loop {
                super::super::association_loss_tests::turn(server).await;
            }
        };
        tokio::select! {
            done = tokio::time::timeout(SOON, done) => done.expect("in time"),
            () = serving => unreachable!(),
        }
    }

    /// Each gNB gets its answer under DTLS, and may only be the one of its certificate.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn ng_setup_under_dtls_2688() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
        let _served = Served::start();
        let files = Files::new("kernel");
        let gnbs = "mode: required, gnbs: [{name: a.example, gnb_id: 1}, \
                    {name: b.example, gnb_id: 2}]";
        let mut server = start(Some(files.dtls(gnbs)), 8, 26_890).await;
        let refused = scraped(REFUSED);
        for (name, accepted) in [("b.example", false), ("a.example", true)] {
            let gnb = gnb(&server, &files, name).await;
            gnb.send(0, &setup_request(1)).await.unwrap();
            let answer = serve_until(&mut server, gnb.recv())
                .await
                .expect("an answer");
            if accepted {
                assert_eq!(answer.data[..2], [0x20, 21], "NG SETUP RESPONSE");
            } else {
                assert_eq!(failure_cause(&answer.data), unspecified());
            }
            gnb.close().await;
        }
        assert_eq!(scraped(REFUSED), refused + 1.0);

        // One without DTLS gets no further than SCTP.
        let _plain = connect(&server, false);
        let failed = "amf_n2_dtls_associations_total{result=\"failed\"}";
        let end = Instant::now() + SOON;
        while scraped(failed) < 1.0 {
            assert!(Instant::now() < end, "counted in time");
            super::super::association_loss_tests::turn(&mut server).await;
        }
        assert_eq!(
            scraped("amf_n2_dtls_associations_total{result=\"dtls\"}"),
            2.0
        );
    }

    /// `amf.ngap.sctp.max_associations` holds with this backend too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn the_association_limit_holds_in_the_kernel_2674() {
        let mut server = start(None, 1, 26_895).await;
        let _held = connect(&server, false).expect("connects");
        let end = Instant::now() + SOON;
        while server.sessions.read().await.is_empty() {
            assert!(Instant::now() < end, "reported in time");
            super::super::association_loss_tests::turn(&mut server).await;
        }
        let _refused = connect(&server, false);
        while server.transport.refusals().handshakes < 1 {
            assert!(Instant::now() < end, "refused in time");
            super::super::association_loss_tests::turn(&mut server).await;
        }
        assert_eq!(server.sessions.read().await.len(), 1);
    }
}
