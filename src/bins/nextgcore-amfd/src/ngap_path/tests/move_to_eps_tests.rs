//! What the SMF is asked for when a UE moves to the EPS.

use super::handler_tests::record_session;
use super::handover_restriction_tests::retrieving_smf;
use super::*;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

/// The SMF that has the SM context gives the PDN connection, also when another SMF would be
/// selected (#3405). That one is asked for a session without a record of its SMF only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_of_the_session_is_asked_3405() {
    const UE: u64 = 3_405_001;
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&asked);
    let (_selected, selected_at) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            sink.lock().unwrap().push(request.header.uri);
            async { SbiResponse::with_status(404) }
        })
        .await;
    let _env = SmfEnvGuard::acquire(selected_at.port()).await;
    crate::test_support::init_context();
    let (_serving, serving_port) = retrieving_smf().await;
    let mut server = test_ngap_server().await;

    let mut ue = crate::context::AmfUe::default();
    ue.id = UE;
    for (psi, smf_port) in [(1, Some(serving_port)), (2, None)] {
        let sm_ref = format!("ref-3405-{psi}");
        record_session(&mut server, UE, psi, &sm_ref, smf_port);
        ue.assigned_ebis.push(crate::context::AssignedEbi {
            ebi: 5 + psi,
            pdu_session_id: psi,
            arp: crate::context::EbiArp {
                priority_level: 8,
                preempt_cap: "NOT_PREEMPT".into(),
                preempt_vuln: "PREEMPTABLE".into(),
            },
        });
    }
    let n26 = crate::n26_path::N26Server::open("127.0.0.1:0".parse().unwrap(), 1).await;
    let given = n26.expect("N26").retrieve_pdn_connections(&ue).await;
    assert_eq!(given.len(), 1, "the PDN connection of session 1");
    let asked = asked.lock().unwrap();
    assert_eq!(
        *asked,
        ["/nsmf-pdusession/v1/sm-contexts/ref-3405-2/retrieve"]
    );
}
