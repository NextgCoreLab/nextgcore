//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the producers. A function that
//! asks the NRF for one itself must be in [`QUERIES`], with the reason. For a new one use
//! `nextgcore_sbi::delegated` if the NF needs neither the profile nor a certain instance.

mod source_scan;

use std::path::Path;

use source_scan::{functions, functions_of_the_nfs, functions_under};

/// File, function, and why it asks the NRF.
const QUERIES: &[(&str, &str, &str)] = &[
    ("amfd/mbs_distribution.rs", "mbsmfs", "the MB-SMF that has the session: each is asked until one knows it"),
    ("amfd/peer_amf.rs", "amf_profiles", "the AMF that has the keys of a UE, or gets them in a handover: looks at its profile, and nothing of this goes through an SCP"),
    ("amfd/sbi_path.rs", "amf_nrf_discover_with", "the NSACF and the UCMF, the same one each time, the LMF and the SMF by their profiles; without the setting the AUSF, the UDM, the NSSF, the PCF and the NWDAF"),
    ("amfd/sbi_path.rs", "discover_smf_by_pgw", "the SMF that has the PDN connection of a UE"),
    ("amfd/sbi_path.rs", "peer_amf_from_nrf", "the AMF of a GUAMI, which has the UE context"),
    ("ausfd/app.rs", "discover_nf_from_nrf", NOT_WITH_THE_SETTING),
    ("dccfd/coordination.rs", "discover_producer", "the choice needs the profiles: one NF, or one of a set"),
    ("hssd/udm_client.rs", "udm_for", NOT_WITH_THE_SETTING),
    ("lmfd/namf_client.rs", "discover_amf", "the serving AMF, which has the subscriptions of the LMF"),
    ("lmfd/nnef_client.rs", "discovered_nef", NOT_WITH_THE_SETTING),
    ("mbsmfd/namf_client.rs", "discover", "known before a ContextCreate: one per TMGI at a time"),
    ("nefd/producer.rs", "discover", "the one UDR with the UE ID mappings, by the profiles; without the setting the UDM"),
    ("nsacfd/primary.rs", "search", "the primary NSACF of a slice, by its profile: it has the limit of the network; and the one NSACF that has a certain share of it"),
    ("nssfd/home_nssf.rs", "discover", "leaves this NSSF out, and those that name no PLMN"),
    ("nwdafd/amf_mobility.rs", "subscribe_with_body_answer", "of a demo: the AMF that has the subscription"),
    ("nwdafd/model_monitor.rs", "subscribe_at_anlf", "the NWDAF that registered the model"),
    ("nwdafd/nrf_discovery.rs", "search_nwdafs", "the choice needs the profiles of the NWDAFs"),
    ("pcfd/sbi_path.rs", "amf_serves_guami", "looks at the profile of an AMF"),
    ("pcfd/sbi_path.rs", "nrf_search", "the BSF, the same for a binding and its queries; without the setting the UDR and the NWDAF, with it whether there is a UDR for others, and the UDR groups"),
    ("pcfd/sbi_path.rs", "pcf_discover_amf_endpoint", "the AMF that serves a UE"),
    ("sbi/data_restoration.rs", "consumers_at", "looks for all consumers with a certain default subscription"),
    ("sbi/nsacf_selection.rs", "search", "one NSACF for all AMFs of an NSAC service area: it counts the UEs, and its profile says for which area"),
    ("sbi/owner_binding.rs", "nrf_lists_nf_type_at", "looks at the profile of a consumer"),
    ("sbi/user_consent.rs", "udm", NOT_WITH_THE_SETTING),
    ("scpd/proxy.rs", "discover", "the SCP does it for the others"),
    ("smfd/chf.rs", "ask", NOT_WITH_THE_SETTING),
    ("smfd/easdf.rs", "ask_nrf", "the EASDF that has the DNS context of a session"),
    ("smfd/main.rs", "search_udms", "with the setting only to know who may notify a data loss"),
    ("smfd/pcf_selection.rs", "ask", "needs the profiles of the PCFs, for their set and their notifications"),
    ("smfd/policy.rs", "resolve_nsacf_endpoint", "one NSACF for all SMFs: it counts the sessions"),
    ("smsfd/amf.rs", "discover", "the AMF that has the UE"),
    ("smsfd/udm.rs", "discover", NOT_WITH_THE_SETTING),
    ("tsctsf/actuation.rs", "resolve_pcf_endpoint", "always the same PCF: it has the application session"),
    ("udmd/sbi_path.rs", "nrf_answer", "the AUSF that has the KAUSF of a UE; without the setting the UDR"),
];

/// With the setting its callers leave the producer to the SCP.
const NOT_WITH_THE_SETTING: &str = "only without the setting";

/// The NRF answers the queries, and refers one to another NRF.
const NRF: &str = "nrfd/";

/// Whether `body` has a query for NFs, not only a comparison with its path.
fn asks_the_nrf(body: &str) -> bool {
    body.lines().any(|line| {
        let query = line.contains("/nnrf-disc/v1/nf-instances") || line.contains("NNRF_DISC");
        query && !["==", "!=", "=>"].iter().any(|sign| line.contains(sign))
    })
}

#[test]
fn every_query_of_the_nrf_has_a_reason_2931() {
    let library = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut asking: Vec<(String, String)> = functions_of_the_nfs()
        .into_iter()
        .chain(functions_under(&library, "sbi"))
        .filter(|(file, _, body)| !file.starts_with(NRF) && asks_the_nrf(body))
        .map(|(file, name, _)| (file, name))
        .collect();
    asking.sort();
    let mut listed: Vec<(String, String)> = QUERIES
        .iter()
        .map(|(file, name, _)| (file.to_string(), name.to_string()))
        .collect();
    listed.sort();
    assert_eq!(
        asking, listed,
        "left: functions that ask the NRF for a producer. Leave it to the SCP with \
         `nextgcore_sbi::delegated`, or list the function in QUERIES with the reason, and in the \
         table of docs-book/src/configuration/overview.md"
    );
}

#[test]
fn the_scan_finds_a_query_2931() {
    let source = r#"
async fn find() {
    let _ = nrf.get("/nnrf-disc/v1/nf-instances?target-nf-type=UDM").await;
}

async fn build(kind: &str) {
    let path = format!(
        "{}/nnrf-disc/v1/nf-instances?target-nf-type={kind}",
        base
    );
}

fn route(path: &str) -> bool {
    path == "/nnrf-disc/v1/nf-instances"
}

#[cfg(test)]
mod tests {
    async fn find_in_a_test() {
        nrf.get("/nnrf-disc/v1/nf-instances").await;
    }
}
"#;
    let found: Vec<String> = functions(source)
        .into_iter()
        .filter(|(_, body)| asks_the_nrf(body))
        .map(|(name, _)| name)
        .collect();
    assert_eq!(found, ["find", "build"]);
}
