//! NRF registration of the SenF (TS 23.137 §5.2.1: "the SenF registers to the
//! NRF"; TS 29.510 NFType `SENF`).
//!
//! The profile lists only the services the router serves (the tsctsf #113
//! rule): `nsenf-sensing` (TS 23.137 §7.3.2, served since C3b of the
//! nextgsim#469 plan), and `sen2`, the non-normative SEN2 stand-in
//! (`docs/sen2-v0.md`, C3c), which the gNBs discover and get their token for.
//! Each service advertises the listener's scheme (#1791).

use nextgcore_sbi::context::SbiContext;
use std::sync::Arc;

/// The consumers the SenF serves: the AF in the trusted domain (TS 23.137
/// §6.2.1 step 1b), the NEF on behalf of an external AF (step 1a), and the SCP
/// for delegated discovery.
pub const ALLOWED_NF_TYPES: &[&str] = &["AF", "NEF", "SCP"];

/// The Nsenf service name (TS 23.137 §7.3.1 Table 7.3.1-1 lists
/// Nsenf_SensingService; the name in URIs is this tree's, TS 29.501 style).
pub const NSENF_SERVICE: &str = "nsenf-sensing";

/// The SEN2 service name: this tree's own (TS 23.137 §4.3.2 leaves SEN2 to
/// RAN WG3). A gNB acting as SenE discovers it with
/// `target-nf-type=SENF&requester-nf-type=AF&service-names=sen2` and asks for
/// an access token with scope `sen2`; TS 29.510 has no NF type for a gNB, so
/// it is the AF, the only consumer type the service allows.
pub const SEN2_SERVICE: &str = "sen2";

/// The consumers of [`SEN2_SERVICE`].
pub const SEN2_ALLOWED_NF_TYPES: &[&str] = &["AF"];

/// The `customInfo` label of the `sen2` service.
const SEN2_NOTE: &str = "SEN2 stand-in, not 3GPP: docs/sen2-v0.md";

/// The NFProfile senfd registers with the NRF.
pub fn build_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
) -> serde_json::Value {
    nextgcore_sbi::nf_profiles::visible_to_nwdaf(
        nextgcore_sbi::nf_addressing::classify_profile_host(
            serde_json::json!({
                "nfInstanceId": nf_instance_id,
                "nfType": nextgcore_sbi::types::NfType::Senf.to_str(),
                "nfStatus": "REGISTERED",
                "ipv4Addresses": [sbi_addr],
                "allowedNfTypes": ALLOWED_NF_TYPES,
                "heartBeatTimer": 10,
                "nfServices": [
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-{NSENF_SERVICE}"),
                        "serviceName": NSENF_SERVICE,
                        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                        "allowedNfTypes": ALLOWED_NF_TYPES
                    },
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-{SEN2_SERVICE}"),
                        "serviceName": SEN2_SERVICE,
                        "versions": [{"apiVersionInUri": "v0", "apiFullVersion": "0.1.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                        "allowedNfTypes": SEN2_ALLOWED_NF_TYPES,
                        "customInfo": {"nonNormative": SEN2_NOTE}
                    }
                ]
            }),
            sbi_addr,
        ),
    )
}

/// #1322: the host to register with the NRF: `--sbi-advertise`, else
/// `NEXTGCORE_SBI_ADVERTISE` (`env_advertise`), else the bind when it is not a
/// wildcard. `Err` (registration skipped, the reason logged) with none of them.
pub fn nrf_registration_host(
    sbi_addr: &str,
    sbi_port: u16,
    cli_advertise: Option<&str>,
    env_advertise: Option<&str>,
) -> Result<String, String> {
    nextgcore_core::sockaddr::SbiEndpoint::resolve_with_env(
        Some(sbi_addr),
        Some(sbi_port),
        cli_advertise,
        env_advertise,
        None,
        None,
        None,
        sbi_port,
    )
    .registration_host()
    .map(str::to_string)
}

/// Register with the NRF (`PUT /nnrf-nfm/v1/nf-instances/{id}`). No NRF URI
/// skips registration; a failure is returned for the caller's retry.
pub async fn register_with_nrf(
    sbi_ctx: Arc<SbiContext>,
    sbi_addr: &str,
    sbi_port: u16,
    nf_instance_id: &str,
    scheme: nextgcore_sbi::types::UriScheme,
) -> Result<(), String> {
    let Some(nrf_uri) = sbi_ctx.get_nrf_uri().await else {
        log::debug!("No NRF URI configured, skipping NRF registration");
        return Ok(());
    };
    log::info!("Registering SENF with NRF at {nrf_uri}");
    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;
    let nf_profile = build_nf_profile(nf_instance_id, sbi_addr, sbi_port, scheme);
    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;
    match response.status {
        200 | 201 => {
            log::info!("SENF registered with NRF (nfType SENF, id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);
            let mut self_instance = nextgcore_sbi::context::NfInstance::new(
                nf_instance_id,
                nextgcore_sbi::types::NfType::Senf,
            );
            nextgcore_sbi::nf_addressing::set_instance_host(&mut self_instance, sbi_addr);
            sbi_ctx.set_self_instance(self_instance).await;
            Ok(())
        }
        status => Err(format!("NRF registration returned status {status}")),
    }
}

/// Host and port of a URI (`http://nrf:7777` gives `("nrf", 7777)`).
fn parse_host_port(uri: &str) -> Option<(String, u16)> {
    let without_scheme = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let host_port = without_scheme
        .split_once('/')
        .map_or(without_scheme, |(hp, _)| hp);
    match host_port.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
        None => {
            let default_port = if uri.starts_with("https://") { 443 } else { 80 };
            Some((host_port.to_string(), default_port))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use nextgcore_sbi::types::UriScheme;

    /// The profile, field by field: nfType SENF (TS 29.510 §6.1.6.3.3, C1), and
    /// the services the router serves, `nsenf-sensing` and `sen2`.
    #[test]
    fn the_profile_registers_nf_type_senf_with_the_nsenf_and_sen2_services() {
        let profile = build_nf_profile("senf-1", "10.0.0.5", 7820, UriScheme::Http);
        assert_eq!(
            profile,
            serde_json::json!({
                "nfInstanceId": "senf-1",
                "nfType": "SENF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": ["10.0.0.5"],
                "allowedNfTypes": ["AF", "NEF", "SCP", "NWDAF"],
                "heartBeatTimer": 10,
                "nfServices": [{
                    "serviceInstanceId": "senf-1-nsenf-sensing",
                    "serviceName": "nsenf-sensing",
                    "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                    "scheme": "http",
                    "nfServiceStatus": "REGISTERED",
                    "ipEndPoints": [{"ipv4Address": "10.0.0.5", "port": 7820}],
                    "allowedNfTypes": ["AF", "NEF", "SCP"]
                }, {
                    "serviceInstanceId": "senf-1-sen2",
                    "serviceName": "sen2",
                    "versions": [{"apiVersionInUri": "v0", "apiFullVersion": "0.1.0"}],
                    "scheme": "http",
                    "nfServiceStatus": "REGISTERED",
                    "ipEndPoints": [{"ipv4Address": "10.0.0.5", "port": 7820}],
                    "allowedNfTypes": ["AF"],
                    "customInfo": {"nonNormative": "SEN2 stand-in, not 3GPP: docs/sen2-v0.md"}
                }]
            })
        );
    }

    /// The services the profile advertises are the ones the router serves:
    /// each name and version is the start of its paths.
    #[test]
    fn the_advertised_services_are_the_served_ones() {
        assert_eq!(
            crate::nsenf::COLLECTION.split('/').nth(1),
            Some(NSENF_SERVICE)
        );
        for path in [crate::sen2::SETUP, crate::sen2::REPORTS] {
            assert!(path.starts_with(&format!("/{SEN2_SERVICE}/v0/")), "{path}");
        }
    }

    /// The NRF's own decisions over this profile (nrfd's code, a dev-only
    /// edge): a gNB's discovery query finds the SENF by its `sen2` service,
    /// and the NRF grants an AF (the gNB's type) a `sen2` token but not the
    /// NEF or the SCP, while Nsenf keeps its three consumers. (nrfd's
    /// discovery filters on the profile-level `allowedNfTypes`, so a NEF still
    /// finds the profile; the token grant is the per-service gate.) A `sen2` token
    /// does not open Nsenf, nor the reverse: the listener's scope check, in
    /// `tests.rs`.
    #[test]
    fn the_nrf_finds_the_sen2_service_and_grants_it_to_the_af_only() {
        use nextgcore_nrfd::{discover_profiles, nf_manager, DiscoveryQuery, NfProfile};
        let id = "5e2f0000-0000-4000-8000-00000000c3c1";
        let doc = build_nf_profile(id, "10.0.0.5", 7820, UriScheme::Http);
        let nrf_view = NfProfile::from_json(&doc).expect("the NRF accepts the profile");
        assert_eq!(
            nrf_view.authorizes_scope("AF", "gnb-1", "sen2"),
            (true, true)
        );
        for t in ["NEF", "SCP"] {
            assert_eq!(
                nrf_view.authorizes_scope(t, "x", "sen2"),
                (true, false),
                "{t}"
            );
        }
        for t in ["AF", "NEF", "SCP"] {
            let got = nrf_view.authorizes_scope(t, "x", "nsenf-sensing");
            assert_eq!(got, (true, true), "{t}");
        }
        assert_eq!(nrf_view.authorizes_scope("AMF", "x", "sen2"), (true, false));

        nf_manager().register(nrf_view).expect("registered at nrfd");
        let found = |requester: &str, service: &str| -> bool {
            discover_profiles(&DiscoveryQuery {
                target_nf_type: "SENF".to_string(),
                requester_nf_type: requester.to_string(),
                service_names: vec![service.to_string()],
                ..Default::default()
            })
            .iter()
            .any(|p| p["nfInstanceId"] == id)
        };
        let (gnb, amf, af_nsenf) = (
            found("AF", "sen2"),
            found("AMF", "sen2"),
            found("AF", "nsenf-sensing"),
        );
        let _ = nf_manager().deregister(id);
        assert!(
            gnb,
            "target-nf-type=SENF&requester-nf-type=AF&service-names=sen2"
        );
        assert!(!amf, "the profile does not allow the AMF");
        assert!(af_nsenf, "control: Nsenf is still found");
    }

    /// #1791: every service advertises the listener's scheme.
    #[test]
    fn the_nf_profile_advertises_the_listener_scheme_1791() {
        let addr: std::net::SocketAddr = "127.0.0.1:7820".parse().unwrap();
        let plain = nextgcore_sbi::server::SbiServerConfig::new(addr);
        let tls = nextgcore_sbi::server::SbiServerConfig::new(addr).with_tls("tls.key", "tls.crt");
        for (cfg, want) in [(plain, "http"), (tls, "https")] {
            let profile = build_nf_profile("senf-1791", "10.0.0.1", 7820, cfg.scheme);
            let services = profile["nfServices"].as_array().expect("nfServices");
            assert!(!services.is_empty(), "the profile offers services");
            for svc in services {
                assert_eq!(svc["scheme"], want, "{}", svc["serviceName"]);
            }
        }
    }

    /// #1324: the host goes where its type belongs.
    #[test]
    fn the_profile_carries_its_host_by_type() {
        for host in nextgcore_sbi::nf_addressing::SAMPLE_HOSTS {
            let profile = build_nf_profile("id", host, 7820, UriScheme::Http);
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
    }

    /// #1322: a wildcard bind with nothing to advertise is never registered.
    #[test]
    fn a_wildcard_bind_with_nothing_to_advertise_skips_registration() {
        assert!(nrf_registration_host("0.0.0.0", 7820, None, None).is_err());
        assert_eq!(
            nrf_registration_host("0.0.0.0", 7820, Some("10.0.0.8"), None).unwrap(),
            "10.0.0.8"
        );
        assert_eq!(
            nrf_registration_host("0.0.0.0", 7820, None, Some("10.0.0.9")).unwrap(),
            "10.0.0.9"
        );
        assert_eq!(
            nrf_registration_host("10.0.0.7", 7820, None, None).unwrap(),
            "10.0.0.7"
        );
    }

    #[test]
    fn parse_host_port_reads_the_nrf_uri() {
        assert_eq!(
            parse_host_port("http://nrf:7777"),
            Some(("nrf".into(), 7777))
        );
        assert_eq!(
            parse_host_port("https://nrf.example/x"),
            Some(("nrf.example".into(), 443))
        );
        assert_eq!(parse_host_port("http://nrf:x"), None);
    }
}
