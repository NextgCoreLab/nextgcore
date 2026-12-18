//! NRF registration of the SenF (TS 23.137 §5.2.1: "the SenF registers to the
//! NRF"; TS 29.510 NFType `SENF`).
//!
//! The profile advertises no service yet. A profile lists only the services the
//! router serves (the tsctsf #113 rule), and this skeleton (C3a) serves none:
//! `nsenf-sensing` joins the list with the Nsenf routes (C3b), and the
//! non-normative `sen2` stand-in with the SEN2 routes (C3c).

use nextgcore_sbi::context::SbiContext;
use std::sync::Arc;

/// The consumers the SenF serves: the AF in the trusted domain (TS 23.137
/// §6.2.1 step 1b), the NEF on behalf of an external AF (step 1a), and the SCP
/// for delegated discovery.
pub const ALLOWED_NF_TYPES: &[&str] = &["AF", "NEF", "SCP"];

/// The NFProfile senfd registers with the NRF.
pub fn build_nf_profile(nf_instance_id: &str, sbi_addr: &str) -> serde_json::Value {
    nextgcore_sbi::nf_addressing::classify_profile_host(
        serde_json::json!({
            "nfInstanceId": nf_instance_id,
            "nfType": nextgcore_sbi::types::NfType::Senf.to_str(),
            "nfStatus": "REGISTERED",
            "ipv4Addresses": [sbi_addr],
            "allowedNfTypes": ALLOWED_NF_TYPES,
            "heartBeatTimer": 10
        }),
        sbi_addr,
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
    nf_instance_id: &str,
) -> Result<(), String> {
    let Some(nrf_uri) = sbi_ctx.get_nrf_uri().await else {
        log::debug!("No NRF URI configured, skipping NRF registration");
        return Ok(());
    };
    log::info!("Registering SENF with NRF at {nrf_uri}");
    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;
    let nf_profile = build_nf_profile(nf_instance_id, sbi_addr);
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

    /// The profile, field by field: nfType SENF (TS 29.510 §6.1.6.3.3, C1), and
    /// no service until a route serves one.
    #[test]
    fn the_profile_registers_nf_type_senf_and_no_service_yet() {
        let profile = build_nf_profile("senf-1", "10.0.0.5");
        assert_eq!(
            profile,
            serde_json::json!({
                "nfInstanceId": "senf-1",
                "nfType": "SENF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": ["10.0.0.5"],
                "allowedNfTypes": ["AF", "NEF", "SCP"],
                "heartBeatTimer": 10
            })
        );
    }

    /// #1324: the host goes where its type belongs.
    #[test]
    fn the_profile_carries_its_host_by_type() {
        for host in nextgcore_sbi::nf_addressing::SAMPLE_HOSTS {
            let profile = build_nf_profile("id", host);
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
