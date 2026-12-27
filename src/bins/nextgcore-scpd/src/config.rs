//! SCP YAML configuration parsing (scpd-#102, TS 29.500 §6.10.1).
//!
//! Before this module the SCP read `scp.yaml` only to log its byte count, so
//! every setting in the file was silently discarded. Here the file is
//! deserialised into [`ScpYaml`] and its values feed the runtime config with
//! CLI > env > file > built-in-default precedence (see [`resolve`]).
//!
//! The schema deliberately covers only keys the SCP can act on:
//! - `scp.sbi.server[0].address` / `.port` — the SBI listen/advertised endpoint
//! - `scp.sbi.client.nrf[0].uri` — the NRF for Model D delegated discovery
//! - `scp.sbi.client.nrf[1..].uri` — further NRFs that a consumer may name
//! - `scp.sbi.tls.enabled` / `.cert` / `.key` — SBI TLS
//! - `scp.sbi.oauth2.cca_trust_anchors` — CAs to verify consumers' assertions with
//! - `scp.fqdn` — the SCP identity used for `Via` / loop detection
//! - `scp.nf_instance_id` — the SCP's `nfInstanceId` for delegated OAuth2
//! - `scp.connect_timeout` / `scp.request_timeout` — upstream timeouts (seconds)
//! - `scp.max_cache_entries` / `scp.cache_ttl` — proxy cache bounds
//! - `scp.max_producer_attempts` — Model D alternate-producer reselection bound
//! - `scp.plmn_ids` / `scp.sepp_uri` — the own PLMN, and the SEPP for targets in others
//! - `scp.next_hop_scps` — further SCPs and the targets that are reached through them
//!
//! Declaring only actionable keys is deliberate: parsing a key nothing reads
//! is the very defect (#58, #102) being fixed.

use serde::Deserialize;

use crate::next_hop::{NextHopScpYaml, Plmn};

/// A `scp.plmn_ids[]` entry, `{mcc: "999", mnc: "70"}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlmnYaml {
    mcc: Digits,
    mnc: Digits,
}

/// Digits with or without quotes. YAML takes the zeros off a number, which
/// [`Plmn::parse`] then refuses as too short.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum Digits {
    Text(String),
    Number(u16),
}

impl std::fmt::Display for Digits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Number(number) => write!(f, "{number}"),
        }
    }
}

/// A single `scp.sbi.client.nrf[]` entry.
#[derive(Debug, Default, Deserialize)]
pub struct NrfClientYaml {
    pub uri: String,
}

/// The `scp.sbi.client` block.
#[derive(Debug, Default, Deserialize)]
pub struct SbiClientYaml {
    pub nrf: Option<Vec<NrfClientYaml>>,
}

/// A single `scp.sbi.server[]` entry (the SCP binds/advertises the first).
#[derive(Debug, Default, Deserialize)]
pub struct SbiServerYaml {
    pub address: Option<String>,
    pub port: Option<u16>,
}

/// The `scp.sbi.tls` block (G36: SBI TLS).
#[derive(Debug, Default, Deserialize)]
pub struct SbiTlsYaml {
    pub enabled: Option<bool>,
    pub cert: Option<String>,
    pub key: Option<String>,
}

/// The `scp.sbi.oauth2` block.
#[derive(Debug, Default, Deserialize)]
pub struct SbiOauth2Yaml {
    /// PEM file with the CAs that issue the NFs' certificates for signing Client
    /// Credentials Assertions, as `nrf.sbi.oauth2.cca_trust_anchors` on the NRF.
    pub cca_trust_anchors: Option<String>,
}

/// The `scp.sbi` block.
#[derive(Debug, Default, Deserialize)]
pub struct SbiYaml {
    pub server: Option<Vec<SbiServerYaml>>,
    pub client: Option<SbiClientYaml>,
    pub tls: Option<SbiTlsYaml>,
    pub oauth2: Option<SbiOauth2Yaml>,
}

/// The `scp` block. New optional keys (`fqdn`, `nf_instance_id`, the timeouts,
/// the cache bounds) are absent from the shipped config and documented there
/// commented-out; leaving them unset preserves today's built-in defaults.
#[derive(Debug, Default, Deserialize)]
pub struct ScpSection {
    pub sbi: Option<SbiYaml>,
    /// SCP identity/FQDN for `Via` / `Server` / `SCP-<fqdn>` loop detection.
    pub fqdn: Option<String>,
    /// The SCP's own `nfInstanceId` for delegated OAuth2 token requests.
    pub nf_instance_id: Option<String>,
    /// Upstream connect timeout, in whole seconds.
    pub connect_timeout: Option<u64>,
    /// Upstream request timeout, in whole seconds.
    pub request_timeout: Option<u64>,
    /// Hard ceiling on entries in each proxy cache.
    pub max_cache_entries: Option<usize>,
    /// Cache entry lifetime, in whole seconds.
    pub cache_ttl: Option<u64>,
    /// Maximum producers one Model D request may be forwarded to before the SCP
    /// gives up (scpd-#209). `1` disables alternate-producer reselection.
    pub max_producer_attempts: Option<usize>,
    /// The PLMNs of this SCP.
    pub plmn_ids: Option<Vec<PlmnYaml>>,
    /// The apiRoot of the SEPP of this PLMN.
    pub sepp_uri: Option<String>,
    /// Further SCPs.
    pub next_hop_scps: Option<Vec<NextHopScpYaml>>,
}

/// The top-level document: `scp: { ... }`.
#[derive(Debug, Default, Deserialize)]
pub struct ScpYaml {
    pub scp: Option<ScpSection>,
}

impl ScpYaml {
    /// Borrow the `scp` section, or a shared empty one when the key is absent,
    /// so callers can read fields without repeated `Option` matching.
    pub fn section(&self) -> &ScpSection {
        static EMPTY: ScpSection = ScpSection {
            sbi: None,
            fqdn: None,
            nf_instance_id: None,
            connect_timeout: None,
            request_timeout: None,
            max_cache_entries: None,
            cache_ttl: None,
            max_producer_attempts: None,
            plmn_ids: None,
            sepp_uri: None,
            next_hop_scps: None,
        };
        self.scp.as_ref().unwrap_or(&EMPTY)
    }

    /// The first configured SBI server address, if any.
    pub fn sbi_address(&self) -> Option<String> {
        self.section()
            .sbi
            .as_ref()?
            .server
            .as_ref()?
            .first()?
            .address
            .clone()
    }

    /// The first configured SBI server port, if any.
    pub fn sbi_port(&self) -> Option<u16> {
        self.section().sbi.as_ref()?.server.as_ref()?.first()?.port
    }

    /// The configured CCA trust anchor file, if any.
    pub fn cca_trust_anchors(&self) -> Option<&str> {
        self.section()
            .sbi
            .as_ref()?
            .oauth2
            .as_ref()?
            .cca_trust_anchors
            .as_deref()
    }

    /// The configured PLMN IDs, if any.
    pub fn plmn_ids(&self) -> Result<Option<Vec<Plmn>>, String> {
        self.section()
            .plmn_ids
            .as_ref()
            .map(|ids| {
                ids.iter()
                    .map(|id| Plmn::parse(&format!("{}:{}", id.mcc, id.mnc)))
                    .collect()
            })
            .transpose()
            .map_err(|e| format!("scp.plmn_ids: {e}"))
    }

    /// The first configured NRF URI, if any.
    pub fn nrf_uri(&self) -> Option<String> {
        Some(
            self.section()
                .sbi
                .as_ref()?
                .client
                .as_ref()?
                .nrf
                .as_ref()?
                .first()?
                .uri
                .clone(),
        )
    }

    /// The NRF URIs after the first.
    pub fn other_nrf_uris(&self) -> Vec<String> {
        let client = self.section().sbi.as_ref().and_then(|s| s.client.as_ref());
        let nrfs = client.and_then(|client| client.nrf.as_deref());
        let others = nrfs.unwrap_or_default().iter().skip(1);
        others.map(|nrf| nrf.uri.clone()).collect()
    }
}

/// Parse the SCP YAML document.
pub fn parse(content: &str) -> Result<ScpYaml, serde_yaml::Error> {
    serde_yaml::from_str(content)
}

/// Resolve one setting by precedence: CLI flag > env var > config file >
/// built-in default. Each source is an `Option`; the first `Some` wins.
///
/// This is the crux of #102's precedence requirement. Any CLI flag that
/// carries this value MUST be an `Option` (no clap `default_value`) — a
/// `default_value` makes the flag always look explicitly set, so `cli` would
/// never be `None` and the file could never take effect (the precedence-
/// inversion trap; see LEARNINGS).
pub fn resolve<T>(cli: Option<T>, env: Option<T>, file: Option<T>, default: T) -> T {
    cli.or(env).or(file).unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
scp:
  sbi:
    server:
      - address: 172.22.0.50
        port: 7778
    client:
      nrf:
        - uri: http://172.22.0.10:7777
    tls:
      enabled: false
  fqdn: scp1.5gc.example.org
  nf_instance_id: scp-inst-1
  connect_timeout: 5
  request_timeout: 20
  max_cache_entries: 256
  cache_ttl: 120
  max_producer_attempts: 5
"#;

    #[test]
    fn parses_all_actionable_keys() {
        let cfg = parse(SAMPLE).expect("valid yaml");
        assert_eq!(cfg.sbi_address().as_deref(), Some("172.22.0.50"));
        assert_eq!(cfg.sbi_port(), Some(7778));
        assert_eq!(cfg.nrf_uri().as_deref(), Some("http://172.22.0.10:7777"));
        let s = cfg.section();
        assert_eq!(s.fqdn.as_deref(), Some("scp1.5gc.example.org"));
        assert_eq!(s.nf_instance_id.as_deref(), Some("scp-inst-1"));
        assert_eq!(s.connect_timeout, Some(5));
        assert_eq!(s.request_timeout, Some(20));
        assert_eq!(s.max_cache_entries, Some(256));
        assert_eq!(s.cache_ttl, Some(120));
        assert_eq!(s.max_producer_attempts, Some(5));
        assert_eq!(
            s.sbi.as_ref().unwrap().tls.as_ref().unwrap().enabled,
            Some(false)
        );
    }

    /// #3068, #3069: the PLMN, the SEPP and the further SCPs.
    #[test]
    fn parses_the_next_hops_3068_3069() {
        let cfg = parse(
            r#"
scp:
  plmn_ids:
    - { mcc: 999, mnc: 70 }
    - { mcc: "001", mnc: "01" }
  sepp_uri: https://sepp.example.org
  next_hop_scps:
    - uri: https://scp2.example.org
      domains: [region2.example.org]
    - uri: https://scp3.example.org
      delegate_discovery: true
"#,
        )
        .expect("valid yaml");
        assert_eq!(
            cfg.plmn_ids(),
            Ok(Some(vec![
                Plmn::parse("999:70").expect("a PLMN"),
                Plmn::parse("001:01").expect("a PLMN"),
            ]))
        );
        let section = cfg.section();
        assert_eq!(
            section.sepp_uri.as_deref(),
            Some("https://sepp.example.org")
        );
        let scps = section.next_hop_scps.as_deref().expect("SCPs");
        assert_eq!(scps.len(), 2);
        assert_eq!(
            scps[0].domains.as_deref(),
            Some(&["region2.example.org".to_string()][..])
        );
        assert!(!scps[0].delegate_discovery);
        assert!(scps[1].domains.is_none() && scps[1].delegate_discovery);

        assert_eq!(ScpYaml::default().plmn_ids(), Ok(None));
        let short = parse("scp:\n  plmn_ids: [{mcc: 999, mnc: 7}]\n").expect("valid yaml");
        assert!(short.plmn_ids().is_err());
        // A mistyped name would leave the targets of the entry to a direct connection.
        assert!(parse("scp:\n  next_hop_scps: [{uri: 'http://a', domain: [x]}]\n").is_err());
    }

    #[test]
    fn the_nrfs_after_the_first_are_the_others_3079() {
        let nrfs = |uris: &str| {
            let yaml = format!("scp:\n  sbi:\n    client:\n      nrf: [{uris}]\n");
            let cfg = parse(&yaml).expect("valid yaml");
            (cfg.nrf_uri(), cfg.other_nrf_uris())
        };
        let uri = |uri: &str| uri.to_string();
        assert_eq!(nrfs("{uri: 'http://a'}"), (Some(uri("http://a")), vec![]));
        assert_eq!(
            nrfs("{uri: 'http://a'}, {uri: 'http://b'}, {uri: 'http://c'}"),
            (
                Some(uri("http://a")),
                vec![uri("http://b"), uri("http://c")]
            )
        );
        assert!(ScpYaml::default().other_nrf_uris().is_empty());
    }

    #[test]
    fn absent_scp_block_yields_empty_section() {
        let cfg = parse("logger:\n  level: info\n").expect("valid yaml");
        assert!(cfg.sbi_address().is_none());
        assert!(cfg.nrf_uri().is_none());
        assert!(cfg.section().fqdn.is_none());
        assert!(cfg.section().connect_timeout.is_none());
    }

    #[test]
    fn shipped_config_shape_parses() {
        // Mirrors the shape of docker/rust/configs/scp.yaml: an sbi block with
        // no scp-level fqdn/timeout keys. Must parse and leave the new keys unset
        // so today's defaults survive.
        let shipped = r#"
logger:
  level: info
scp:
  sbi:
    server:
      - address: 172.22.0.50
        port: 7777
    client:
      nrf:
        - uri: http://172.22.0.10:7777
    tls:
      enabled: false
      cert: /etc/nextgcore/certs/scp.crt
"#;
        let cfg = parse(shipped).expect("shipped shape parses");
        assert_eq!(cfg.sbi_port(), Some(7777));
        assert!(cfg.section().fqdn.is_none());
        assert!(cfg.section().connect_timeout.is_none());
    }

    #[test]
    fn malformed_yaml_is_an_error() {
        assert!(parse("scp:\n  sbi:\n    server: [ this is : not valid").is_err());
    }

    /// Parse the REAL shipped docker/rust/configs/scp.yaml (not a fixture copy)
    /// so a future edit to it cannot silently break the SCP's startup parse.
    /// Its `logger` / `global` / `tls.ca` / `tls.min_version` keys are outside
    /// this schema and must be tolerated (serde ignores unknown fields).
    #[test]
    fn shipped_scp_yaml_parses() {
        let shipped = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../docker/rust/configs/scp.yaml"
        ));
        let cfg = parse(shipped).expect("shipped scp.yaml must parse");
        assert_eq!(cfg.sbi_address().as_deref(), Some("172.22.0.50"));
        assert_eq!(cfg.sbi_port(), Some(7777));
        assert_eq!(cfg.nrf_uri().as_deref(), Some("https://172.22.0.10:7777"));
        // The optional scp-level keys are documented commented-out, so the
        // built-in defaults still apply.
        assert!(cfg.section().fqdn.is_none());
        assert!(cfg.section().connect_timeout.is_none());
        assert!(cfg.section().max_cache_entries.is_none());
        assert!(cfg.section().max_producer_attempts.is_none());
    }

    #[test]
    fn resolve_precedence_cli_over_env_over_file_over_default() {
        // CLI wins over everything.
        assert_eq!(
            resolve(Some("cli"), Some("env"), Some("file"), "default"),
            "cli"
        );
        // env wins when no CLI.
        assert_eq!(resolve(None, Some("env"), Some("file"), "default"), "env");
        // file wins when no CLI/env.
        assert_eq!(resolve(None, None, Some("file"), "default"), "file");
        // default is the floor.
        assert_eq!(resolve::<&str>(None, None, None, "default"), "default");
    }
}
