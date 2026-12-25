//! #3024: the client that calls an AF at its T8 `notificationDestination`.
//!
//! An AF is outside the operator's PKI, so it has trust anchors and a client
//! certificate of its own here (`nef.af_notify`), apart from those of the SBI. The
//! scheme of the destination decides the transport in every SBI profile: `https` is
//! always TLS (TS 33.501 §12.3). Under the `production` profile `http` is refused.
//!
//! A `Nnef_EventExposure` consumer is an NF, and is called with the SBI's own
//! credentials ([`nf_client_config`]).

use nextgcore_sbi::client::SbiClientConfig;
use nextgcore_sbi::security::{sbi_client_config_for_profile, SbiProfile, TlsPaths};
use serde_yaml::Value as Yaml;

/// The config key, under the `nef:` block.
pub(crate) const AF_NOTIFY_KEY: &str = "af_notify";

/// `nef.af_notify`, and whether `http` destinations are refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AfNotify {
    /// The CAs an AF's certificate is verified against. `None`: the public CAs.
    pub(crate) ca_cert: Option<String>,
    /// The certificate and key shown to an AF that asks for one.
    pub(crate) client: Option<(String, String)>,
    /// The `production` profile: only `https` destinations.
    pub(crate) https_only: bool,
}

impl AfNotify {
    /// From the config root. Anything malformed, and a file that cannot be read,
    /// fails start-up.
    pub(crate) fn from_root(root: &Yaml, production: bool) -> Result<Self, String> {
        let mut out = Self {
            https_only: production,
            ..Self::default()
        };
        let entries = match root.get("nef").and_then(|nef| nef.get(AF_NOTIFY_KEY)) {
            None | Some(Yaml::Null) => return Ok(out),
            Some(Yaml::Mapping(entries)) => entries,
            Some(_) => return Err(format!("nef.{AF_NOTIFY_KEY} must be a map")),
        };
        let (mut cert, mut key) = (None, None);
        for (name, value) in entries {
            let name = name.as_str().unwrap_or("?");
            let path = match value.as_str().map(str::trim) {
                Some(path) if !path.is_empty() => path.to_string(),
                _ => return Err(format!("nef.{AF_NOTIFY_KEY}.{name} must be a file path")),
            };
            match name {
                "ca_cert" => out.ca_cert = Some(path),
                "client_cert" => cert = Some(path),
                "client_key" => key = Some(path),
                _ => return Err(format!("nef.{AF_NOTIFY_KEY}.{name} is not known")),
            }
        }
        out.client = match (cert, key) {
            (Some(cert), Some(key)) => Some((cert, key)),
            (None, None) => None,
            _ => {
                return Err(format!(
                    "nef.{AF_NOTIFY_KEY} needs both client_cert and client_key, or neither"
                ))
            }
        };
        let certs = |path: &str| match nextgcore_sbi::tls::load_certs(path) {
            Ok(certs) if certs.is_empty() => {
                Err(format!("nef.{AF_NOTIFY_KEY}: no certificate in {path}"))
            }
            Ok(_) => Ok(()),
            Err(e) => Err(format!("nef.{AF_NOTIFY_KEY}: {e}")),
        };
        if let Some(ca) = &out.ca_cert {
            certs(ca)?;
        }
        if let Some((cert, key)) = &out.client {
            certs(cert)?;
            nextgcore_sbi::tls::load_private_key(key)
                .map_err(|e| format!("nef.{AF_NOTIFY_KEY}: {e}"))?;
        }
        Ok(out)
    }

    /// Whether an AF may be called at `destination`, an HTTP(S) URI.
    pub(crate) fn admits(&self, destination: &str) -> bool {
        is_https(destination) || !self.https_only
    }

    /// The client configuration for an AF at `host:port`.
    pub(crate) fn client_config(&self, https: bool, host: &str, port: u16) -> SbiClientConfig {
        let config = SbiClientConfig::new(host, port);
        if !https {
            return config;
        }
        let mut config = config.with_https();
        config.ca_cert = self.ca_cert.clone();
        if let Some((cert, key)) = self.client.clone() {
            (config.client_cert, config.client_key) = (Some(cert), Some(key));
        }
        config
    }
}

/// Whether `uri` asks for TLS.
pub(crate) fn is_https(uri: &str) -> bool {
    uri.starts_with("https://")
}

/// The client configuration for an NF's `notifUri`: that of the SBI profile, and
/// TLS with the SBI credentials for `https` under `dev` too.
pub(crate) fn nf_client_config(
    https: bool,
    host: &str,
    port: u16,
    profile: SbiProfile,
) -> SbiClientConfig {
    let mut config = sbi_client_config_for_profile(host, port, profile);
    if https && profile == SbiProfile::Dev {
        let paths = TlsPaths::from_env();
        config = config.with_https();
        config.ca_cert = Some(paths.ca_cert);
        // `dev` need not have a client certificate: none is shown then.
        if let (Some(cert), Some(key)) = (paths.client_cert, paths.client_key) {
            if [&cert, &key]
                .iter()
                .all(|p| std::path::Path::new(p).is_file())
            {
                (config.client_cert, config.client_key) = (Some(cert), Some(key));
            }
        }
    }
    config
}
