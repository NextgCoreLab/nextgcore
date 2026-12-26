//! `amf.ngap.security`: what protects N2 (TS 33.501 §9.2, #2688).

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

/// Handshakes that run at the same time, from all peers and from one address. Several gNBs can
/// be behind one address (a NAT, a security gateway), and all of them come back at once when the
/// AMF restarts. With `allowed` a gNB that could use DTLS counts until its first message, also
/// when it does not use it.
pub const MAX_HANDSHAKES: usize = 256;
/// See [`MAX_HANDSHAKES`].
pub const MAX_HANDSHAKES_PER_ADDRESS: usize = 64;

/// The section as it is in the file. An unknown key stops the start: a setting that promises
/// protection must not be passed over.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct N2SecurityYaml {
    #[serde(default)]
    mode: Mode,
    /// IPsec or a closed network protects N2.
    #[serde(default)]
    external_protection: bool,
    certificate: Option<PathBuf>,
    private_key: Option<PathBuf>,
    ca: Option<PathBuf>,
    gnbs: Option<Vec<GnbYaml>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Off,
    /// The gNB chooses. For the time in which gNBs with and without DTLS connect.
    Allowed,
    Required,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct GnbYaml {
    name: String,
    gnb_id: u32,
}

/// What protects N2.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct N2Security {
    external_protection: bool,
    /// Settings for DTLS are there, but the mode is `off`.
    unused: bool,
    pub(crate) dtls: Option<N2Dtls>,
}

/// DTLS over SCTP on N2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct N2Dtls {
    /// Whether a gNB without DTLS is refused.
    pub(crate) required: bool,
    certificate: PathBuf,
    private_key: PathBuf,
    ca: PathBuf,
    /// Which DNS name in a certificate may be which gNB ID. `None`: each may be any.
    gnbs: Option<Vec<(String, u32)>>,
}

impl N2SecurityYaml {
    pub(crate) fn resolve(&self) -> Result<N2Security, String> {
        let files = [
            (&self.certificate, "certificate"),
            (&self.private_key, "private_key"),
            (&self.ca, "ca"),
        ];
        let gnbs = self.gnbs.as_deref().map(gnbs).transpose()?;
        if self.mode == Mode::Off {
            return Ok(N2Security {
                external_protection: self.external_protection,
                unused: gnbs.is_some() || files.iter().any(|(path, _)| path.is_some()),
                dtls: None,
            });
        }
        let [certificate, private_key, ca] = files.map(|(path, key)| {
            path.clone()
                .ok_or_else(|| format!("amf.ngap.security: DTLS needs `{key}`"))
        });
        Ok(N2Security {
            external_protection: self.external_protection,
            unused: false,
            dtls: Some(N2Dtls {
                required: self.mode == Mode::Required,
                certificate: certificate?,
                private_key: private_key?,
                ca: ca?,
                gnbs,
            }),
        })
    }
}

fn gnbs(list: &[GnbYaml]) -> Result<Vec<(String, u32)>, String> {
    if list.is_empty() {
        return Err("amf.ngap.security.gnbs: without an entry no gNB could connect".to_string());
    }
    for gnb in list {
        let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');
        if gnb.name.is_empty() || !gnb.name.chars().all(is_name) {
            return Err(format!(
                "amf.ngap.security.gnbs: {:?} is no DNS name",
                gnb.name
            ));
        }
    }
    Ok(list.iter().map(|g| (g.name.clone(), g.gnb_id)).collect())
}

impl N2Security {
    /// What to log at the start.
    pub(crate) fn warnings(&self, ngap_addr: &SocketAddr) -> Vec<String> {
        let mut warnings = vec![];
        if self.unused {
            warnings.push(
                "amf.ngap.security has settings for DTLS, but its mode is off: they do nothing"
                    .to_string(),
            );
        }
        let Some(dtls) = &self.dtls else {
            let is_local = ngap_addr.ip().to_canonical().is_loopback();
            if !self.external_protection && !is_local {
                warnings.push(format!(
                    "N2 on {ngap_addr} is not protected by the AMF: NGAP with the K_gNB and the \
                     UE identities goes over plain SCTP, and any host that reaches the port can \
                     act as a gNB. TS 33.501 §9.2 asks for confidentiality, integrity and replay \
                     protection. Use DTLS (amf.ngap.security.mode: required), or IPsec and then \
                     set amf.ngap.security.external_protection: true"
                ));
            }
            return warnings;
        };
        if !dtls.required {
            warnings.push(
                "amf.ngap.security.mode: allowed does not protect N2: a gNB without DTLS is \
                 served, and whoever is on the path can make one with DTLS look like that. Use it \
                 for a change-over only, then set required"
                    .to_string(),
            );
        }
        if dtls.gnbs.is_none() {
            warnings.push(
                "amf.ngap.security.gnbs is not set: every certificate of the CA may be any gNB, \
                 so one gNB can take the place of another"
                    .to_string(),
            );
        }
        if readable_by_others(&dtls.private_key) {
            warnings.push(format!(
                "{}: every user of this host can read the private key of N2",
                dtls.private_key.display()
            ));
        }
        warnings
    }
}

#[cfg(unix)]
fn readable_by_others(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|file| file.permissions().mode() & 0o004 != 0)
}

#[cfg(not(unix))]
fn readable_by_others(_: &std::path::Path) -> bool {
    false
}

impl N2Dtls {
    /// Whether the peer of an association may be the gNB `gnb_id` in NG Setup, and if not, why.
    /// `names` are those of its certificate, `None` without DTLS; `gnb_id` is `None` for another
    /// RAN node.
    ///
    /// A valid certificate alone does not say which gNB it is for (TS 33.310 §6.1.3a). A gNB
    /// that is listed has to use DTLS also where that is only allowed.
    pub(crate) fn check_gnb(
        &self,
        names: Option<&[String]>,
        gnb_id: Option<u32>,
    ) -> Result<(), String> {
        let Some(names) = names else {
            if self.required {
                return Err("its association has no DTLS".to_string());
            }
            let gnbs = self.gnbs.iter().flatten();
            return match gnb_id {
                Some(id) if gnbs.clone().any(|(_, listed)| *listed == id) => Err(format!(
                    "gNB ID {id} is in amf.ngap.security.gnbs, and the association has no DTLS"
                )),
                _ => Ok(()),
            };
        };
        let Some(gnbs) = &self.gnbs else {
            return Ok(());
        };
        let may_be = |id| {
            gnbs.iter().any(|(name, listed)| {
                *listed == id && names.iter().any(|n| n.eq_ignore_ascii_case(name))
            })
        };
        match gnb_id {
            Some(id) if may_be(id) => Ok(()),
            Some(id) => Err(format!(
                "amf.ngap.security.gnbs has no entry for gNB ID {id} with a name of its \
                 certificate {names:?}"
            )),
            None => Err("amf.ngap.security.gnbs lists gNBs only, this is an ng-eNB".to_string()),
        }
    }
}

#[cfg(any(test, feature = "kernel-sctp"))]
impl N2Dtls {
    /// Reads the files.
    pub(crate) fn server_config(&self) -> anyhow::Result<nextgcore_sctp::dtls::ServerConfig> {
        use anyhow::Context;
        let read = |path: &PathBuf, key: &str| {
            std::fs::read(path)
                .with_context(|| format!("amf.ngap.security.{key}: {}", path.display()))
        };
        let certificate = read(&self.certificate, "certificate")?;
        let private_key = zeroize::Zeroizing::new(read(&self.private_key, "private_key")?);
        let ca = read(&self.ca, "ca")?;
        let now = std::time::SystemTime::now();
        nextgcore_sctp::dtls::Credentials::from_pem(&certificate, &private_key, &ca, now)
            .and_then(|credentials| credentials.server())
            .context("amf.ngap.security")
    }
}

#[cfg(feature = "kernel-sctp")]
impl N2Dtls {
    pub(crate) fn server(&self) -> anyhow::Result<nextgcore_sctp::ServerDtls> {
        let limit =
            nextgcore_sctp::dtls::HandshakeLimit::new(MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS);
        Ok(nextgcore_sctp::ServerDtls {
            config: self.server_config()?,
            limit,
            required: self.required,
        })
    }
}

#[cfg(test)]
#[path = "n2_security_tests.rs"]
pub(crate) mod tests;
