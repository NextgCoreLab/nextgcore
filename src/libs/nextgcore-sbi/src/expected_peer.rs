//! A request that only one NF instance may read: the server has to prove by its certificate
//! that it is that instance.
//!
//! The usual checks of a server certificate, its chain and its host name, say that the peer is
//! an NF of the operator at that address. They do not say which one. With
//! [`SbiClient::with_expected_peer`] the certificate also has to name the NF instance and its
//! type (TS 33.310 §6.1.3c.3), as the certificate of a consumer does for the producer.

use crate::client::SbiClient;
use crate::error::{SbiError, SbiResult};
use crate::owner_binding::{certificate_nf_type_refusal, same_nf_instance_id};
use crate::types::{NfType, UriScheme};

/// The NF instance that a client talks to.
#[derive(Debug, Clone)]
pub(crate) struct ExpectedPeer {
    nf_instance_id: String,
    nf_type: NfType,
}

impl ExpectedPeer {
    /// Whether `certificate`, the one that the server of a connection proved to have, is that
    /// of the instance. `None`: a connection without TLS.
    pub(crate) fn check(&self, certificate: Option<&[u8]>) -> SbiResult<()> {
        let certificate =
            certificate.ok_or_else(|| self.refused("the connection is without TLS"))?;
        let ids = crate::peer_cert::nf_instance_ids_from_der(certificate);
        let is_it = |id: &String| same_nf_instance_id(id, &self.nf_instance_id);
        if ids.is_empty() || !ids.iter().all(is_it) {
            return Err(self.refused(format!("the certificate names {ids:?}")));
        }
        let types = crate::peer_cert::nf_types_from_der(certificate);
        certificate_nf_type_refusal(&types, self.nf_type.to_str())
            .map_err(|_| self.refused(format!("the certificate names the NF types {types:?}")))
    }

    fn refused(&self, why: impl std::fmt::Display) -> SbiError {
        let (nf_type, id) = (self.nf_type.to_str(), &self.nf_instance_id);
        SbiError::UnexpectedPeer(format!("the {nf_type} {id} is expected, but {why}"))
    }
}

impl SbiClient {
    /// Send a request only to the NF instance `nf_instance_id` of type `nf_type`. The
    /// certificate of the server has to name both, beside the usual checks. It is looked at on
    /// each connection that a request is about to use, whoever opened that connection.
    ///
    /// Everything else is [`SbiError::UnexpectedPeer`], and nothing of the request was sent:
    /// another certificate, `http`, a certificate that is not verified, and a way through an
    /// SCP, which would read the request.
    pub fn with_expected_peer(
        mut self,
        nf_instance_id: impl Into<String>,
        nf_type: NfType,
    ) -> Self {
        self.expected_peer = Some(std::sync::Arc::new(ExpectedPeer {
            nf_instance_id: nf_instance_id.into(),
            nf_type,
        }));
        self
    }

    /// Whether the way that this client is set up for can lead to the expected peer.
    pub(crate) fn check_way_to_expected_peer(&self) -> SbiResult<()> {
        let Some(expected) = &self.expected_peer else {
            return Ok(());
        };
        let config = self.config();
        if config.scps.is_some() || self.is_delegated() {
            return Err(expected.refused("the request would go through an SCP"));
        }
        if config.scheme != UriScheme::Https {
            return Err(expected.refused("the connection would be without TLS"));
        }
        if config.insecure_skip_verify {
            return Err(expected.refused("the certificate would not be verified"));
        }
        Ok(())
    }
}
