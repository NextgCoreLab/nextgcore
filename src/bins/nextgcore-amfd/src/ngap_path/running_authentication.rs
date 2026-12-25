//! The authentication of a UE that runs at an AUSF, and who the UE is when it succeeds
//! (TS 33.501 §6.1.3, TS 29.509 §5.2.2.2). It is the same for 5G-AKA and EAP-AKA'.
//!
//! A UE record belongs to one subscriber. An authentication on it that confirms another one
//! is of no use: the record, its keys and its sessions stay with the subscriber they are of.

use super::*;

/// What was sent to start an authentication, and where it runs.
#[derive(Clone)]
pub(super) struct RunningAuthentication {
    /// The `supiOrSuci` of the Authenticate request.
    pub(super) asked: String,
    /// Whose record it was when the request was sent ([`UeNasContext::subscriber`]).
    pub(super) subscriber: Option<String>,
    /// The AUSF that answered. Only it knows the `authCtxId`.
    pub(super) ausf: (String, u16),
    pub(super) auth_ctx_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NotAuthenticated {
    /// The record is one subscriber's, and the authentication is not of that one.
    AnotherSubscriber,
    /// Nothing says who the UE is.
    NoSupi,
}

impl RunningAuthentication {
    /// The SUPI of the UE after a successful authentication. `named` is the one in the
    /// answer of the AUSF, which "shall contain the SUPI of the UE" if the AMF had provided
    /// a SUCI (TS 29.509 Tables 6.1.6.2.7-1 and 6.1.6.2.8-1). So it can be missing when the
    /// AMF asked by SUPI, and that SUPI is then the one confirmed.
    fn confirmed_supi(&self, named: Option<&str>) -> Option<String> {
        if let Some(supi) = named {
            return Some(supi.to_string());
        }
        let by_supi = !self.asked.is_empty() && !self.asked.starts_with("suci-");
        by_supi.then(|| self.asked.clone())
    }
}

impl UeNasContext {
    /// The SUPI of this UE, whose authentication succeeded with `named` in the answer of the
    /// AUSF. It is compared with the subscriber the record was held for when the
    /// authentication started, who must also be the one it is held for now.
    pub(super) fn authenticated_supi(
        &self,
        named: Option<&str>,
    ) -> std::result::Result<String, NotAuthenticated> {
        let running = self
            .procedure
            .authentication
            .as_ref()
            .ok_or(NotAuthenticated::AnotherSubscriber)?;
        let confirmed = running.confirmed_supi(named);
        if running.subscriber.as_deref() != self.subscriber() {
            return Err(NotAuthenticated::AnotherSubscriber);
        }
        match (self.subscriber(), confirmed) {
            (None, Some(supi)) => Ok(supi),
            (Some(subscriber), Some(supi)) if subscriber == supi => Ok(supi),
            (Some(_), _) => Err(NotAuthenticated::AnotherSubscriber),
            // A null-scheme SUCI has the MSIN in clear. Any other one has no SUPI to read,
            // and K_AMF under an invented one would be the wrong subscriber's.
            (None, None) => {
                let supi = supi_from_suci(&running.asked).ok_or(NotAuthenticated::NoSupi)?;
                log::warn!(
                    "UE {}: the AUSF confirmed the authentication without the SUPI it is to \
                     give (TS 29.509); taken from the null-scheme SUCI",
                    self.amf_ue.id
                );
                Ok(supi)
            }
        }
    }
}
