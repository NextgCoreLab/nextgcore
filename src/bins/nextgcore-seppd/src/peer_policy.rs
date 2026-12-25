//! Which PLMN IDs each peer SEPP may represent.
//!
//! TS 33.501 §5.9.3.2: the receiving SEPP verifies whether the sending SEPP is
//! authorized to use the PLMN ID in an N32 message. §13.1.2: a PLMN ID belongs
//! to at most one trust anchor. The list comes from configuration
//! (`--peer-plmn`), never from what the peer says about itself; what the peer
//! says in N32-c is compared with it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nextgcore_core::plmn::{check_digits, PlmnPart};
use nextgcore_sbi::tls::ClientTrustAnchor;

use crate::context::{
    normalized_sepp_fqdn, PlmnId, SecurityCapability, SecurityCapabilityConfig, MAX_NUM_OF_PLMN,
};
use crate::intermediary::{ByPeer, Intermediaries};
use crate::n32c_handler::IeType;

/// The configured peer SEPPs with the PLMN IDs each one may represent.
#[derive(Debug, Clone, Default)]
pub struct PeerPolicy {
    /// By [`normalized_sepp_fqdn`].
    peers: BTreeMap<String, Vec<PlmnId>>,
    /// This SEPP's own PLMN IDs, which no peer may claim.
    serving: Vec<PlmnId>,
    /// The CA bundle of each peer that has its own (`--peer-ca`).
    cas: BTreeMap<String, String>,
    /// Every configured peer, by `--peer-plmn` or `--peer-sepp`.
    known: BTreeSet<String>,
    /// The security mechanism of each peer that has one (`--peer-security`).
    security: BTreeMap<String, SecurityCapability>,
    /// The types that the protection policy of a peer must list, next to the
    /// mandatory ones (`--peer-encryption`).
    encryption: BTreeMap<String, Vec<IeType>>,
    /// The intermediaries on the way to a peer (`--peer-intermediary`).
    intermediaries: ByPeer,
}

/// Why a peer SEPP's claim is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRefusal {
    /// The SEPP has no `--peer-plmn`, under the `production` SBI profile.
    NotConfigured,
    /// It claims this PLMN ID, which it may not represent.
    PlmnNotAllowed(PlmnId),
}

impl std::fmt::Display for PeerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConfigured => write!(f, "this SEPP is not configured as a peer"),
            Self::PlmnNotAllowed(p) => {
                write!(f, "the peer SEPP may not represent PLMN {}", plmn_text(p))
            }
        }
    }
}

/// `mcc-mnc`, with the leading zeros and the length of the MNC.
pub fn plmn_text(p: &PlmnId) -> String {
    format!(
        "{:03}-{:0width$}",
        p.mcc,
        p.mnc,
        width = usize::from(p.mnc_len)
    )
}

/// A PLMN ID from its digit strings: 3 digits, and 2 or 3 (TS 23.003 §2.2).
/// `field` names the value in the error.
pub fn plmn_from_digits(field: &str, mcc: &str, mnc: &str) -> Result<PlmnId, String> {
    check_digits(&format!("{field} mcc"), PlmnPart::Mcc, mcc)?;
    check_digits(&format!("{field} mnc"), PlmnPart::Mnc, mnc)?;
    // Both are 2-3 ASCII digits, so they parse.
    let number = |d: &str| d.parse::<u16>().map_err(|e| format!("{field} {d:?}: {e}"));
    Ok(PlmnId::new(number(mcc)?, number(mnc)?, mnc.len() as u8))
}

/// The same PLMN for routing. A target FQDN pads a 2-digit MNC to three
/// (TS 23.003 §28.2), so 999-70 and 999-070 cannot be told apart there.
pub fn same_route(a: &PlmnId, b: &PlmnId) -> bool {
    a.mcc == b.mcc && a.mnc == b.mnc
}

impl PeerPolicy {
    /// The policy for the `--peer-plmn` entries. An error when two peers have
    /// one PLMN ID, or a peer has one of this SEPP's own.
    pub fn new(entries: &[(String, PlmnId)], serving: &[PlmnId]) -> Result<Self, String> {
        let mut peers: BTreeMap<String, Vec<PlmnId>> = BTreeMap::new();
        for (fqdn, plmn) in entries {
            let fqdn = normalized_sepp_fqdn(fqdn);
            if serving.iter().any(|s| same_route(s, plmn)) {
                return Err(format!(
                    "--peer-plmn gives peer SEPP [{fqdn}] PLMN {}, which is a --serving-plmn \
                     of this SEPP",
                    plmn_text(plmn)
                ));
            }
            if let Some((other, _)) = peers
                .iter()
                .find(|(name, held)| **name != fqdn && held.iter().any(|h| same_route(h, plmn)))
            {
                return Err(format!(
                    "--peer-plmn gives PLMN {} to both [{other}] and [{fqdn}]; a PLMN ID belongs \
                     to at most one peer SEPP (TS 33.501 §13.1.2)",
                    plmn_text(plmn)
                ));
            }
            let held = peers.entry(fqdn.clone()).or_default();
            if held.contains(plmn) {
                continue;
            }
            if held.len() >= MAX_NUM_OF_PLMN {
                return Err(format!(
                    "--peer-plmn gives peer SEPP [{fqdn}] more than {MAX_NUM_OF_PLMN} PLMN IDs"
                ));
            }
            held.push(plmn.clone());
        }
        Ok(Self {
            known: peers.keys().cloned().collect(),
            peers,
            serving: serving.to_vec(),
            cas: BTreeMap::new(),
            security: BTreeMap::new(),
            encryption: BTreeMap::new(),
            intermediaries: ByPeer::new(),
        })
    }

    /// Add the dialled peers (`--peer-sepp`) and the `--peer-ca` entries, as
    /// (FQDN, path). An error when a peer has two CA bundles, or an entry names
    /// no configured peer: that peer would silently stay with the common CA.
    pub fn with_cas(
        mut self,
        dialled: &[&str],
        entries: &[(String, String)],
    ) -> Result<Self, String> {
        self.known
            .extend(dialled.iter().map(|fqdn| normalized_sepp_fqdn(fqdn)));
        for (fqdn, path) in entries {
            let fqdn = normalized_sepp_fqdn(fqdn);
            if !self.known.contains(&fqdn) {
                return Err(format!(
                    "--peer-ca names [{fqdn}], which has no --peer-plmn and no --peer-sepp"
                ));
            }
            if self.cas.insert(fqdn.clone(), path.clone()).is_some() {
                return Err(format!(
                    "--peer-ca is given twice for [{fqdn}]; put its CAs into one file"
                ));
            }
        }
        Ok(self)
    }

    /// Add the `--peer-security` entries; the peers are known by now
    /// ([`Self::with_cas`]). An error when an entry names no configured peer, when
    /// a peer has two, or when this SEPP does not have the mechanism (`own`).
    pub fn with_security(
        mut self,
        entries: &[(String, SecurityCapability)],
        own: &SecurityCapabilityConfig,
    ) -> Result<Self, String> {
        for (fqdn, security) in entries {
            let fqdn = normalized_sepp_fqdn(fqdn);
            if !self.known.contains(&fqdn) {
                return Err(format!(
                    "--peer-security names [{fqdn}], which has no --peer-plmn and no --peer-sepp"
                ));
            }
            if *security == SecurityCapability::Prins && !own.prins {
                return Err(format!(
                    "--peer-security {fqdn}=prins needs --prins, which is not given"
                ));
            }
            if self.security.insert(fqdn.clone(), *security).is_some() {
                return Err(format!("--peer-security is given twice for [{fqdn}]"));
            }
        }
        Ok(self)
    }

    /// The security mechanisms this SEPP announces to peer SEPP `fqdn` and
    /// accepts from it: the configured one only (TS 33.501 §13.5, the local
    /// policy), else all that it has (`own`).
    pub fn security_with(
        &self,
        fqdn: &str,
        own: &SecurityCapabilityConfig,
    ) -> SecurityCapabilityConfig {
        match self.security.get(&normalized_sepp_fqdn(fqdn)) {
            Some(only) => SecurityCapabilityConfig {
                tls: own.tls && *only == SecurityCapability::Tls,
                prins: own.prins && *only == SecurityCapability::Prins,
            },
            None => own.clone(),
        }
    }

    /// Add the `--peer-encryption` entries, after [`Self::with_security`]. An error
    /// when an entry names no configured peer, when a peer has two, or when PRINS
    /// is not possible with it: the entry would have no effect.
    pub fn with_encryption(
        mut self,
        entries: &[(String, Vec<IeType>)],
        own: &SecurityCapabilityConfig,
    ) -> Result<Self, String> {
        for (fqdn, types) in entries {
            let fqdn = normalized_sepp_fqdn(fqdn);
            if !self.known.contains(&fqdn) {
                return Err(format!(
                    "--peer-encryption names [{fqdn}], which has no --peer-plmn and no --peer-sepp"
                ));
            }
            if !self.security_with(&fqdn, own).prins {
                return Err(format!(
                    "--peer-encryption of [{fqdn}] is for PRINS, which needs --prins and no \
                     --peer-security {fqdn}=tls"
                ));
            }
            if self
                .encryption
                .insert(fqdn.clone(), types.clone())
                .is_some()
            {
                return Err(format!(
                    "--peer-encryption is given twice for [{fqdn}]; put its types into one entry"
                ));
            }
        }
        Ok(self)
    }

    /// The types that the protection policy of peer SEPP `fqdn` must list, next to
    /// the mandatory ones.
    pub fn encryption_of(&self, fqdn: &str) -> &[IeType] {
        self.encryption
            .get(&normalized_sepp_fqdn(fqdn))
            .map_or(&[], Vec::as_slice)
    }

    /// Add the `--peer-intermediary` entries, as (FQDN, content of the file), after
    /// [`Self::with_security`]. An error when an entry names no configured peer, when a
    /// peer has two, when PRINS is not possible with it, or when the file is not right.
    pub fn with_intermediaries(
        mut self,
        entries: &[(String, String)],
        own: &SecurityCapabilityConfig,
    ) -> Result<Self, String> {
        for (fqdn, text) in entries {
            let fqdn = normalized_sepp_fqdn(fqdn);
            if !self.known.contains(&fqdn) {
                return Err(format!(
                    "--peer-intermediary names [{fqdn}], which has no --peer-plmn and no \
                     --peer-sepp"
                ));
            }
            if !self.security_with(&fqdn, own).prins {
                return Err(format!(
                    "--peer-intermediary of [{fqdn}] is for PRINS, which needs --prins and no \
                     --peer-security {fqdn}=tls"
                ));
            }
            let settings = Intermediaries::parse(&fqdn, text)
                .map_err(|e| format!("--peer-intermediary of [{fqdn}]: {e}"))?;
            if self
                .intermediaries
                .insert(fqdn.clone(), Arc::new(settings))
                .is_some()
            {
                return Err(format!("--peer-intermediary is given twice for [{fqdn}]"));
            }
        }
        Ok(self)
    }

    /// What is configured about the intermediaries on the way to peer SEPP `fqdn`.
    pub fn intermediaries_of(&self, fqdn: &str) -> Option<Arc<Intermediaries>> {
        self.intermediaries
            .get(&normalized_sepp_fqdn(fqdn))
            .cloned()
    }

    /// Whether an entry names the peer SEPP with this normalized FQDN.
    pub fn knows(&self, fqdn: &str) -> bool {
        self.known.contains(fqdn)
    }

    /// The CA bundle of peer SEPP `fqdn`, if it has its own.
    pub fn ca_of(&self, fqdn: &str) -> Option<&str> {
        self.cas
            .get(&normalized_sepp_fqdn(fqdn))
            .map(String::as_str)
    }

    /// The roots for the client certificate of each configured peer (TS 33.501
    /// §13.1.2). Empty when no peer has its own CA.
    pub fn trust_anchors(&self) -> Vec<ClientTrustAnchor> {
        if self.cas.is_empty() {
            return Vec::new();
        }
        self.known
            .iter()
            .map(|fqdn| ClientTrustAnchor {
                names: vec![fqdn.clone()],
                ca_path: self.cas.get(fqdn).cloned(),
            })
            .collect()
    }

    /// The start-up warning when there are several peers and some have no CA of
    /// their own.
    pub fn common_ca_warning(&self) -> Option<String> {
        let common: Vec<&str> = self
            .known
            .iter()
            .filter(|fqdn| !self.cas.contains_key(*fqdn))
            .map(String::as_str)
            .collect();
        if self.known.len() < 2 || common.is_empty() {
            return None;
        }
        Some(format!(
            "there are several peer SEPPs, and these are verified against the common CA bundle: \
             {}. Give each one its own CA with --peer-ca <fqdn>=<path> (TS 33.501 §13.1.2)",
            common.join(", ")
        ))
    }

    /// Whether no peer is configured.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Whether SEPP `fqdn` has a configured PLMN list.
    pub fn is_configured(&self, fqdn: &str) -> bool {
        self.peers.contains_key(&normalized_sepp_fqdn(fqdn))
    }

    /// The PLMN IDs to bind to peer SEPP `fqdn` when it claims `claimed`.
    ///
    /// Every claimed PLMN ID must be configured for the peer. The claim is
    /// optional in N32-c (TS 29.573 §6.1.5.2.2 `plmnIdList`); without one the
    /// configured list is bound. A SEPP with no configuration is refused under
    /// `production`; under `dev` its claim is taken, except for a PLMN ID that
    /// belongs to a configured peer or to this SEPP.
    pub fn authorize(
        &self,
        fqdn: &str,
        claimed: &[PlmnId],
        production: bool,
    ) -> Result<Vec<PlmnId>, PeerRefusal> {
        match self.peers.get(&normalized_sepp_fqdn(fqdn)) {
            Some(allowed) if claimed.is_empty() => Ok(allowed.clone()),
            Some(allowed) => match claimed.iter().find(|p| !allowed.contains(p)) {
                Some(p) => Err(PeerRefusal::PlmnNotAllowed(p.clone())),
                None => Ok(claimed.to_vec()),
            },
            None if production => Err(PeerRefusal::NotConfigured),
            None => {
                let taken = |p: &&PlmnId| {
                    self.serving
                        .iter()
                        .chain(self.peers.values().flatten())
                        .any(|held| same_route(held, p))
                };
                match claimed.iter().find(taken) {
                    Some(p) => Err(PeerRefusal::PlmnNotAllowed(p.clone())),
                    None => Ok(claimed.to_vec()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plmn(mcc: &str, mnc: &str) -> PlmnId {
        plmn_from_digits("test", mcc, mnc).unwrap()
    }

    fn policy() -> PeerPolicy {
        PeerPolicy::new(
            &[
                ("sepp.a.example".to_string(), plmn("001", "01")),
                ("SEPP.A.example.".to_string(), plmn("001", "02")),
                ("sepp.b.example".to_string(), plmn("002", "02")),
            ],
            &[plmn("999", "70")],
        )
        .unwrap()
    }

    #[test]
    fn a_plmn_belongs_to_one_peer_and_never_to_this_sepp() {
        // 999-70 and 999-070 give one target domain, so they count as one.
        for (mcc, mnc, wanted) in [
            ("001", "01", "to both [sepp.a.example] and [sepp.c.example]"),
            ("001", "001", "to both"),
            ("999", "070", "--serving-plmn"),
        ] {
            let err = PeerPolicy::new(
                &[
                    ("sepp.a.example".to_string(), plmn("001", "01")),
                    ("sepp.c.example".to_string(), plmn(mcc, mnc)),
                ],
                &[plmn("999", "70")],
            )
            .expect_err(mnc);
            assert!(err.contains(wanted), "{mcc}-{mnc}: {err}");
        }
        // The same entry twice is one entry.
        let twice = [
            ("sepp.a.example".to_string(), plmn("001", "01")),
            ("sepp.a.example".to_string(), plmn("001", "01")),
        ];
        assert!(PeerPolicy::new(&twice, &[]).is_ok());
    }

    #[test]
    fn a_peer_has_one_ca_and_several_peers_need_one_each() {
        let ca = |fqdn: &str, path: &str| (fqdn.to_string(), path.to_string());
        let none = policy().with_cas(&[], &[]).unwrap();
        assert!(none.trust_anchors().is_empty());
        let warning = none.common_ca_warning().unwrap();
        assert!(
            warning.contains(": sepp.a.example, sepp.b.example. Give"),
            "{warning}"
        );

        let one = policy()
            .with_cas(&["Sepp.C.example."], &[ca("SEPP.A.example", "a.crt")])
            .unwrap();
        assert_eq!(one.ca_of("sepp.a.example."), Some("a.crt"));
        assert_eq!(one.ca_of("sepp.b.example"), None);
        let anchors: Vec<_> = one
            .trust_anchors()
            .into_iter()
            .map(|a| (a.names.join(","), a.ca_path))
            .collect();
        assert_eq!(
            anchors,
            [
                ("sepp.a.example".to_string(), Some("a.crt".to_string())),
                ("sepp.b.example".to_string(), None),
                ("sepp.c.example".to_string(), None),
            ]
        );
        assert!(one
            .common_ca_warning()
            .unwrap()
            .contains(": sepp.b.example, sepp.c.example. Give"));

        let all = [ca("sepp.a.example", "a.crt"), ca("sepp.b.example", "b.crt")];
        let all = policy().with_cas(&[], &all).unwrap();
        assert_eq!(all.common_ca_warning(), None);
        let single = PeerPolicy::new(&[("sepp.a.example".to_string(), plmn("001", "01"))], &[]);
        assert_eq!(single.unwrap().common_ca_warning(), None, "one peer");

        for (entries, wanted) in [
            (vec![ca("sepp.x.example", "x.crt")], "[sepp.x.example]"),
            (
                vec![ca("sepp.a.example", "a.crt"), ca("sepp.a.example", "b.crt")],
                "twice",
            ),
        ] {
            let err = policy().with_cas(&[], &entries).unwrap_err();
            assert!(err.contains(wanted), "{err}");
        }
    }

    #[test]
    fn a_configured_peer_may_claim_only_its_own_plmns_in_every_profile() {
        let p = policy();
        for production in [true, false] {
            assert_eq!(
                p.authorize("Sepp.A.example", &[plmn("001", "02")], production),
                Ok(vec![plmn("001", "02")])
            );
            assert_eq!(
                p.authorize("sepp.a.example", &[], production),
                Ok(vec![plmn("001", "01"), plmn("001", "02")]),
                "no claim: the configured list"
            );
            for other in [plmn("002", "02"), plmn("003", "03"), plmn("001", "001")] {
                assert_eq!(
                    p.authorize(
                        "sepp.a.example",
                        &[plmn("001", "01"), other.clone()],
                        production
                    ),
                    Err(PeerRefusal::PlmnNotAllowed(other))
                );
            }
        }
    }

    #[test]
    fn an_unconfigured_peer_is_refused_in_production_and_limited_in_dev() {
        let p = policy();
        let free = [plmn("003", "03")];
        assert_eq!(
            p.authorize("sepp.x.example", &free, true),
            Err(PeerRefusal::NotConfigured)
        );
        assert_eq!(
            p.authorize("sepp.x.example", &free, false),
            Ok(free.to_vec())
        );
        for held in [plmn("002", "02"), plmn("999", "70")] {
            assert_eq!(
                p.authorize("sepp.x.example", std::slice::from_ref(&held), false),
                Err(PeerRefusal::PlmnNotAllowed(held))
            );
        }
    }
}
