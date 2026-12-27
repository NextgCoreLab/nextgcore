//! Where the SCP connects to for a request (TS 29.500 §6.10.2.3): the producer, a
//! further SCP on the way to it, or the SEPP for a producer in another PLMN.

use serde::Deserialize;

use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::types::UriScheme;

use crate::proxy::ApiRoot;

/// A PLMN ID as numbers. A domain name has the MNC with three digits always
/// (TS 23.003 §28.2), so 01 and 001 cannot be told apart there. They are not both in
/// use under one MCC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plmn {
    mcc: u16,
    mnc: u16,
}

impl Plmn {
    /// The PLMN of an MCC of three digits and an MNC of two or three.
    fn from_digits(mcc: &str, mnc: &str) -> Option<Self> {
        let number = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| text.parse().ok())
                .flatten()
        };
        if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
            return None;
        }
        Some(Self {
            mcc: number(mcc)?,
            mnc: number(mnc)?,
        })
    }

    /// `mcc:mnc`, the form of the command line.
    pub fn parse(text: &str) -> Result<Self, String> {
        text.trim()
            .split_once(':')
            .and_then(|(mcc, mnc)| Self::from_digits(mcc, mnc))
            .ok_or_else(|| {
                format!(
                    "PLMN ID {text:?}: want <mcc>:<mnc>, with 3 digits and 2 or 3 digits \
                     (TS 23.003 §2.2)"
                )
            })
    }

    /// The PLMN of a `3gpp-Sbi-Originating-Network-Id` (TS 29.500 §5.2.3.2.15),
    /// `<MCC>-<MNC>[-<NID>][; src: …]`, also as a `PlmnId`. `None` for an SNPN and for a
    /// list of values.
    pub fn of_network_id(value: &str) -> Option<(Self, serde_json::Value)> {
        if value.contains(',') {
            return None;
        }
        let (mcc, mnc) = value.split(';').next()?.trim().split_once('-')?;
        let id = serde_json::json!({"mcc": mcc, "mnc": mnc});
        Some((Self::from_digits(mcc, mnc)?, id))
    }

    /// The PLMN that a host name is in: `….mnc<MNC>.mcc<MCC>.3gppnetwork.org`
    /// (TS 23.003 §28.2). `None` for an IP address and for any other name.
    pub fn of_host(host: &str) -> Option<Self> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let (host, mcc) = host.strip_suffix(".3gppnetwork.org")?.rsplit_once('.')?;
        let mnc = host.rsplit_once('.').map_or(host, |(_, label)| label);
        Self::from_digits(mcc.strip_prefix("mcc")?, mnc.strip_prefix("mnc")?)
    }

    /// The PLMNs of a JSON array of `PlmnId` (TS 29.571 §5.4.4.3).
    pub fn list_of(value: &serde_json::Value) -> Vec<Self> {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|plmn| {
                Self::from_digits(plmn.get("mcc")?.as_str()?, plmn.get("mnc")?.as_str()?)
            })
            .collect()
    }
}

impl std::fmt::Display for Plmn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mnc{:03}.mcc{:03}", self.mnc, self.mcc)
    }
}

/// `scp.next_hop_scps[]`: a further SCP and the targets that are reached through it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NextHopScpYaml {
    /// The apiRoot of the SCP.
    pub uri: String,
    /// The targets: a host with one of these names or below one. Without it, every
    /// target that no other entry has.
    pub domains: Option<Vec<String>>,
    /// Leave discovery and selection to that SCP. Only without `domains`.
    #[serde(default)]
    pub delegate_discovery: bool,
}

/// A further SCP, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NextScp {
    api_root: ApiRoot,
    /// In lower case. Empty: every target.
    domains: Vec<String>,
    delegate_discovery: bool,
}

/// What the SCP knows about the way to a target. The default knows nothing, so that
/// every target is connected to directly.
#[derive(Debug, Clone, Default)]
pub struct NextHops {
    own_plmns: Vec<Plmn>,
    sepp: Option<ApiRoot>,
    scps: Vec<NextScp>,
}

/// The next hop for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHop {
    /// The producer itself.
    Producer,
    /// The SEPP of this PLMN.
    Sepp(ApiRoot),
    /// Another SCP. With `selects`, it does discovery and selection.
    Scp { api_root: ApiRoot, selects: bool },
}

impl NextHop {
    /// The SCP or SEPP to connect to, unless it is the producer.
    pub fn relay(&self) -> Option<&ApiRoot> {
        match self {
            Self::Producer => None,
            Self::Sepp(api_root) | Self::Scp { api_root, .. } => Some(api_root),
        }
    }

    /// Whether the SCP there may choose the producer.
    pub fn selects(&self) -> bool {
        matches!(self, Self::Scp { selects: true, .. })
    }
}

/// The target is in another PLMN and no SEPP is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSepp;

/// Whether `host` is `domain` or a name below it.
pub(crate) fn is_in_domain(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

pub(crate) fn plain_host(host: &str) -> String {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Whether two apiRoots are of the same host and port.
pub(crate) fn same_authority(a: &ApiRoot, b: &ApiRoot) -> bool {
    a.port == b.port && plain_host(&a.host) == plain_host(&b.host)
}

impl NextHops {
    /// Check the settings. `own_fqdn` gives the PLMN when `plmns` is empty and it is a
    /// name of TS 23.003 §28.
    pub fn new(
        profile: SbiProfile,
        plmns: Vec<Plmn>,
        own_fqdn: &str,
        sepp: Option<&str>,
        scps: &[NextHopScpYaml],
    ) -> Result<Self, String> {
        let hop = |what: &str, uri: &str| {
            let root = ApiRoot::parse(uri).map_err(|e| format!("{what}: {e}"))?;
            if profile.is_production() && root.scheme == UriScheme::Http {
                return Err(format!(
                    "{what}: {uri} is not https, which the production SBI profile requires"
                ));
            }
            Ok(root)
        };
        let own_plmns = if plmns.is_empty() {
            Plmn::of_host(own_fqdn).into_iter().collect()
        } else {
            plmns
        };
        let sepp = sepp.map(|uri| hop("the SEPP", uri)).transpose()?;
        if sepp.is_some() && own_plmns.is_empty() {
            return Err(
                "a SEPP is set, but not the PLMN of this SCP: give scp.plmn_ids, --plmn-id or \
                 SCP_PLMN_IDS"
                    .to_string(),
            );
        }
        let mut checked: Vec<NextScp> = Vec::new();
        for scp in scps {
            let api_root = hop("a next hop SCP", &scp.uri)?;
            let domains: Vec<String> = scp
                .domains
                .iter()
                .flatten()
                .map(|domain| plain_host(domain.trim().trim_start_matches('.')))
                .collect();
            if scp.domains.is_some() && (domains.is_empty() || domains.contains(&String::new())) {
                return Err(format!("next hop SCP {}: empty domains", scp.uri));
            }
            if scp.delegate_discovery && !domains.is_empty() {
                return Err(format!(
                    "next hop SCP {}: delegate_discovery is for an entry without domains, as \
                     the target is not known before the selection",
                    scp.uri
                ));
            }
            if domains.is_empty() && checked.iter().any(|other| other.domains.is_empty()) {
                return Err("two next hop SCPs without domains: only one can have the \
                            targets that no other entry has"
                    .to_string());
            }
            checked.push(NextScp {
                api_root,
                domains,
                delegate_discovery: scp.delegate_discovery,
            });
        }
        Ok(Self {
            own_plmns,
            sepp,
            scps: checked,
        })
    }

    /// Whether this SCP can tell a target in another PLMN from one in its own.
    pub fn knows_own_plmn(&self) -> bool {
        !self.own_plmns.is_empty()
    }

    /// Whether this is a PLMN of this SCP.
    pub fn is_own(&self, plmn: Plmn) -> bool {
        self.own_plmns.contains(&plmn)
    }

    /// Whether a target is in another PLMN. Its name decides, if that has a PLMN in it.
    /// Else the PLMNs that the producer is in, or that were asked for, do.
    pub fn is_foreign(&self, host: &str, plmns: &[Plmn]) -> bool {
        if self.own_plmns.is_empty() {
            return false;
        }
        match Plmn::of_host(host) {
            Some(plmn) => !self.own_plmns.contains(&plmn),
            None => !plmns.is_empty() && !plmns.iter().any(|p| self.own_plmns.contains(p)),
        }
    }

    /// The next hop to `target`, a producer in one of `plmns`.
    pub fn to(&self, target: &ApiRoot, plmns: &[Plmn]) -> Result<NextHop, NoSepp> {
        let host = plain_host(&target.host);
        // The SEPP itself, or a telescopic FQDN, which is a name below that of the SEPP
        // (TS 29.500 §6.1.4.3.2).
        let is_the_sepp = self.sepp.as_ref().is_some_and(|sepp| {
            let sepp_host = plain_host(&sepp.host);
            same_authority(sepp, target) || (host != sepp_host && is_in_domain(&host, &sepp_host))
        });
        let foreign = !is_the_sepp && self.is_foreign(&host, plmns);
        if let (true, Some(sepp)) = (foreign, &self.sepp) {
            return Ok(NextHop::Sepp(sepp.clone()));
        }
        let through = self
            .scps
            .iter()
            .filter_map(|scp| {
                let longest = scp
                    .domains
                    .iter()
                    .filter(|domain| is_in_domain(&host, domain))
                    .map(String::len)
                    .max();
                // One without domains has what is left.
                longest
                    .or(scp.domains.is_empty().then_some(0))
                    .map(|length| (length, scp))
            })
            .max_by_key(|(length, _)| *length)
            .map(|(_, scp)| scp);
        match through {
            Some(scp) if !same_authority(&scp.api_root, target) => Ok(NextHop::Scp {
                api_root: scp.api_root.clone(),
                selects: scp.delegate_discovery,
            }),
            _ if foreign => Err(NoSepp),
            _ => Ok(NextHop::Producer),
        }
    }

    /// The SCP that does discovery and selection in place of this one.
    pub fn selecting_scp(&self) -> Option<&ApiRoot> {
        self.scps
            .iter()
            .find(|scp| scp.delegate_discovery)
            .map(|scp| &scp.api_root)
    }

    /// For the start-up log.
    pub fn describe(&self) -> String {
        let own: Vec<String> = self.own_plmns.iter().map(Plmn::to_string).collect();
        let mut text = format!(
            "own PLMN {}; SEPP {}",
            if own.is_empty() {
                "not known".to_string()
            } else {
                own.join(", ")
            },
            self.sepp
                .as_ref()
                .map_or("none".to_string(), ApiRoot::to_uri)
        );
        for scp in &self.scps {
            text.push_str(&format!(
                "; next hop SCP {} for {}{}",
                scp.api_root.to_uri(),
                if scp.domains.is_empty() {
                    "all other targets".to_string()
                } else {
                    scp.domains.join(", ")
                },
                if scp.delegate_discovery {
                    " and for discovery"
                } else {
                    ""
                }
            ));
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "scp.5gc.mnc070.mcc999.3gppnetwork.org";
    const FOREIGN: &str = "https://udm.5gc.mnc001.mcc001.3gppnetwork.org:8443/x";
    const SEPP: &str = "https://sepp.5gc.mnc070.mcc999.3gppnetwork.org";

    fn root(uri: &str) -> ApiRoot {
        ApiRoot::parse(uri).expect("an apiRoot")
    }

    fn scp(uri: &str, domains: &[&str], delegate_discovery: bool) -> NextHopScpYaml {
        NextHopScpYaml {
            uri: uri.to_string(),
            domains: (!domains.is_empty()).then(|| domains.iter().map(|d| d.to_string()).collect()),
            delegate_discovery,
        }
    }

    fn hops(sepp: Option<&str>, scps: &[NextHopScpYaml]) -> NextHops {
        NextHops::new(SbiProfile::Production, Vec::new(), OWN, sepp, scps).expect("settings")
    }

    #[test]
    fn a_plmn_is_read_from_digits_names_and_json() {
        let plmn = Plmn::parse("999:70").expect("a PLMN");
        assert_eq!(Plmn::parse(" 999:070 "), Ok(plmn));
        for bad in [
            "", "999", "999-70", "99:70", "999:7", "999:0070", "9a9:70", "999:+7",
        ] {
            assert!(Plmn::parse(bad).is_err(), "{bad}");
        }
        for host in [
            OWN,
            "SCP.5GC.MNC070.MCC999.3GPPNETWORK.ORG.",
            "mnc070.mcc999.3gppnetwork.org",
        ] {
            assert_eq!(Plmn::of_host(host), Some(plmn), "{host}");
        }
        for host in [
            "10.0.0.1",
            "scp.5gc.local",
            "3gppnetwork.org",
            "mcc999.3gppnetwork.org",
            "udm.mnc070.mcc99.3gppnetwork.org",
            "udm.mnc070.mcc999.3gppnetwork.org.example.org",
            "udm.mnc070.mcc999.x3gppnetwork.org",
        ] {
            assert_eq!(Plmn::of_host(host), None, "{host}");
        }
        let list = serde_json::json!([{"mcc": "999", "mnc": "70"}, {"mcc": 1}, "x"]);
        assert_eq!(Plmn::list_of(&list), [plmn]);
        assert!(Plmn::list_of(&serde_json::Value::Null).is_empty());
    }

    /// #3068: a name in another PLMN, or a producer that is only in others.
    #[test]
    fn a_target_in_another_plmn_goes_to_the_sepp_3068() {
        let hops = hops(Some(SEPP), &[scp("https://scp2.example.org", &[], true)]);
        let own = Plmn::parse("999:70").expect("a PLMN");
        let other = Plmn::parse("001:01").expect("a PLMN");
        let to_sepp = Ok(NextHop::Sepp(root(SEPP)));
        let to_scp = Ok(NextHop::Scp {
            api_root: root("https://scp2.example.org"),
            selects: true,
        });
        for (target, plmns, want) in [
            (FOREIGN, vec![], &to_sepp),
            (FOREIGN, vec![own], &to_sepp),
            ("https://10.0.0.1", vec![other], &to_sepp),
            ("https://10.0.0.1", vec![other, own], &to_scp),
            ("https://10.0.0.1", vec![], &to_scp),
            // Its name says that it is here.
            (
                "https://udm.5gc.mnc070.mcc999.3gppnetwork.org",
                vec![other],
                &to_scp,
            ),
        ] {
            assert_eq!(&hops.to(&root(target), &plmns), want, "{target} {plmns:?}");
        }
    }

    /// #3068: a request for the SEPP itself does not name the SEPP as its target again.
    #[test]
    fn the_sepp_and_its_telescopic_names_are_connected_to_directly_3068() {
        let hops = NextHops::new(
            SbiProfile::Dev,
            vec![Plmn::parse("999:70").expect("a PLMN")],
            "scp",
            Some("http://sepp:7777"),
            &[],
        )
        .expect("settings");
        let other = [Plmn::parse("001:01").expect("a PLMN")];
        for target in ["http://sepp:7777", "http://label.sepp:7777"] {
            assert_eq!(
                hops.to(&root(target), &other),
                Ok(NextHop::Producer),
                "{target}"
            );
        }
        // Another name, and another NF at the address of the SEPP.
        for target in ["http://xsepp:7777", "http://sepp:7778"] {
            assert_ne!(
                hops.to(&root(target), &other),
                Ok(NextHop::Producer),
                "{target}"
            );
        }
    }

    /// #3068: without a SEPP there is no way, except through an SCP that may know one.
    #[test]
    fn without_a_sepp_a_foreign_target_is_not_connected_to_3068() {
        assert_eq!(hops(None, &[]).to(&root(FOREIGN), &[]), Err(NoSepp));
        let regional = [scp(
            "https://scp2.example.org",
            &["region2.example.org"],
            false,
        )];
        assert_eq!(hops(None, &regional).to(&root(FOREIGN), &[]), Err(NoSepp));
        let all = [scp("https://scp2.example.org", &[], false)];
        assert!(matches!(
            hops(None, &all).to(&root(FOREIGN), &[]),
            Ok(NextHop::Scp { selects: false, .. })
        ));
        // An SCP that does not know its PLMN cannot tell.
        let unknown = NextHops::default();
        assert!(!unknown.knows_own_plmn());
        assert_eq!(unknown.to(&root(FOREIGN), &[]), Ok(NextHop::Producer));
    }

    /// #3069: the longest domain decides, and a domain ends at a label.
    #[test]
    fn the_domain_of_the_target_chooses_the_next_scp_3069() {
        let hops = hops(
            None,
            &[
                scp("https://all.example.org", &[], false),
                scp(
                    "https://two.example.org",
                    &["region2.example.org", "10.0.0.2"],
                    false,
                ),
                scp(
                    "https://set.example.org",
                    &[".set1.Region2.example.org."],
                    false,
                ),
            ],
        );
        for (target, want) in [
            (
                "https://udm.region2.example.org",
                "https://two.example.org:443",
            ),
            ("https://region2.example.org", "https://two.example.org:443"),
            ("https://10.0.0.2:8443", "https://two.example.org:443"),
            (
                "https://udm.SET1.region2.example.org",
                "https://set.example.org:443",
            ),
            (
                "https://udm.myregion2.example.org",
                "https://all.example.org:443",
            ),
            ("https://110.0.0.2", "https://all.example.org:443"),
        ] {
            let hop = hops.to(&root(target), &[]).expect("a way");
            assert_eq!(
                hop.relay().map(ApiRoot::to_uri).as_deref(),
                Some(want),
                "{target}"
            );
        }
        // The next SCP itself.
        assert_eq!(
            hops.to(&root("https://ALL.example.org"), &[]),
            Ok(NextHop::Producer)
        );
        assert_eq!(hops.selecting_scp(), None);
    }

    #[test]
    fn settings_that_cannot_work_are_refused_3069() {
        let new = |fqdn: &str, sepp: Option<&str>, scps: &[NextHopScpYaml]| {
            NextHops::new(SbiProfile::Production, Vec::new(), fqdn, sepp, scps)
                .err()
                .unwrap_or_default()
        };
        for (error, want) in [
            (new("scp", Some(SEPP), &[]), "PLMN of this SCP"),
            (new(OWN, Some("http://sepp"), &[]), "not https"),
            (new(OWN, Some("sepp"), &[]), "scheme"),
            (
                new(OWN, None, &[scp("http://scp2", &[], false)]),
                "not https",
            ),
            (new(OWN, None, &[scp("", &[], false)]), "scheme"),
            (
                new(OWN, None, &[scp("https://scp2", &[""], false)]),
                "empty domains",
            ),
            (
                new(OWN, None, &[scp("https://scp2", &["a.org"], true)]),
                "delegate_discovery",
            ),
            (
                new(
                    OWN,
                    None,
                    &[scp("https://a", &[], false), scp("https://b", &[], true)],
                ),
                "only one",
            ),
        ] {
            assert!(error.contains(want), "{error:?} does not say {want:?}");
        }
        let none = NextHopScpYaml {
            domains: Some(Vec::new()),
            ..scp("https://scp2", &[], false)
        };
        assert!(new(OWN, None, &[none]).contains("empty domains"));
    }
}
