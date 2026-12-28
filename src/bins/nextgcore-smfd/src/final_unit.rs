//! What follows the last quota of a rating group (`FinalUnitIndication`, TS 32.291
//! §6.1.6.2.1.12, #3626): its traffic is redirected to a page, or restricted to what the CHF names.
//!
//! The UPF does it, with a FAR and Exempted SDF Filters for Quota Action in the URR of the group
//! (TS 29.244 §5.2.2.2.1, §5.4.7). It gets both with the last quota, so there is no gap when that is
//! used up. What cannot be done stops the traffic, with a warning.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nextgcore_pfcp::types::UpFunctionFeatures;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::charging::Settings;

/// How many filters the UPF gets at most, and the longest one.
const MAX_FILTERS: usize = 64;
const MAX_FILTER: usize = 255;
/// The longest URL that the UPF takes.
const MAX_URL: usize = 1000;

/// What the CHF said, but for TERMINATE, which leaves nothing to do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FinalUnit {
    action: String,
    rules: Vec<String>,
    filter_ids: Vec<String>,
    /// `redirectAddressType` and `redirectServerAddress`.
    server: Option<(String, String)>,
}

/// What the UPF does with the traffic that has no quota.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Action {
    /// HTTP requests are answered with this URL. Without one all is dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<String>,
    /// The flow descriptions of what goes on.
    pub open: Vec<String>,
}

/// What of an indication is not done, for the log: nothing of its content, which can be about
/// the subscriber.
type NotDone = Vec<&'static str>;

const OF_THE_UPF: &str =
    "the UPF does not support it (it needs QUASF, and for a redirection QUOAC \
                          and TREU), so the traffic is stopped";
const NOT_KNOWN: &str = "it is not known, so the traffic is stopped";
const NO_SERVER: &str = "the redirect server is no http or https URL and no IP address, so the \
                         traffic is stopped";
const PAGE_NOT_KNOWN: &str = "the redirect server has a host name and nothing says its addresses \
                              (smf.charging.redirect_addresses, or filters of the CHF), so the UE \
                              cannot load the page";
const NO_LIST: &str = "a filterId is not in smf.charging.filter_lists";
const NOT_READ: &str = "a filter rule cannot be used, and lets nothing pass";
const NO_FILTER: &str = "there is no filter that can be used, so the traffic is stopped";
const TOO_MANY: &str = "there are more than 64 filters, the rest is left out";

/// What is cut is longer than allowed, and still is.
fn cut(text: &str, most: usize) -> String {
    text.chars().take(most + 1).collect()
}

fn strings(one: &Value, more: &Value) -> Vec<String> {
    let more = more.as_array().into_iter().flatten();
    let all = [one].into_iter().chain(more).filter_map(Value::as_str);
    all.take(MAX_FILTERS + 1)
        .map(|s| cut(s, MAX_FILTER))
        .collect()
}

/// The flow description for the UPF of an `IPFilterRule` (RFC 6733 §4.3.1) that permits: always
/// with the remote end as the source, which the UPF turns round for the uplink.
pub fn flow_description(rule: &str) -> Option<String> {
    if rule.len() > MAX_FILTER {
        return None;
    }
    let words: Vec<&str> = rule.split_whitespace().collect();
    let turned: Vec<&str> = match words[..] {
        ["permit", "out", ..] => words,
        ["permit", "in", protocol, "from", ref ends @ ..] => {
            let to = ends.iter().position(|w| *w == "to")?;
            let (ue, server) = (&ends[..to], &ends[to + 1..]);
            let head = ["permit", "out", protocol, "from"];
            [&head[..], server, &["to"], ue].concat()
        }
        _ => return None,
    };
    let text = turned.join(" ");
    nextgcore_ipfw::compile_rule(&text).ok()?;
    Some(text)
}

/// The filter for all traffic of a UE with `server`, an address or a prefix.
pub fn all_of(server: &str) -> Option<String> {
    let address = server.split('/').next()?;
    address.parse::<IpAddr>().ok()?;
    flow_description(&format!("permit out ip from {server} to assigned"))
}

/// DNS over UDP, TCP, TLS and DTLS or QUIC.
fn dns_of(server: &IpAddr) -> impl Iterator<Item = String> + '_ {
    let ports = [(17, 53), (6, 53), (6, 853), (17, 853)];
    ports.into_iter().map(move |(protocol, port)| {
        format!("permit out {protocol} from {server} {port} to assigned")
    })
}

/// The address in the host of an http or https URL, `None` for a name; or an error for one that
/// the UPF would refuse.
fn host_of(url: &str) -> Result<Option<IpAddr>, ()> {
    let after = |scheme: &str| {
        let start = url.get(..scheme.len())?;
        (start.eq_ignore_ascii_case(scheme)).then(|| &url[scheme.len()..])
    };
    let rest = after("http://").or_else(|| after("https://")).ok_or(())?;
    if url.len() > MAX_URL || !url.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    if let Some(v6) = host.strip_prefix('[') {
        let v6 = v6.split(']').next().unwrap_or_default();
        return v6.parse().map(|a| Some(IpAddr::V6(a))).map_err(|_| ());
    }
    match host.split(':').next() {
        None | Some("") => Err(()),
        Some(host) => Ok(host.parse().ok().map(IpAddr::V4)),
    }
}

impl FinalUnit {
    pub(crate) fn of(indication: &Value) -> Option<Self> {
        let action = indication["finalUnitAction"].as_str()?;
        let of = |one, more| strings(&indication[one], &indication[more]);
        let server = &indication["redirectServer"];
        let kind = server["redirectAddressType"].as_str();
        let address = server["redirectServerAddress"].as_str();
        (action != "TERMINATE").then(|| Self {
            action: cut(action, MAX_FILTER),
            rules: of("restrictionFilterRule", "restrictionFilterRuleList"),
            filter_ids: of("filterId", "filterIdList"),
            server: (kind.zip(address))
                .map(|(kind, address)| (cut(kind, MAX_FILTER), cut(address, MAX_URL))),
        })
    }

    /// The URL of the redirect server, and its address if that is known.
    fn redirect(&self) -> Option<(String, Option<IpAddr>)> {
        let (kind, address) = self.server.as_ref()?;
        match kind.as_str() {
            "IPV4" => {
                let v4: Ipv4Addr = address.parse().ok()?;
                Some((format!("http://{v4}/"), Some(v4.into())))
            }
            "IPV6" => {
                let bare = address.strip_prefix('[').and_then(|a| a.strip_suffix(']'));
                let v6: Ipv6Addr = bare.unwrap_or(address).parse().ok()?;
                Some((format!("http://[{v6}]/"), Some(v6.into())))
            }
            "URL" => Some((address.clone(), host_of(address).ok()?)),
            // URI is one of RFC 3261, a SIP URI.
            _ => None,
        }
    }

    /// The filters of the CHF.
    fn filters(&self, settings: &Settings, not_done: &mut NotDone) -> Vec<String> {
        let mut rules: Vec<&String> = Vec::new();
        for id in &self.filter_ids {
            match settings.filter_lists.get(id) {
                Some(list) => rules.extend(list),
                None => not_done.push(NO_LIST),
            }
        }
        rules.extend(&self.rules);
        let mut filters = Vec::new();
        for rule in rules {
            if let Some(filter) = flow_description(rule) {
                filters.push(filter);
                continue;
            }
            not_done.push(NOT_READ);
            // The first rule that matches counts: those after this one could let pass what it
            // denies.
            if !rule.trim_start().starts_with("permit") {
                break;
            }
        }
        filters
    }

    /// What a UPF with `features` is to do; `dns` are the DNS servers that the UE has.
    pub(crate) fn action(
        &self,
        features: &UpFunctionFeatures,
        dns: &[IpAddr],
        settings: &Settings,
    ) -> (Option<Action>, NotDone) {
        let redirects = match self.action.as_str() {
            "REDIRECT" => true,
            "RESTRICT_ACCESS" => false,
            _ => return (None, vec![NOT_KNOWN]),
        };
        if !features.quasf || redirects && !(features.quoac && features.treu) {
            return (None, vec![OF_THE_UPF]);
        }
        let mut not_done = Vec::new();
        let of_chf = self.filters(settings, &mut not_done);
        let mut open: Vec<String> = Vec::new();
        let redirect = match redirects.then(|| self.redirect()) {
            None if of_chf.is_empty() => return (None, vec![NO_FILTER]),
            None => None,
            Some(None) => return (None, vec![NO_SERVER]),
            Some(Some((url, server))) => {
                let configured = &settings.redirect_addresses;
                if server.is_none() && configured.is_empty() && of_chf.is_empty() {
                    not_done.push(PAGE_NOT_KNOWN);
                }
                open.extend(dns.iter().flat_map(dns_of));
                open.extend(server.and_then(|a| all_of(&a.to_string())));
                open.extend(configured.iter().filter_map(|a| all_of(a)));
                Some(url)
            }
        };
        for filter in of_chf {
            if !open.contains(&filter) {
                open.push(filter);
            }
        }
        if open.len() > MAX_FILTERS {
            open.truncate(MAX_FILTERS);
            not_done.push(TOO_MANY);
        }
        (Some(Action { redirect, open }), not_done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn upf() -> UpFunctionFeatures {
        UpFunctionFeatures {
            treu: true,
            quoac: true,
            quasf: true,
            ..Default::default()
        }
    }

    fn done(indication: Value, settings: &Settings) -> (Option<Action>, NotDone) {
        let final_unit = FinalUnit::of(&indication).expect("something follows");
        final_unit.action(&upf(), &[], settings)
    }

    fn redirect(kind: &str, address: &str) -> Value {
        json!({ "finalUnitAction": "REDIRECT", "redirectServer": {
            "redirectAddressType": kind, "redirectServerAddress": address } })
    }

    fn restrict(more: Value) -> Value {
        let mut indication = json!({ "finalUnitAction": "RESTRICT_ACCESS" });
        crate::policy::merge_patch(&mut indication, &more);
        indication
    }

    /// The rules of the CHF are about either direction; the UPF gets them all as downlink ones.
    #[test]
    fn a_filter_rule_is_brought_into_the_form_of_the_upf_3626() {
        for (rule, expected) in [
            (
                "permit out 6 from 192.0.2.1 443 to assigned",
                "permit out 6 from 192.0.2.1 443 to assigned",
            ),
            (
                "permit in 6 from assigned to 192.0.2.1 443",
                "permit out 6 from 192.0.2.1 443 to assigned",
            ),
            ("permit in 17 from 10.45.0.2 5000 to 2001:db8::1 53", ""),
            (
                "permit in ip from any to 2001:db8::/32",
                "permit out ip from 2001:db8::/32 to any",
            ),
            ("permit in ip from assigned", ""),
            ("permit in", ""),
            ("deny out ip from any to assigned", ""),
            ("permit out 6 from !192.0.2.1 to assigned", ""),
            ("permit out 6 from 192.0.2.1 to assigned established", ""),
            ("", ""),
        ] {
            let expected = Some(expected.to_string()).filter(|e| !e.is_empty());
            assert_eq!(flow_description(rule), expected, "{rule}");
        }
        let long = format!("permit out 6 from 192.0.2.1 to assigned{}", " ".repeat(300));
        assert_eq!(flow_description(&long), None);
        assert_eq!(
            all_of("192.0.2.0/24").unwrap(),
            "permit out ip from 192.0.2.0/24 to assigned"
        );
        for no_address in [
            "any",
            "",
            "portal.example",
            "192.0.2.1 80",
            "192.0.2.0/40",
            "192.0.2.0/24/8",
        ] {
            assert_eq!(all_of(no_address), None, "{no_address}");
        }
    }

    /// The DNS servers of the UE and the page stay accessible, and what the CHF names.
    #[test]
    fn the_page_can_be_loaded_3626() {
        let settings = Settings {
            redirect_addresses: vec!["203.0.113.0/28".into()],
            ..Default::default()
        };
        let mut indication = redirect("URL", "https://portal.example/top-up?x=1");
        indication["restrictionFilterRule"] = "permit out 6 from 192.0.2.9 443 to assigned".into();
        let final_unit = FinalUnit::of(&indication).unwrap();
        let dns = [
            "192.0.2.53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ];
        let (action, not_done) = final_unit.action(&upf(), &dns, &settings);
        let action = action.unwrap();
        assert!(not_done.is_empty(), "{not_done:?}");
        assert_eq!(
            action.redirect.as_deref(),
            Some("https://portal.example/top-up?x=1")
        );
        assert_eq!(
            action.open,
            [
                "permit out 17 from 192.0.2.53 53 to assigned",
                "permit out 6 from 192.0.2.53 53 to assigned",
                "permit out 6 from 192.0.2.53 853 to assigned",
                "permit out 17 from 192.0.2.53 853 to assigned",
                "permit out 17 from 2001:db8::53 53 to assigned",
                "permit out 6 from 2001:db8::53 53 to assigned",
                "permit out 6 from 2001:db8::53 853 to assigned",
                "permit out 17 from 2001:db8::53 853 to assigned",
                "permit out ip from 203.0.113.0/28 to assigned",
                "permit out 6 from 192.0.2.9 443 to assigned",
            ]
        );
        for filter in &action.open {
            assert_eq!(flow_description(filter).as_ref(), Some(filter));
        }
    }

    /// Each kind of address, and what is no page.
    #[test]
    fn the_url_of_the_redirect_server_3626() {
        let none = Settings::default();
        let to = |kind: &str, address: &str| {
            let (action, not_done) = done(redirect(kind, address), &none);
            (action.map(|a| (a.redirect.unwrap(), a.open)), not_done)
        };
        for (kind, address, url, open) in [
            ("IPV4", "192.0.2.1", "http://192.0.2.1/", "192.0.2.1"),
            (
                "IPV6",
                "2001:db8::1",
                "http://[2001:db8::1]/",
                "2001:db8::1",
            ),
            (
                "IPV6",
                "[2001:db8::1]",
                "http://[2001:db8::1]/",
                "2001:db8::1",
            ),
            (
                "URL",
                "http://192.0.2.1:8080/a",
                "http://192.0.2.1:8080/a",
                "192.0.2.1",
            ),
            (
                "URL",
                "HTTPS://u@[2001:db8::1]:8080",
                "HTTPS://u@[2001:db8::1]:8080",
                "2001:db8::1",
            ),
        ] {
            let (action, not_done) = to(kind, address);
            let open = vec![format!("permit out ip from {open} to assigned")];
            assert_eq!(action, Some((url.to_string(), open)), "{address}");
            assert!(not_done.is_empty(), "{not_done:?}");
        }
        // A name: the page has to be known by something.
        let (action, not_done) = to("URL", "http://portal.example:80/");
        assert_eq!(action.unwrap().1, [""; 0]);
        assert_eq!(not_done, [PAGE_NOT_KNOWN]);
        let long = format!("http://a/{}", "x".repeat(MAX_URL - 9));
        assert!(to("URL", &long).0.is_some());
        for (kind, address) in [
            ("URI", "sip:help@example.com"),
            ("URI", "http://192.0.2.1/"),
            ("URL", "ftp://example.com/"),
            ("URL", "http://"),
            ("URL", "http://:80/"),
            ("URL", "http://[portal]/"),
            ("URL", "http://a/\r\nSet-Cookie: x"),
            ("URL", "http://a b/"),
            ("URL", "http://ä/"),
            ("URL", &format!("{long}x")),
            ("IPV4", "2001:db8::1"),
            ("IPV4", "192.0.2.1/x"),
            ("IPV6", "192.0.2.1"),
            ("NEW", "192.0.2.1"),
        ] {
            assert_eq!(
                to(kind, address),
                (None, vec![NO_SERVER]),
                "{kind} {address}"
            );
        }
        let without = done(json!({ "finalUnitAction": "REDIRECT" }), &none);
        assert_eq!(without, (None, vec![NO_SERVER]));
    }

    /// The rules in the answer and those of the setting. What cannot be read lets nothing pass,
    /// and nothing after a deny does.
    #[test]
    fn what_stays_accessible_3626() {
        let of = |n: u8| format!("permit out ip from 192.0.2.{n} to assigned");
        let settings = Settings {
            filter_lists: [("free".to_string(), vec![of(1), of(2)])].into(),
            ..Default::default()
        };
        let open = |more: Value| {
            let (action, not_done) = done(restrict(more), &settings);
            assert!(action.as_ref().is_none_or(|a| a.redirect.is_none()));
            (action.map(|a| a.open), not_done)
        };
        let one = open(json!({ "filterId": "free", "restrictionFilterRule": of(3) }));
        assert_eq!(one, (Some(vec![of(1), of(2), of(3)]), vec![]));
        let lists = open(json!({ "filterIdList": ["other", "free"],
            "restrictionFilterRuleList": ["permit nothing", of(3), of(1)] }));
        assert_eq!(
            lists,
            (Some(vec![of(1), of(2), of(3)]), vec![NO_LIST, NOT_READ])
        );
        let denied = open(json!({ "restrictionFilterRuleList":
            [of(3), "deny out ip from 192.0.2.4 to assigned", of(4)] }));
        assert_eq!(denied, (Some(vec![of(3)]), vec![NOT_READ]));
        assert_eq!(open(json!({})), (None, vec![NO_FILTER]));
        assert_eq!(
            open(json!({ "filterId": "other" })),
            (None, vec![NO_FILTER])
        );

        let many: Vec<String> = (0..200).map(of).collect();
        let (open, not_done) = open(json!({ "restrictionFilterRuleList": many }));
        assert_eq!(
            (open.unwrap().len(), not_done),
            (MAX_FILTERS, vec![TOO_MANY])
        );
    }

    /// The UPF gets what it supports, all of it or nothing.
    #[test]
    fn the_upf_has_to_support_it_3626() {
        let all = upf();
        let without = |change: fn(&mut UpFunctionFeatures)| {
            let mut features = all;
            change(&mut features);
            features
        };
        let page = redirect("IPV4", "192.0.2.1");
        let rule =
            restrict(json!({ "restrictionFilterRule": "permit out ip from any to assigned" }));
        for (features, redirects, restricts) in [
            (all, true, true),
            (without(|f| f.treu = false), false, true),
            (without(|f| f.quoac = false), false, true),
            (without(|f| f.quasf = false), false, false),
        ] {
            for (indication, does) in [(&page, redirects), (&rule, restricts)] {
                let final_unit = FinalUnit::of(indication).unwrap();
                let (action, not_done) = final_unit.action(&features, &[], &Settings::default());
                assert_eq!(action.is_some(), does);
                assert_eq!(not_done, if does { vec![] } else { vec![OF_THE_UPF] });
            }
        }
        assert_eq!(
            FinalUnit::of(&json!({ "finalUnitAction": "TERMINATE" })),
            None
        );
        assert_eq!(FinalUnit::of(&json!({})), None);
        let new = done(json!({ "finalUnitAction": "NEW" }), &Settings::default());
        assert_eq!(new, (None, vec![NOT_KNOWN]));
    }

    #[test]
    fn the_settings_are_checked_3626() {
        let settings = |yaml: &str| {
            let settings: Settings = serde_yaml::from_str(yaml).unwrap();
            crate::charging::check(&settings)
        };
        let good = "filter_lists: { free: [permit out ip from 192.0.2.1 to assigned] }\n\
                    redirect_addresses: [192.0.2.1, \"2001:db8::/64\"]";
        assert_eq!(settings(good), Ok(()));
        let bad = settings("filter_lists: { free: [deny out ip from any to assigned] }");
        assert!(bad.unwrap_err().starts_with("filter_lists: "));
        let bad = settings("redirect_addresses: [portal.example]");
        assert!(bad.unwrap_err().starts_with("redirect_addresses: "));
    }
}
