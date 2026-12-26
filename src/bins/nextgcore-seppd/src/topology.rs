//! Topology hiding (TS 33.501 §5.9.3.2): a peer SEPP does not get the names and addresses
//! of the NFs in this PLMN.
//!
//! The operator says what is internal, by domain and by network. In what leaves over N32-f
//! the host of each such NF is replaced by a name under [`Hiding::suffix`], in this PLMN's
//! home network domain, and in what comes in each of these names is replaced by the host.
//! The port and the path stay.
//!
//! The name is the host itself, encrypted with a key that the SEPPs of the PLMN share. So
//! nothing is stored, a name is good after a restart and at each of them, one host always
//! has the same name, and nobody else can make one. TS 33.501 leaves the form open.
//!
//! A restored target is still checked by [`crate::n32_server::N32fForwardPolicy`].
//!
//! NF instance IDs and NF set IDs stay: discovery, bindings and access tokens need them.

use std::collections::HashMap;
use std::net::IpAddr;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::jose::{a256gcm_decrypt, a256gcm_encrypt, JWE_IV_LEN, JWE_KEY_LEN, JWE_TAG_LEN};
use crate::telescopic::change_json;

/// The label over the home network domain that all these names are under.
const LABEL: &str = "hidden";

/// The name of a host that is too long for one: it is hidden, and cannot be reached.
const TOO_LONG: &str = "unnamed";

/// The longest host with a name of at most 253 characters.
const MAX_HOST: usize = 96;

/// Hosts are filled up to a multiple of this, so that a name says little of their length.
const BLOCK: usize = 16;

/// The least octets in a key file.
const MIN_KEY: usize = 32;

/// Headers that no host is replaced in: they are signed.
const SIGNED: [&str; 4] = [
    "authorization",
    "3gpp-sbi-client-credentials",
    "3gpp-sbi-source-nf-client-credentials",
    "3gpp-sbi-access-token",
];

/// A message has a `Content-Encoding`, so it cannot be searched.
pub const ENCODED: &str =
    "a body with a Content-Encoding is not sent, as its names cannot be hidden";

/// The headers and the body of a message.
pub type Message = (Vec<(String, String)>, Option<Vec<u8>>);

/// An IP network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u32,
}

fn bits(address: IpAddr) -> (u128, u32) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

impl Network {
    /// `10.0.0.0/8`, or one address.
    fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.trim().split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse().ok()?)),
            None => (text.trim(), None),
        };
        let address: IpAddr = address.parse().ok()?;
        let (_, length) = bits(address);
        let prefix = prefix.unwrap_or(length);
        (prefix <= length).then_some(Self { address, prefix })
    }

    fn has(&self, address: IpAddr) -> bool {
        let ((own, length), (other, of_other)) = (bits(self.address), bits(address));
        let host_bits = length - self.prefix;
        length == of_other
            && (own ^ other)
                .checked_shr(host_bits)
                .is_none_or(|network| network == 0)
    }
}

/// Which way a message goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Out,
    In,
}

/// What is hidden, and how.
pub struct Hiding {
    domains: Vec<String>,
    networks: Vec<Network>,
    key: Zeroizing<[u8; JWE_KEY_LEN]>,
    iv_key: Zeroizing<[u8; 32]>,
    /// `hidden.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`.
    suffix: String,
    /// The FQDN of this SEPP, which its peers have to know.
    own: Option<String>,
}

impl std::fmt::Debug for Hiding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hiding")
            .field("domains", &self.domains)
            .field("networks", &self.networks)
            .field("suffix", &self.suffix)
            .finish_non_exhaustive()
    }
}

fn plain(host: &str) -> String {
    host.trim().trim_matches('.').to_ascii_lowercase()
}

/// Whether `host` is `domain` or a name under it.
fn is_under(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

impl Hiding {
    /// Hide the hosts under `domains` and the addresses in `networks`, with the content of
    /// the key file `secret`, for the PLMN with `home_domain`. `own` is the FQDN of this
    /// SEPP. An error names the setting that cannot be used, and nothing of the key.
    pub fn new(
        domains: &[String],
        networks: &[String],
        secret: &[u8],
        home_domain: &str,
        own: Option<&str>,
    ) -> Result<Self, String> {
        let domain = |text: &String| {
            let domain = plain(text);
            let legal = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
            if domain.is_empty() || !domain.bytes().all(legal) {
                return Err(format!("--hide-domain {text:?} is no domain"));
            }
            Ok(domain)
        };
        let network = |text: &String| {
            Network::parse(text)
                .ok_or_else(|| format!("--hide-network {text:?} is not <address>[/<prefix>]"))
        };
        let secret = secret.trim_ascii();
        if secret.len() < MIN_KEY {
            return Err(format!(
                "--topology-hiding-key: the file has less than {MIN_KEY} octets"
            ));
        }
        let mut key = Zeroizing::new([0; JWE_KEY_LEN]);
        let mut iv_key = Zeroizing::new([0; 32]);
        let derived = Hkdf::<Sha256>::new(None, secret);
        for (info, out) in [
            (&b"nextgcore sepp topology name"[..], &mut key[..]),
            (&b"nextgcore sepp topology iv"[..], &mut iv_key[..]),
        ] {
            derived
                .expand(info, out)
                .map_err(|e| format!("--topology-hiding-key: {e}"))?;
        }
        Ok(Self {
            domains: domains.iter().map(domain).collect::<Result<_, _>>()?,
            networks: networks.iter().map(network).collect::<Result<_, _>>()?,
            key,
            iv_key,
            suffix: format!("{LABEL}.{}", plain(home_domain)),
            own: own.map(plain),
        })
    }

    /// The domain that the names for hidden hosts are under.
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    fn has_address(&self, text: &str) -> bool {
        let bare = text.trim_start_matches('[').trim_end_matches(']');
        let address = bare.parse::<IpAddr>().ok();
        address.is_some_and(|address| self.networks.iter().any(|n| n.has(address)))
    }

    fn has_name(&self, host: &str) -> bool {
        let host = plain(host);
        self.own.as_deref() != Some(&host[..])
            && !is_under(&host, &self.suffix)
            && self.domains.iter().any(|domain| is_under(&host, domain))
    }

    fn iv(&self, host: &[u8]) -> [u8; JWE_IV_LEN] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.iv_key[..])
            .expect("HMAC accepts any key length");
        mac.update(host);
        let mut iv = [0; JWE_IV_LEN];
        iv.copy_from_slice(&mac.finalize().into_bytes()[..JWE_IV_LEN]);
        iv
    }

    /// The name that a peer gets for `host`.
    fn name_for(&self, host: &str) -> String {
        let mut host = plain(host);
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            // As in a URI.
            host = format!("[{host}]");
        }
        let too_long = || format!("{TOO_LONG}.{}", self.suffix);
        if host.len() > MAX_HOST {
            log::warn!("topology hiding: a host of more than {MAX_HOST} characters has no name");
            return too_long();
        }
        let mut padded = host.into_bytes();
        padded.resize(padded.len().next_multiple_of(BLOCK), 0);
        // Of the host itself: with the same IV there is only the same plaintext.
        let iv = self.iv(&padded);
        let aad = self.suffix.as_bytes();
        let Ok((text, tag)) = a256gcm_encrypt(&self.key, &iv, aad, &padded) else {
            log::error!("topology hiding: a host could not be encrypted");
            return too_long();
        };
        let mut name = String::new();
        for (n, c) in base32(&[&iv[..], &text, &tag].concat()).chars().enumerate() {
            if n > 0 && n % 63 == 0 {
                name.push('.');
            }
            name.push(c);
        }
        format!("{name}.{}", self.suffix)
    }

    /// The host that `name` stands for, if a SEPP with this key made it.
    fn host_of(&self, name: &str) -> Option<String> {
        let name = plain(name);
        let label = name.strip_suffix(&self.suffix)?.strip_suffix('.')?;
        let octets = from_base32(&label.replace('.', ""))?;
        let text_len = octets.len().checked_sub(JWE_IV_LEN + JWE_TAG_LEN)?;
        let (iv, rest) = octets.split_at(JWE_IV_LEN);
        let (text, tag) = rest.split_at(text_len);
        let aad = self.suffix.as_bytes();
        let mut host = a256gcm_decrypt(&self.key, iv, aad, text, tag).ok()?;
        host.truncate(host.iter().rposition(|b| *b != 0)? + 1);
        String::from_utf8(host).ok()
    }

    /// `text` with its hosts replaced, `None` when there is none to replace. An address
    /// counts as one as the host of a URI, and anywhere when `any_address`.
    fn text(&self, text: &str, way: Way, any_address: bool) -> Option<String> {
        replace_hosts(text, |host, in_uri| match way {
            Way::Out => {
                let address = (in_uri || any_address) && self.has_address(host);
                (address || self.has_name(host)).then(|| self.name_for(host))
            }
            Way::In => self.host_of(host),
        })
    }

    /// Replace the hosts in `json`. How many strings changed.
    fn json(&self, json: &mut Value, way: Way, any_address: bool) -> usize {
        match json {
            Value::String(text) => match self.text(text, way, any_address) {
                Some(new) => {
                    *text = new;
                    1
                }
                None => 0,
            },
            Value::Array(items) => items
                .iter_mut()
                .map(|item| self.json(item, way, any_address))
                .sum(),
            Value::Object(members) => {
                let moved = match way {
                    Way::Out => self.addresses_of_profile(members),
                    Way::In => 0,
                };
                let any = any_address || changes_an_address(members);
                let replaced = members.values_mut().map(|value| self.json(value, way, any));
                moved + replaced.sum::<usize>()
            }
            _ => 0,
        }
    }

    /// The hidden addresses of an NF profile or an NF service (TS 29.510 §6.1.6.2.2,
    /// §6.1.6.2.3) are taken out, as a name is no address. It gets a name for the first
    /// one as its `fqdn`, if it has none.
    fn addresses_of_profile(&self, members: &mut Map<String, Value>) -> usize {
        if !["nfType", "serviceName", "serviceInstanceId"]
            .iter()
            .any(|member| members.contains_key(*member))
        {
            return 0;
        }
        let mut hidden = Vec::new();
        for list in ["ipv4Addresses", "ipv6Addresses"] {
            let Some(Value::Array(addresses)) = members.get_mut(list) else {
                continue;
            };
            addresses.retain(|address| {
                let address = address.as_str().filter(|text| self.has_address(text));
                hidden.extend(address.map(str::to_string));
                address.is_none()
            });
            if addresses.is_empty() {
                members.remove(list);
            }
        }
        if let Some(Value::Array(endpoints)) = members.get_mut("ipEndPoints") {
            for endpoint in endpoints.iter_mut().filter_map(Value::as_object_mut) {
                for member in ["ipv4Address", "ipv6Address"] {
                    let address = endpoint.get(member).and_then(Value::as_str);
                    if let Some(address) = address.filter(|text| self.has_address(text)) {
                        hidden.push(address.to_string());
                        endpoint.remove(member);
                    }
                }
            }
        }
        if let Some(first) = hidden.first() {
            members
                .entry("fqdn")
                .or_insert_with(|| self.name_for(first).into());
        }
        hidden.len()
    }

    /// A body with its hosts replaced, with its `Content-Type`; `None` when nothing in it
    /// changes. Parts of a multipart message that are not JSON stay as they are.
    fn body(&self, content_type: &str, body: &[u8], way: Way) -> Option<(String, Vec<u8>)> {
        let kind = content_type.to_ascii_lowercase();
        // Its text for people can have the address of an NF in it.
        let any_address = kind.starts_with("application/problem+json");
        let change = |json: &mut Value| self.json(json, way, any_address);
        if let Some(changed) = change_json(content_type, body, change) {
            return Some(changed);
        }
        let is_json = || serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok();
        if kind.starts_with("multipart/") || is_json() {
            return None;
        }
        let text = self.text(std::str::from_utf8(body).ok()?, way, any_address)?;
        Some((content_type.to_string(), text.into_bytes()))
    }

    /// What a header says to a peer, `None` for one that it does not get.
    fn header_out(&self, name: &str, value: &str) -> Option<String> {
        let first = |value: &str| {
            let end = value.find(['-', ' ']).unwrap_or(value.len());
            value[..end].to_string()
        };
        let own = self.own.as_deref().map(|own| format!("SEPP-{own}"));
        match name {
            // Only this SEPP itself (TS 29.500 Table 5.2.2.2-2).
            "via" => {
                let is_own = |entry: &&str| {
                    let by = entry.split_whitespace().nth(1).unwrap_or_default();
                    by == "SEPP" || own.as_deref().is_some_and(|o| by.eq_ignore_ascii_case(o))
                };
                let entries: Vec<&str> = value.split(',').map(str::trim).filter(is_own).collect();
                (!entries.is_empty()).then(|| entries.join(", "))
            }
            // The type says who made an error (TS 29.500 §6.10.8.2). For an SCP, which the
            // peer does not know, it is this SEPP.
            "server" => match first(value) {
                relay if relay == "SCP" || relay == "SEPP" => {
                    Some(own.unwrap_or_else(|| "SEPP".to_string()))
                }
                nf_type => Some(nf_type),
            },
            "user-agent" => Some(first(value)),
            // The answer has to be searched for the names to restore.
            "accept-encoding" => None,
            _ => Some(self.header(name, value, Way::Out)),
        }
    }

    fn header(&self, name: &str, value: &str, way: Way) -> String {
        let new = (!SIGNED.contains(&name)).then(|| self.text(value, way, false));
        new.flatten().unwrap_or_else(|| value.to_string())
    }

    /// The headers and the body of a message as a peer gets them. An error for a body that
    /// cannot be searched.
    pub fn hide(
        &self,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<Message, &'static str> {
        let body = body.filter(|body| !body.is_empty());
        if body.is_some() && is_encoded(headers) {
            return Err(ENCODED);
        }
        let out = headers.iter().filter_map(|(name, value)| {
            let new = self.header_out(&name.to_ascii_lowercase(), value)?;
            Some((name.clone(), new))
        });
        Ok(self.with_body(out.collect(), body, Way::Out))
    }

    /// The headers and the body of a message of a peer as the NFs here get them. A body
    /// that cannot be searched stays as it is: what it names is hidden anyway.
    pub fn restore(&self, headers: &[(String, String)], body: Option<&[u8]>) -> Message {
        let new = headers.iter().map(|(name, value)| {
            let new = self.header(&name.to_ascii_lowercase(), value, Way::In);
            (name.clone(), new)
        });
        let body = body.filter(|body| !body.is_empty());
        if body.is_some() && is_encoded(headers) {
            log::warn!(
                "topology hiding: a body of a peer SEPP has a Content-Encoding, so the names \
                 in it are not restored"
            );
            return (new.collect(), body.map(<[u8]>::to_vec));
        }
        self.with_body(new.collect(), body, Way::In)
    }

    fn with_body(
        &self,
        mut headers: Vec<(String, String)>,
        body: Option<&[u8]>,
        way: Way,
    ) -> Message {
        let content_type = header_of(&headers, "content-type").unwrap_or_default();
        let Some((new_type, new)) = body.and_then(|b| self.body(content_type, b, way)) else {
            return (headers, body.map(<[u8]>::to_vec));
        };
        for (name, value) in &mut headers {
            if name.eq_ignore_ascii_case("content-type") {
                value.clone_from(&new_type);
            }
        }
        (headers, Some(new))
    }

    /// The path and query of a request as a peer gets them.
    pub fn hide_uri(&self, uri: &str) -> String {
        self.text(uri, Way::Out, false)
            .unwrap_or_else(|| uri.to_string())
    }

    /// The URI of a request of a peer as the NFs here get it.
    pub fn restore_uri(&self, uri: &str) -> String {
        self.text(uri, Way::In, false)
            .unwrap_or_else(|| uri.to_string())
    }

    /// Whether the host of `uri` is still under [`Self::suffix`] after
    /// [`Self::restore_uri`]: no SEPP with this key made that name.
    pub fn is_unknown(&self, uri: &str) -> bool {
        let rest = uri.split_once("://").map_or("", |(_, rest)| rest);
        let host = rest.split(['/', ':', '?', '#']).next().unwrap_or_default();
        is_under(&plain(host), &self.suffix)
    }

    /// [`Self::restore`] for headers in a map. `Accept-Encoding` goes: the answer has to be
    /// searched.
    pub fn restore_request(
        &self,
        headers: &HashMap<String, String>,
        body: Option<&[u8]>,
    ) -> (HashMap<String, String>, Option<Vec<u8>>) {
        let headers: Vec<(String, String)> = headers
            .iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("accept-encoding"))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let (headers, body) = self.restore(&headers, body);
        (headers.into_iter().collect(), body)
    }
}

/// Whether the body of a message with these headers has a `Content-Encoding`.
fn is_encoded(headers: &[(String, String)]) -> bool {
    header_of(headers, "content-encoding")
        .is_some_and(|coding| !coding.trim().eq_ignore_ascii_case("identity"))
}

fn header_of<'h>(headers: &'h [(String, String)], wanted: &str) -> Option<&'h str> {
    let found = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(wanted));
    found.map(|(_, value)| value.as_str())
}

/// Whether this is a `ChangeItem` (TS 29.571 §5.2.4.12) or a JSON Patch operation for an
/// address of an NF profile. The peer sees that it changed, and a name in its place.
fn changes_an_address(members: &Map<String, Value>) -> bool {
    let path = members.get("path").and_then(Value::as_str);
    members.contains_key("op")
        && path.is_some_and(|path| {
            ["/ipv4Address", "/ipv6Address", "/ipEndPoints"]
                .iter()
                .any(|member| path.contains(member))
        })
}

/// `text` with each host replaced by what `new` returns for it; `None` when it returns
/// nothing for all of them. `new` gets a run of letters, digits, `.`, `-` and `_`, or an
/// IPv6 address in brackets, and whether it is right behind `://`. A percent-encoded
/// character is no part of a host, so this works in a URI too.
fn replace_hosts(text: &str, new: impl Fn(&str, bool) -> Option<String>) -> Option<String> {
    let bytes = text.as_bytes();
    let of_host = |b: u8| b.is_ascii_alphanumeric() || b".-_".contains(&b);
    let mut out = String::new();
    // What is copied, and where the next look is.
    let (mut copied, mut at) = (0, 0);
    while at < bytes.len() {
        let hex = |n: usize| bytes.get(at + n).is_some_and(u8::is_ascii_hexdigit);
        if bytes[at] == b'%' && hex(1) && hex(2) {
            at += 3;
            continue;
        }
        let end = if bytes[at] == b'[' {
            let close = bytes[at..].iter().take(48).position(|b| *b == b']');
            let end = close.map(|n| at + n + 1);
            end.filter(|end| {
                let inside = text.get(at + 1..end - 1);
                inside.is_some_and(|i| i.parse::<std::net::Ipv6Addr>().is_ok())
            })
        } else {
            let run = bytes[at..].iter().take_while(|b| of_host(**b)).count();
            (run > 0).then_some(at + run)
        };
        let Some(end) = end else {
            at += 1;
            continue;
        };
        // The full stop of a sentence, or of the root.
        let host = text[at..end].trim_end_matches('.');
        let before = &bytes[..at];
        let in_uri = before.ends_with(b"://")
            || before.len() >= 9 && before[before.len() - 9..].eq_ignore_ascii_case(b"%3a%2f%2f");
        if let Some(new) = new(host, in_uri) {
            out.push_str(&text[copied..at]);
            out.push_str(&new);
            copied = at + host.len();
        }
        at = end;
    }
    (copied > 0).then(|| out + &text[copied..])
}

/// The alphabet of RFC 4648 §6 in lower case.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// RFC 4648 §6 without padding, in lower case.
fn base32(octets: &[u8]) -> String {
    let mut out = String::with_capacity(octets.len().div_ceil(5) * 8);
    let (mut held, mut count) = (0u32, 0);
    for octet in octets {
        held = held << 8 | u32::from(*octet);
        count += 8;
        while count >= 5 {
            count -= 5;
            out.push(char::from(BASE32[(held >> count) as usize & 31]));
        }
        held &= (1 << count) - 1;
    }
    if count > 0 {
        out.push(char::from(BASE32[(held << (5 - count)) as usize & 31]));
    }
    out
}

fn from_base32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut held, mut count) = (0u32, 0);
    for c in text.bytes() {
        let value = BASE32.iter().position(|b| *b == c)?;
        held = held << 5 | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((held >> count) as u8);
        }
        held &= (1 << count) - 1;
    }
    Some(out)
}

#[cfg(test)]
#[path = "topology_tests.rs"]
mod tests;
