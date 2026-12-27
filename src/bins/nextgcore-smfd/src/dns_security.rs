//! What a UE needs to ask the EASDF over TLS or DTLS (#3423, TS 33.501 Annex P.2): the
//! "DNS server security information" of TS 24.008 §10.5.6.3, from the EASDF to the UE.

use base64::Engine as _;

/// "DNS server security information indicator" from the UE, and "DNS server security
/// information with length of two octets" to it.
const SECURITY_INFORMATION: u16 = 0x0031;
/// "DNS server security protocol support".
const PROTOCOL_SUPPORT: u16 = 0x0039;
/// The containers from the UE whose length has two octets.
const LONG: [u16; 4] = [0x0041, 0x0051, 0x0056, 0x0061];
/// The most that a session gets, in octets: room for a certificate or two.
const LONGEST: usize = 8_192;

/// What the UE says in its request (TS 24.501 §6.4.1.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Support {
    /// It takes the information.
    indicated: bool,
    /// The protocols that it named: 1 is TLS and 2 is DTLS. None named: both.
    protocols: Vec<u8>,
}

impl Support {
    /// From the Extended protocol configuration options of the request.
    pub(crate) fn of(options: Option<&[u8]>) -> Self {
        let mut support = Self::default();
        // After the octet with the configuration protocol.
        let mut rest = options.and_then(|o| o.get(1..)).unwrap_or_default();
        while let [a, b, after @ ..] = rest {
            let id = u16::from_be_bytes([*a, *b]);
            let (length, after) = match after {
                [high, low, after @ ..] if LONG.contains(&id) => {
                    (u16::from_be_bytes([*high, *low]).into(), after)
                }
                [length, after @ ..] if !LONG.contains(&id) => (usize::from(*length), after),
                _ => break,
            };
            let Some((contents, after)) = after.split_at_checked(length) else {
                break;
            };
            match (id, contents) {
                (SECURITY_INFORMATION, _) => support.indicated = true,
                (PROTOCOL_SUPPORT, [protocol, ..]) => support.protocols.push(*protocol),
                _ => {}
            }
            rest = after;
        }
        support
    }

    /// Whether the UE can use the protocol type `value` of the information: 0 for TLS and 1
    /// for DTLS.
    fn takes(&self, value: u8) -> bool {
        self.protocols.is_empty()
            || self
                .protocols
                .iter()
                .any(|p| p.checked_sub(1) == Some(value))
    }
}

/// The contents of `container`, a base64 text with one whole container (TS 29.502
/// §6.1.6.3.2): the type of the parameter and its value.
fn contents(container: &str) -> Option<Vec<u8>> {
    let whole = base64::engine::general_purpose::STANDARD.decode(container);
    let whole = whole.ok()?;
    let [a, b, high, low, contents @ ..] = whole.as_slice() else {
        return None;
    };
    let is_whole = u16::from_be_bytes([*a, *b]) == SECURITY_INFORMATION
        && usize::from(u16::from_be_bytes([*high, *low])) == contents.len();
    (is_whole && !contents.is_empty()).then(|| contents.to_vec())
}

/// The `dnsSecurityInfo` of a `DnsContextCreatedData`. One that cannot be read is not used in
/// part: the UE could ask in a way that the EASDF does not answer.
pub(crate) fn of_easdf(created: &serde_json::Value) -> Vec<String> {
    let Some(info) = created["dnsSecurityInfo"].as_array() else {
        return Vec::new();
    };
    let read: Option<Vec<String>> = info
        .iter()
        .map(|c| {
            c.as_str()
                .filter(|c| contents(c).is_some())
                .map(String::from)
        })
        .collect();
    let length = |all: &Vec<String>| all.iter().map(String::len).sum::<usize>();
    let read = read.filter(|all| length(all) <= LONGEST);
    read.unwrap_or_else(|| {
        log::warn!("the EASDF gave DNS security information that cannot be used: the UE gets none");
        Vec::new()
    })
}

/// The containers for a UE with `support`, none when it did not ask, or takes none of the
/// protocols of the EASDF.
pub(crate) fn for_ue(info: &[String], support: &Support) -> Vec<u8> {
    if !support.indicated {
        return Vec::new();
    }
    let all: Vec<Vec<u8>> = info.iter().filter_map(|c| contents(c)).collect();
    // Type 0 is the protocol.
    let protocol = |c: &Vec<u8>| (c[0] == 0).then(|| c.get(1).copied()).flatten();
    let named: Vec<u8> = all.iter().filter_map(protocol).collect();
    if !named.is_empty() && !named.iter().any(|p| support.takes(*p)) {
        return Vec::new();
    }
    let usable = all
        .iter()
        .filter(|c| protocol(c).is_none_or(|p| support.takes(p)));
    let mut containers = Vec::new();
    for contents in usable {
        containers.extend(SECURITY_INFORMATION.to_be_bytes());
        containers.extend((contents.len() as u16).to_be_bytes());
        containers.extend(contents);
    }
    containers
}
