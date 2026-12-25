//! The EDNS Client Subnet option (ECS, RFC 7871) of the queries that go on to a DNS server and
//! of their responses.
//!
//! The option tells the server where the client is. TS 29.556 §5.2.3.4.1: a query gets the
//! option that its DNS rule asks for, and never the one of the UE. A response gets back what
//! the UE had sent, or none.

use std::net::IpAddr;

use crate::dns_wire::{parse_head, qtype, read_rr, ParseError};

/// The option code of ECS.
const ECS: u16 = 8;

/// The largest UDP answer for a client without EDNS. An OPT record that is added on behalf of
/// such a client must not ask for more.
const PAYLOAD_WITHOUT_EDNS: u16 = 512;

/// An address with the number of its bits that count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientSubnet {
    address: IpAddr,
    source: u8,
    /// Only in a response: the bits that the answer is for.
    scope: u8,
}

impl ClientSubnet {
    /// `None` when `source` is longer than the address. The bits behind it are cleared: they
    /// must not leave the network (RFC 7871 §6).
    pub fn new(address: IpAddr, source: u8) -> Option<Self> {
        let address = match address {
            IpAddr::V4(a) => {
                let keep = u32::MAX.checked_shl(32u32.checked_sub(source.into())?);
                IpAddr::V4((u32::from(a) & keep.unwrap_or(0)).into())
            }
            IpAddr::V6(a) => {
                let keep = u128::MAX.checked_shl(128u32.checked_sub(source.into())?);
                IpAddr::V6((u128::from(a) & keep.unwrap_or(0)).into())
            }
        };
        Some(Self {
            address,
            source,
            scope: 0,
        })
    }

    fn octets(address: IpAddr) -> (u16, Vec<u8>) {
        match address {
            IpAddr::V4(a) => (1, a.octets().to_vec()),
            IpAddr::V6(a) => (2, a.octets().to_vec()),
        }
    }

    /// The data of the option.
    pub fn encode(&self) -> Vec<u8> {
        let (family, mut octets) = Self::octets(self.address);
        octets.truncate(usize::from(self.source).div_ceil(8));
        let mut out = family.to_be_bytes().to_vec();
        out.extend([self.source, self.scope]);
        out.extend(octets);
        out
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let (head, short) = data.split_at_checked(4)?;
        let address: IpAddr = match (head[0], head[1]) {
            (0, 1) => {
                let mut octets = [0; 4];
                octets.get_mut(..short.len())?.copy_from_slice(short);
                octets.into()
            }
            (0, 2) => {
                let mut octets = [0; 16];
                octets.get_mut(..short.len())?.copy_from_slice(short);
                octets.into()
            }
            _ => return None,
        };
        let scope = head[3];
        Self::new(address, head[2]).map(|subnet| Self { scope, ..subnet })
    }

    /// As the `EcsOption` of TS 29.556 in a report.
    pub fn report(&self) -> serde_json::Value {
        let mut option = self.instruction();
        option["scopePrefixLength"] = serde_json::json!(self.scope);
        option
    }

    /// As the `EcsOption` of a DNS rule.
    pub fn instruction(&self) -> serde_json::Value {
        let kind = if self.address.is_ipv4() {
            "ipv4Addr"
        } else {
            "ipv6Addr"
        };
        serde_json::json!({
            "sourcePrefixLength": self.source,
            "ipAddr": { kind: self.address },
        })
    }
}

/// The OPT record of a message.
struct Opt {
    /// Where the record starts, and how many additional records are before it.
    start: usize,
    before: u16,
    /// Its CLASS and TTL, as they are.
    fixed: [u8; 6],
    options: Vec<(u16, Vec<u8>)>,
    /// Where the record ends.
    end: usize,
}

fn find_opt(message: &[u8]) -> Result<Option<Opt>, ParseError> {
    let (_, mut pos, [answers, authorities, additionals]) = parse_head(message)?;
    for _ in 0..u32::from(answers) + u32::from(authorities) {
        read_rr(message, &mut pos)?;
    }
    let mut found = None;
    for before in 0..additionals {
        let start = pos;
        let (_, rr_type, class, ttl, rdata) = read_rr(message, &mut pos)?;
        if rr_type != qtype::OPT {
            continue;
        }
        if found.is_some() {
            return Err(ParseError::SecondOpt);
        }
        let mut options = Vec::new();
        let mut rest = rdata;
        while let Some((&[c0, c1, l0, l1], tail)) = rest.split_first_chunk::<4>() {
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let (data, tail) = tail.split_at_checked(len).ok_or(ParseError::Truncated)?;
            options.push((u16::from_be_bytes([c0, c1]), data.to_vec()));
            rest = tail;
        }
        let mut fixed = [0; 6];
        fixed[..2].copy_from_slice(&class.to_be_bytes());
        fixed[2..].copy_from_slice(&ttl.to_be_bytes());
        found = Some(Opt {
            start,
            before,
            fixed,
            options,
            end: pos,
        });
    }
    Ok(found)
}

/// The ECS option in `message`, as it is there.
fn option_of(message: &[u8]) -> Option<Vec<u8>> {
    let options = find_opt(message).ok()??.options;
    options.into_iter().find(|(c, _)| *c == ECS).map(|(_, d)| d)
}

/// The ECS option of a response, for the report.
pub fn subnet_of(message: &[u8]) -> Option<ClientSubnet> {
    ClientSubnet::decode(&option_of(message)?)
}

/// `message` with `ecs` as its only ECS option, and without an OPT record unless `opt`. A
/// message that is so already comes back octet for octet.
fn rewrite(message: &[u8], opt: bool, ecs: Option<Vec<u8>>) -> Result<Vec<u8>, ParseError> {
    let found = find_opt(message)?;
    let (start, before, fixed, mut options) = match found {
        Some(old) => {
            let present: Vec<_> = old.options.iter().filter(|(c, _)| *c == ECS).collect();
            let same = match (&ecs, present.as_slice()) {
                (None, []) => true,
                (Some(new), [(_, old)]) => new == old,
                _ => false,
            };
            if opt && same {
                return Ok(message.to_vec());
            }
            if old.end != message.len() {
                // The records behind it may refer to names by their offset, which changes. They
                // are additional information, and a response is complete without them.
                log::debug!("DNS records behind the OPT record are left out");
            }
            (old.start, old.before, old.fixed, old.options)
        }
        None if ecs.is_none() || !opt => return Ok(message.to_vec()),
        None => {
            let [size0, size1] = PAYLOAD_WITHOUT_EDNS.to_be_bytes();
            let additionals = u16::from_be_bytes([message[10], message[11]]);
            let fixed = [size0, size1, 0, 0, 0, 0];
            (message.len(), additionals, fixed, Vec::new())
        }
    };
    let mut out = message[..start].to_vec();
    let mut count = before;
    if opt {
        options.retain(|(code, _)| *code != ECS);
        options.extend(ecs.map(|data| (ECS, data)));
        let mut rdata = Vec::new();
        for (code, data) in options {
            rdata.extend(code.to_be_bytes());
            rdata.extend(len_of(&data)?);
            rdata.extend(data);
        }
        out.push(0);
        out.extend(qtype::OPT.to_be_bytes());
        out.extend(fixed);
        out.extend(len_of(&rdata)?);
        out.extend(rdata);
        count = count.checked_add(1).ok_or(ParseError::Truncated)?;
    }
    out[10..12].copy_from_slice(&count.to_be_bytes());
    Ok(out)
}

fn len_of(data: &[u8]) -> Result<[u8; 2], ParseError> {
    let len = u16::try_from(data.len()).map_err(|_| ParseError::Truncated)?;
    Ok(len.to_be_bytes())
}

/// The query of a UE as it goes to a DNS server.
pub fn for_server(query: &[u8], ecs: Option<ClientSubnet>) -> Result<Vec<u8>, ParseError> {
    let has_opt = find_opt(query)?.is_some();
    rewrite(query, has_opt || ecs.is_some(), ecs.map(|e| e.encode()))
}

/// The response of the DNS server as it goes to the UE that sent `query`, in at most `limit`
/// octets when that is possible. One that cannot be read is passed on as it is.
pub fn for_ue(response: Vec<u8>, query: &[u8], limit: usize) -> Vec<u8> {
    let has_opt = matches!(find_opt(query), Ok(Some(_)));
    let ecs = option_of(query);
    let back = |ecs| rewrite(&response, has_opt, ecs);
    match back(ecs) {
        Ok(out) if out.len() <= limit => out,
        // The option of the UE makes it too long: it can do without.
        Ok(_) => back(None).unwrap_or(response),
        Err(e) => {
            log::debug!("a DNS response cannot be read ({e:?}); relayed as is");
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &[u8] = b"\x03app\x01a\x00";

    /// A message with one question, `answer` as its records, and these additional records.
    fn message(flags: u16, additional: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x33, 0x29];
        out.extend(flags.to_be_bytes());
        out.extend([0, 1, 0, 0, 0, 0, 0, additional.len() as u8]);
        out.extend(NAME);
        out.extend([0, 1, 0, 1]);
        out.extend(additional.concat());
        out
    }

    fn opt(options: &[(u16, &[u8])]) -> Vec<u8> {
        let mut rdata = Vec::new();
        for (code, data) in options {
            rdata.extend(code.to_be_bytes());
            rdata.extend((data.len() as u16).to_be_bytes());
            rdata.extend(*data);
        }
        // Payload size 1232, DO set.
        let mut out = vec![0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0];
        out.extend((rdata.len() as u16).to_be_bytes());
        out.extend(rdata);
        out
    }

    /// An A record whose name is a pointer to `offset`.
    fn record(offset: u8) -> Vec<u8> {
        vec![0xc0, offset, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]
    }

    const COOKIE: (u16, &[u8]) = (10, b"12345678");
    const OF_UE: &[u8] = &[0, 1, 32, 0, 10, 45, 0, 2];

    fn subnet(address: &str, source: u8) -> ClientSubnet {
        ClientSubnet::new(address.parse().unwrap(), source).unwrap()
    }

    /// RFC 7871 §6: only the octets that count, and the bits behind the prefix are zero.
    #[test]
    fn the_option_is_as_long_as_its_prefix_3329() {
        assert_eq!(
            subnet("10.60.255.7", 20).encode(),
            [0, 1, 20, 0, 10, 60, 240]
        );
        assert_eq!(subnet("10.60.0.7", 0).encode(), [0, 1, 0, 0]);
        assert_eq!(
            subnet("10.60.0.7", 32).encode(),
            [0, 1, 32, 0, 10, 60, 0, 7]
        );
        assert_eq!(
            subnet("2001:db8::1", 33).encode(),
            [0, 2, 33, 0, 0x20, 0x01, 0x0d, 0xb8, 0]
        );
        assert!(ClientSubnet::new("10.0.0.1".parse().unwrap(), 33).is_none());
        let two = message(0x0100, &[opt(&[]), opt(&[(ECS, OF_UE)])]);
        assert_eq!(for_server(&two, None), Err(ParseError::SecondOpt));
        for bad in [
            &[0, 1, 24][..],
            &[0, 3, 0, 0],
            &[0, 1, 32, 0, 1, 2, 3, 4, 5],
        ] {
            assert_eq!(ClientSubnet::decode(bad), None);
        }
    }

    /// What the UE says of its subnet does not leave the network; the other options stay.
    #[test]
    fn a_query_goes_on_without_the_option_of_the_ue_3329() {
        let query = message(0x0100, &[opt(&[COOKIE, (ECS, OF_UE)])]);
        assert_eq!(
            for_server(&query, None),
            Ok(message(0x0100, &[opt(&[COOKIE])]))
        );
        let asked = subnet("10.60.0.0", 24);
        let data = asked.encode();
        assert_eq!(
            for_server(&query, Some(asked)),
            Ok(message(0x0100, &[opt(&[COOKIE, (ECS, &data)])]))
        );
        // Nothing to change.
        for query in [message(0x0100, &[]), message(0x0100, &[opt(&[COOKIE])])] {
            assert_eq!(for_server(&query, None), Ok(query));
        }
    }

    /// A UE without EDNS: the record that is added asks for no more than it can take, and the
    /// response comes back without one (RFC 6891 §6.1.1).
    #[test]
    fn a_ue_without_edns_does_not_see_the_option_3329() {
        let query = message(0x0100, &[]);
        let sent = for_server(&query, Some(subnet("10.60.0.0", 16))).unwrap();
        let mut added = vec![0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 10];
        added.extend([0, 8, 0, 6, 0, 1, 16, 0, 10, 60]);
        assert_eq!(sent, message(0x0100, &[added]));

        let response = message(
            0x8180,
            &[record(12), opt(&[(ECS, &[0, 1, 16, 16, 10, 60])])],
        );
        assert_eq!(
            for_ue(response, &query, 512),
            message(0x8180, &[record(12)])
        );
    }

    /// The UE gets back the option that it sent, if there is room for it, or none.
    #[test]
    fn a_response_has_the_option_of_the_ue_or_none_3329() {
        let scoped = &[0, 1, 24, 24, 10, 60, 0][..];
        let response = message(0x8180, &[opt(&[(ECS, scoped), COOKIE])]);
        assert_eq!(
            subnet_of(&response).unwrap().report(),
            serde_json::json!({
                "sourcePrefixLength": 24, "scopePrefixLength": 24,
                "ipAddr": { "ipv4Addr": "10.60.0.0" },
            })
        );
        let with = message(0x0100, &[opt(&[(ECS, OF_UE)])]);
        let back = message(0x8180, &[opt(&[COOKIE, (ECS, OF_UE)])]);
        assert_eq!(for_ue(response.clone(), &with, 512), back);
        let none = message(0x8180, &[opt(&[COOKIE])]);
        assert_eq!(for_ue(response.clone(), &with, back.len() - 1), none);
        let without = message(0x0100, &[opt(&[])]);
        assert_eq!(for_ue(response, &without, 512), none);
    }

    /// Records behind the OPT record are left out: their names may point to what has moved.
    #[test]
    fn records_behind_the_opt_record_are_left_out_3329() {
        let query = message(0x0100, &[opt(&[])]);
        let scoped = &[0, 1, 24, 24, 10, 60, 0][..];
        let response = message(0x8180, &[record(12), opt(&[(ECS, scoped)]), record(60)]);
        assert_eq!(
            for_ue(response, &query, 512),
            message(0x8180, &[record(12), opt(&[])])
        );
        // Not when nothing moves, and not when it cannot be read.
        let same = message(0x8180, &[opt(&[]), record(12)]);
        assert_eq!(for_ue(same.clone(), &query, 512), same);
        let mut broken = message(0x8180, &[opt(&[(ECS, scoped)])]);
        broken.pop();
        assert_eq!(for_ue(broken.clone(), &query, 512), broken);
    }
}
