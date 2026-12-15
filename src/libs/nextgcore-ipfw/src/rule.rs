//! IPFW rule compilation and encoding

use crate::types::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Compile a flow description string into an IPFW rule
///
/// Flow description format:
/// `permit out <proto> from <src_addr> [<src_port>] to <dst_addr> [<dst_port>]`
///
/// Examples:
/// - `permit out ip from any to any`
/// - `permit out 17 from 10.0.0.1 to 192.168.1.1 80`
/// - `permit out ip from 2001:db8::1/64 to any`
pub fn compile_rule(flow_description: &str) -> IpfwResult<IpfwRule> {
    let mut rule = IpfwRule::new();
    let tokens: Vec<&str> = flow_description.split_whitespace().collect();

    if tokens.is_empty() {
        return Err(IpfwError::InvalidSyntax(
            "Empty flow description".to_string(),
        ));
    }

    // Check for "permit" keyword
    if tokens.first() != Some(&"permit") {
        return Err(IpfwError::MissingKeyword("permit".to_string()));
    }

    // Check for "out" keyword
    if tokens.get(1) != Some(&"out") {
        return Err(IpfwError::MissingKeyword("out".to_string()));
    }

    // Parse protocol
    let proto_idx = 2;
    if let Some(&proto_str) = tokens.get(proto_idx) {
        rule.proto = parse_protocol(proto_str)?;
    } else {
        return Err(IpfwError::InvalidSyntax("Missing protocol".to_string()));
    }

    // "from" right after the protocol, then "to" after the source: a description
    // with "to" first used to panic slicing the source tokens (#2394).
    let from_idx = 3;
    if tokens.get(from_idx) != Some(&"from") {
        return Err(IpfwError::MissingKeyword("from".to_string()));
    }
    let Some(to_idx) = tokens
        .iter()
        .skip(from_idx + 1)
        .position(|&t| t == "to")
        .map(|i| i + from_idx + 1)
    else {
        return Err(IpfwError::MissingKeyword("to".to_string()));
    };

    // Parse source address and port
    let src_tokens: Vec<&str> = tokens[from_idx + 1..to_idx].to_vec();
    parse_address_port(&src_tokens, &mut rule, true)?;

    // Parse destination address and port
    let dst_tokens: Vec<&str> = tokens[to_idx + 1..].to_vec();
    parse_address_port(&dst_tokens, &mut rule, false)?;

    Ok(rule)
}

/// The most rules one flow description with port lists compiles to
/// ([`compile_rules`]).
pub const MAX_RULES_PER_FLOW_DESCRIPTION: usize = 64;

/// Compile a flow description whose source or destination ports may be a LIST
/// into the IPFW rules it stands for: a packet matches it when it matches any.
///
/// TS 29.212 §5.4.2 encodes the Flow-Description as an IPFilterRule complying
/// with IETF RFC 6733, whose `ports` are a comma-separated list of ports and
/// port ranges (§4.3.1). An [`IpfwRule`] holds one port range per direction, so
/// "permit out 17 from 198.51.100.1 5000,6000-7000 to assigned" compiles to two
/// rules, one per range, and a list on both sides to every pair. More than
/// [`MAX_RULES_PER_FLOW_DESCRIPTION`] is an error, never a partial set. A
/// description with no list is [`compile_rule`]'s one rule.
pub fn compile_rules(flow_description: &str) -> IpfwResult<Vec<IpfwRule>> {
    let tokens: Vec<&str> = flow_description.split_whitespace().collect();
    // The port token of a side: the one after its address, before "to" or the end.
    let to_idx = tokens
        .iter()
        .skip(4)
        .position(|&t| t == "to")
        .map(|i| i + 4);
    let src_port = to_idx.filter(|&to| to == 6).map(|_| 5);
    let dst_port = to_idx.filter(|&to| tokens.len() == to + 3).map(|to| to + 2);
    let ports_of = |idx: Option<usize>| -> Vec<&str> {
        match idx {
            Some(i) => tokens[i].split(',').collect(),
            None => vec![""],
        }
    };
    let (srcs, dsts) = (ports_of(src_port), ports_of(dst_port));
    if srcs.len() * dsts.len() > MAX_RULES_PER_FLOW_DESCRIPTION {
        return Err(IpfwError::InvalidPort(format!(
            "{} port combinations, more than {MAX_RULES_PER_FLOW_DESCRIPTION}",
            srcs.len() * dsts.len()
        )));
    }
    let mut rules = Vec::with_capacity(srcs.len() * dsts.len());
    for src in &srcs {
        for dst in &dsts {
            let mut one = tokens.clone();
            if let Some(i) = src_port {
                one[i] = src;
            }
            if let Some(i) = dst_port {
                one[i] = dst;
            }
            // An empty list entry ("5000,,6000", "5000,") is an empty port
            // token, which `compile_rule` refuses.
            if one.contains(&"") {
                return Err(IpfwError::InvalidPort(flow_description.to_string()));
            }
            rules.push(compile_rule(&one.join(" "))?);
        }
    }
    Ok(rules)
}

/// Parse protocol string
fn parse_protocol(proto: &str) -> IpfwResult<u8> {
    match proto.to_lowercase().as_str() {
        "ip" => Ok(0),
        "icmp" => Ok(1),
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmpv6" | "ipv6-icmp" => Ok(58),
        _ => {
            // Try to parse as number
            proto
                .parse::<u8>()
                .map_err(|_| IpfwError::InvalidProtocol(proto.to_string()))
        }
    }
}

/// Parse address and optional port
fn parse_address_port(tokens: &[&str], rule: &mut IpfwRule, is_src: bool) -> IpfwResult<()> {
    if tokens.is_empty() {
        return Err(IpfwError::InvalidSyntax("Missing address".to_string()));
    }

    let addr_str = tokens[0];

    // Handle "any" or "assigned"
    if addr_str == "any" || addr_str == "assigned" {
        // No address specified
    } else {
        // Parse address (with optional prefix)
        parse_address(addr_str, rule, is_src)?;
    }

    // Parse optional port
    if tokens.len() > 1 {
        parse_port(tokens[1], rule, is_src)?;
    }

    // TS 29.212 §5.4.2: an address and an optional port or port range, and "No
    // 'options' shall be used". Anything more was ignored, so the rule matched
    // more than the description says (#2394).
    if let Some(extra) = tokens.get(2) {
        return Err(IpfwError::InvalidSyntax(format!(
            "unexpected '{extra}' after the {} port (TS 29.212 §5.4.2: no options)",
            if is_src { "source" } else { "destination" }
        )));
    }

    Ok(())
}

/// Parse IP address (IPv4 or IPv6, with optional prefix)
fn parse_address(addr_str: &str, rule: &mut IpfwRule, is_src: bool) -> IpfwResult<()> {
    // Check for prefix notation
    let (addr_part, prefix_len) = if let Some(idx) = addr_str.find('/') {
        let prefix: u8 = addr_str[idx + 1..]
            .parse()
            .map_err(|_| IpfwError::InvalidAddress(addr_str.to_string()))?;
        (&addr_str[..idx], Some(prefix))
    } else {
        (addr_str, None)
    };

    // Try IPv4 first
    if let Ok(ipv4) = Ipv4Addr::from_str(addr_part) {
        let prefix = prefix_len.unwrap_or(32);
        if prefix > 32 {
            return Err(IpfwError::InvalidAddress(addr_str.to_string()));
        }
        let addr_mask = IpAddrMask::from_ipv4(ipv4, prefix);

        if is_src {
            rule.ipv4_src = true;
            rule.ip.src = addr_mask;
        } else {
            rule.ipv4_dst = true;
            rule.ip.dst = addr_mask;
        }
        return Ok(());
    }

    // Try IPv6
    if let Ok(ipv6) = Ipv6Addr::from_str(addr_part) {
        let prefix = prefix_len.unwrap_or(128);
        if prefix > 128 {
            return Err(IpfwError::InvalidAddress(addr_str.to_string()));
        }
        let addr_mask = IpAddrMask::from_ipv6(ipv6, prefix);

        if is_src {
            rule.ipv6_src = true;
            rule.ip.src = addr_mask;
        } else {
            rule.ipv6_dst = true;
            rule.ip.dst = addr_mask;
        }
        return Ok(());
    }

    Err(IpfwError::InvalidAddress(addr_str.to_string()))
}

/// Parse port or port range
fn parse_port(port_str: &str, rule: &mut IpfwRule, is_src: bool) -> IpfwResult<()> {
    let port_range = if let Some(idx) = port_str.find('-') {
        // Port range
        let low: u16 = port_str[..idx]
            .parse()
            .map_err(|_| IpfwError::InvalidPort(port_str.to_string()))?;
        let high: u16 = port_str[idx + 1..]
            .parse()
            .map_err(|_| IpfwError::InvalidPort(port_str.to_string()))?;
        if low > high {
            return Err(IpfwError::InvalidPort(port_str.to_string()));
        }
        PortRange::range(low, high)
    } else {
        // Single port
        let port: u16 = port_str
            .parse()
            .map_err(|_| IpfwError::InvalidPort(port_str.to_string()))?;
        PortRange::single(port)
    };

    if is_src {
        rule.port.src = port_range;
    } else {
        rule.port.dst = port_range;
    }

    Ok(())
}

/// Encode an IPFW rule into a flow description string
pub fn encode_flow_description(rule: &IpfwRule) -> IpfwResult<String> {
    let mut parts = vec!["permit out".to_string()];

    // Protocol
    if rule.proto == 0 {
        parts.push("ip".to_string());
    } else {
        parts.push(rule.proto.to_string());
    }

    // Source
    parts.push("from".to_string());
    parts.push(encode_address_port(rule, true));

    // Destination
    parts.push("to".to_string());
    parts.push(encode_address_port(rule, false));

    Ok(parts.join(" "))
}

/// Encode address and port for flow description
fn encode_address_port(rule: &IpfwRule, is_src: bool) -> String {
    let mut result = String::new();

    let (has_ipv4, has_ipv6, addr_mask, port_range) = if is_src {
        (rule.ipv4_src, rule.ipv6_src, &rule.ip.src, &rule.port.src)
    } else {
        (rule.ipv4_dst, rule.ipv6_dst, &rule.ip.dst, &rule.port.dst)
    };

    // Address
    if has_ipv4 {
        let addr = Ipv4Addr::from(addr_mask.addr[0]);
        let prefix = count_prefix_bits(&addr_mask.mask, IPV4_BITLEN);

        if prefix == 0 {
            result.push_str(if is_src { "any" } else { "assigned" });
        } else if prefix == 32 {
            result.push_str(&addr.to_string());
        } else {
            result.push_str(&format!("{addr}/{prefix}"));
        }
    } else if has_ipv6 {
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let bytes = addr_mask.addr[i].to_be_bytes();
            octets[i * 4..i * 4 + 4].copy_from_slice(&bytes);
        }
        let addr = Ipv6Addr::from(octets);
        let prefix = count_prefix_bits(&addr_mask.mask, IPV6_BITLEN);

        if prefix == 0 {
            result.push_str(if is_src { "any" } else { "assigned" });
        } else if prefix == 128 {
            result.push_str(&addr.to_string());
        } else {
            result.push_str(&format!("{addr}/{prefix}"));
        }
    } else {
        result.push_str(if is_src { "any" } else { "assigned" });
    }

    // Port
    if !port_range.is_empty() {
        if port_range.is_single() {
            result.push_str(&format!(" {}", port_range.low));
        } else {
            result.push_str(&format!(" {}-{}", port_range.low, port_range.high));
        }
    }

    result
}

/// Count contiguous prefix bits in a mask
fn count_prefix_bits(mask: &[u32; 4], max_bits: usize) -> u32 {
    let mut count = 0u32;
    let num_words = max_bits.div_ceil(32);

    for i in 0..num_words {
        let word = u32::from_be(mask[i]);
        if word == 0xFFFFFFFF {
            count += 32;
        } else if word == 0 {
            break;
        } else {
            // Count leading ones
            count += word.leading_ones();
            break;
        }
    }

    count.min(max_bits as u32)
}

/// Calculate contiguous mask bits (same as C contigmask function)
pub fn contigmask(mask: &[u8], len: usize) -> i32 {
    let mut count = 0i32;
    let mut found_zero = false;

    for i in 0..len {
        let byte_idx = i / 8;
        let bit_idx = 7 - (i % 8);

        if byte_idx >= mask.len() {
            break;
        }

        let bit = (mask[byte_idx] >> bit_idx) & 1;

        if bit == 1 {
            if found_zero {
                // Non-contiguous mask
                return -1;
            }
            count += 1;
        } else {
            found_zero = true;
        }
    }

    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_protocol() {
        assert_eq!(parse_protocol("ip").unwrap(), 0);
        assert_eq!(parse_protocol("tcp").unwrap(), 6);
        assert_eq!(parse_protocol("udp").unwrap(), 17);
        assert_eq!(parse_protocol("17").unwrap(), 17);
    }

    #[test]
    fn test_contigmask() {
        // /24 mask
        let mask = [0xFF, 0xFF, 0xFF, 0x00];
        assert_eq!(contigmask(&mask, 32), 24);

        // /32 mask
        let mask = [0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(contigmask(&mask, 32), 32);

        // /0 mask
        let mask = [0x00, 0x00, 0x00, 0x00];
        assert_eq!(contigmask(&mask, 32), 0);
    }

    /// #2394: TS 29.212 §5.4.2 grammar. A description outside it is an error, never a
    /// rule matching more than it says, nor a panic.
    #[test]
    fn a_description_outside_ts_29_212_does_not_compile_2394() {
        for fd in [
            // "to" before "from": slicing the source tokens panicked.
            "permit out 17 to assigned from 198.51.100.1",
            "permit out 17 to assigned 5000 from 198.51.100.1",
            // A token between the protocol and "from".
            "permit out 17 x from 198.51.100.1 to assigned",
            // Options (§5.4.2: "No 'options' shall be used"), on either side.
            "permit out 6 from 198.51.100.1 to assigned established",
            "permit out 6 from 198.51.100.1 5000 to assigned 6000 setup",
            "permit out 17 from 198.51.100.1 5000 frag to assigned",
            // A port list is several rules: `compile_rules`, not this one rule.
            "permit out 17 from 198.51.100.1 5000,5002 to assigned",
            // No address after "to".
            "permit out 17 from 198.51.100.1 to",
            // A prefix longer than the address, an empty port range: they were read
            // as a /32 and as a range matching no port.
            "permit out 17 from 198.51.100.1/33 to assigned",
            "permit out 17 from 2001:db8::/129 to assigned",
            "permit out 17 from 198.51.100.1 6000-5000 to assigned",
        ] {
            assert!(compile_rule(fd).is_err(), "{fd}");
        }
    }

    /// #2394 follow-up: an RFC 6733 port list compiles to one rule per port or
    /// range, on either side and on both (every pair); each rule is exactly one
    /// of them, so together they match the list and nothing more.
    #[test]
    fn a_port_list_compiles_to_one_rule_per_entry_2394() {
        let ports = |fd: &str| -> Vec<((u16, u16), (u16, u16))> {
            compile_rules(fd)
                .unwrap()
                .iter()
                .map(|r| {
                    (
                        (r.port.src.low, r.port.src.high),
                        (r.port.dst.low, r.port.dst.high),
                    )
                })
                .collect()
        };
        assert_eq!(
            ports("permit out 17 from 198.51.100.1 5000,6000-7000 to assigned"),
            vec![((5000, 5000), (0, 0)), ((6000, 7000), (0, 0))]
        );
        assert_eq!(
            ports("permit out 6 from any to 10.45.0.1 80,443"),
            vec![((0, 0), (80, 80)), ((0, 0), (443, 443))]
        );
        assert_eq!(
            ports("permit out 17 from 198.51.100.1 1,2 to assigned 3,4-5"),
            vec![
                ((1, 1), (3, 3)),
                ((1, 1), (4, 5)),
                ((2, 2), (3, 3)),
                ((2, 2), (4, 5))
            ]
        );
        // Everything but the ports is the description's, in every rule.
        let rules = compile_rules("permit out 17 from 198.51.100.0/24 1,2 to assigned").unwrap();
        let single = compile_rule("permit out 17 from 198.51.100.0/24 1 to assigned").unwrap();
        assert_eq!(
            (rules[0].proto, rules[0].ip.src.addr, rules[0].ip.src.mask),
            (single.proto, single.ip.src.addr, single.ip.src.mask)
        );
        assert_eq!(
            (rules[1].proto, rules[1].ip.src.addr, rules[1].ip.src.mask),
            (single.proto, single.ip.src.addr, single.ip.src.mask)
        );
        // No list: compile_rule's one rule.
        assert_eq!(
            ports("permit out 17 from any 5000 to assigned 6000").len(),
            1
        );
        assert_eq!(ports("permit out ip from any to assigned").len(), 1);
    }

    /// A malformed list entry, or more combinations than the cap, is an error,
    /// never a partial set of rules.
    #[test]
    fn a_malformed_or_oversized_port_list_does_not_compile_2394() {
        for fd in [
            "permit out 17 from 198.51.100.1 5000,,6000 to assigned",
            "permit out 17 from 198.51.100.1 5000, to assigned",
            "permit out 17 from 198.51.100.1 ,5000 to assigned",
            "permit out 17 from 198.51.100.1 5000,x to assigned",
            "permit out 17 from 198.51.100.1 5000,7000-6000 to assigned",
            "permit out 17 from 198.51.100.1 5000,6000 to assigned established",
            "permit out 17 to assigned from 198.51.100.1 5000,6000",
        ] {
            assert!(compile_rules(fd).is_err(), "{fd}");
        }
        let many = (1..=9).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        let fd = format!("permit out 17 from any {many} to assigned {many}");
        assert!(compile_rules(&fd).is_err(), "81 rules");
        let fd = format!(
            "permit out 17 from any 1,2,3,4,5,6,7,8 to assigned {}",
            "1,2,3,4,5,6,7,8"
        );
        assert_eq!(
            compile_rules(&fd).unwrap().len(),
            MAX_RULES_PER_FLOW_DESCRIPTION
        );
    }

    /// The forms TS 29.212 §5.4.2 allows still compile.
    #[test]
    fn a_ts_29_212_description_compiles_2394() {
        for fd in [
            "permit out ip from any to assigned",
            "permit out 17 from 198.51.100.1 to assigned",
            "permit out 17 from 198.51.100.0/24 5000 to assigned",
            "permit out 6 from 2001:db8::1 443 to assigned 1024-65535",
            "permit out 17 from any 5000-5010 to 10.45.0.1 6000",
        ] {
            assert!(compile_rule(fd).is_ok(), "{fd}");
        }
        let r = compile_rule("permit out 17 from 198.51.100.1 5000 to assigned 6000-6010").unwrap();
        assert_eq!((r.port.src.low, r.port.src.high), (5000, 5000));
        assert_eq!((r.port.dst.low, r.port.dst.high), (6000, 6010));
    }

    #[test]
    fn test_count_prefix_bits() {
        let mask = [0xFFFFFF00u32.to_be(), 0, 0, 0];
        assert_eq!(count_prefix_bits(&mask, 32), 24);
    }
}
