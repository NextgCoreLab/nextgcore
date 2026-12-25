//! The MBS IEs of N4mb, between an MB-SMF and an MB-UPF (TS 29.244 §5.34.2,
//! Tables 7.5.2.1-4, 7.5.2.2-4, 7.5.2.3-5, 7.5.2.3-6, 7.5.3.1-3 and 7.5.4.3-4).

use crate::error::{PfcpError, PfcpResult};
use crate::ie::{encode_bytes_ie, encode_u16_ie, encode_u8_ie, IeHeader, IeType, RawIe};
use crate::types::{DestinationInterface, OuterHeaderCreation};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn take<const N: usize>(buf: &mut Bytes) -> PfcpResult<[u8; N]> {
    if buf.remaining() < N {
        return Err(PfcpError::BufferTooShort {
            needed: N,
            available: buf.remaining(),
        });
    }
    let mut out = [0u8; N];
    buf.copy_to_slice(&mut out);
    Ok(out)
}

/// A source specific multicast address: the group packets are sent to and the
/// source they come from. Coded as octets 10 to m of the Multicast Transport
/// Information (§8.2.207): group first, each address behind an octet with its type
/// (2 bits) and length (6 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsmAddress {
    pub group: IpAddr,
    pub source: IpAddr,
}

impl SsmAddress {
    fn encode(&self, buf: &mut BytesMut) {
        for addr in [self.group, self.source] {
            match addr {
                IpAddr::V4(a) => {
                    buf.put_u8(4);
                    buf.put_slice(&a.octets());
                }
                IpAddr::V6(a) => {
                    buf.put_u8((1 << 6) | 16);
                    buf.put_slice(&a.octets());
                }
            }
        }
    }

    fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let mut address = || -> PfcpResult<IpAddr> {
            let [kind] = take::<1>(buf)?;
            match (kind >> 6, kind & 0x3F) {
                (0, 4) => Ok(Ipv4Addr::from(take::<4>(buf)?).into()),
                (1, 16) => Ok(Ipv6Addr::from(take::<16>(buf)?).into()),
                (t, l) => Err(PfcpError::InvalidFormat(format!(
                    "address type {t} with length {l}"
                ))),
            }
        };
        let group = address()?;
        let source = address()?;
        Ok(Self { group, source })
    }
}

/// MBS Session Identifier (IE 305, §8.2.206), without the NID of an SNPN.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MbsSessionIdentifier {
    /// Octets 3 to 8 of the TMGI of TS 24.008 §10.5.6.13: the MBS Service ID, then
    /// MCC and MNC.
    pub tmgi: Option<[u8; 6]>,
    pub ssm: Option<SsmAddress>,
}

impl MbsSessionIdentifier {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8((self.tmgi.is_some() as u8) | ((self.ssm.is_some() as u8) << 1));
        if let Some(tmgi) = &self.tmgi {
            buf.put_slice(tmgi);
        }
        if let Some(ssm) = &self.ssm {
            ssm.encode(buf);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let [flags] = take::<1>(buf)?;
        Ok(Self {
            tmgi: (flags & 1 != 0).then(|| take::<6>(buf)).transpose()?,
            ssm: (flags & 2 != 0)
                .then(|| SsmAddress::decode(buf))
                .transpose()?,
        })
    }
}

/// Multicast Transport Information (IE 306, §8.2.207): the low layer SSM and the
/// Common TEID of the shared N3mb/N19mb tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MulticastTransport {
    pub c_teid: u32,
    pub ssm: SsmAddress,
}

impl MulticastTransport {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(0);
        buf.put_u32(self.c_teid);
        self.ssm.encode(buf);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let [_spare] = take::<1>(buf)?;
        Ok(Self {
            c_teid: u32::from_be_bytes(take::<4>(buf)?),
            ssm: SsmAddress::decode(buf)?,
        })
    }
}

/// Local Ingress Tunnel (IE 308, §8.2.209): the UDP/IP tunnel the media of an MBS
/// session enters the MB-UPF by (N6mb or Nmb9 unicast).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalIngressTunnel {
    /// CHOOSE, only sent by the CP function: the UP function is to assign a UDP port
    /// with an IPv4 (`false`) or an IPv6 (`true`) address.
    Choose { ipv6: bool },
    /// A UDP port with its address.
    Assigned { addr: IpAddr, port: u16 },
}

impl LocalIngressTunnel {
    pub fn encode(&self, buf: &mut BytesMut) {
        match self {
            Self::Choose { ipv6 } => buf.put_u8(0x04 | if *ipv6 { 0x02 } else { 0x01 }),
            Self::Assigned { addr, port } => {
                buf.put_u8(if addr.is_ipv4() { 0x01 } else { 0x02 });
                buf.put_u16(*port);
                match addr {
                    IpAddr::V4(a) => buf.put_slice(&a.octets()),
                    IpAddr::V6(a) => buf.put_slice(&a.octets()),
                }
            }
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let [flags] = take::<1>(buf)?;
        let ipv6 = match flags & 0x03 {
            1 => false,
            2 => true,
            f => {
                return Err(PfcpError::InvalidFormat(format!(
                    "Local Ingress Tunnel with V6/V4 flags {f:#04b}"
                )))
            }
        };
        if flags & 0x04 != 0 {
            return Ok(Self::Choose { ipv6 });
        }
        let port = u16::from_be_bytes(take::<2>(buf)?);
        let addr = if ipv6 {
            Ipv6Addr::from(take::<16>(buf)?).into()
        } else {
            Ipv4Addr::from(take::<4>(buf)?).into()
        };
        Ok(Self::Assigned { addr, port })
    }
}

/// MBS Session N4mb Control Information (IE 300, Table 7.5.2.1-4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct N4mbControlInformation {
    pub session_id: MbsSessionIdentifier,
    /// The Area Session ID of a location dependent MBS service.
    pub area_session_id: Option<u16>,
    /// PLLSSM: the MB-UPF is to allocate a low layer SSM and a C-TEID.
    pub provide_ll_ssm: bool,
    /// JMBSSM: the MB-UPF is to join the SSM of the MBS session.
    pub join_session_ssm: bool,
    /// MBS RESTI: the session replaces one the MB-UPF lost (TS 23.527 §8.2.2).
    pub restoration: bool,
    /// With [`Self::restoration`], the low layer SSM and C-TEID the lost session had
    /// and the MB-UPF is to allocate again.
    pub transport: Option<MulticastTransport>,
}

impl N4mbControlInformation {
    pub fn encode(&self, buf: &mut BytesMut) {
        let mut id = BytesMut::new();
        self.session_id.encode(&mut id);
        encode_bytes_ie(buf, IeType::MbsSessionIdentifier, &id);
        if let Some(area) = self.area_session_id {
            encode_u16_ie(buf, IeType::AreaSessionId, area);
        }
        let flags = (self.provide_ll_ssm as u8)
            | ((self.join_session_ssm as u8) << 1)
            | ((self.restoration as u8) << 2);
        if flags != 0 {
            encode_u8_ie(buf, IeType::MbsN4mbReqFlags, flags);
        }
        if let Some(transport) = &self.transport {
            let mut v = BytesMut::new();
            transport.encode(&mut v);
            encode_bytes_ie(buf, IeType::MulticastTransportInformation, &v);
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let mut session_id = None;
        let mut out = Self::default();
        while buf.remaining() >= IeHeader::LEN {
            let mut ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::MbsSessionIdentifier as u16 => {
                    session_id = Some(MbsSessionIdentifier::decode(&mut ie.data)?);
                }
                t if t == IeType::AreaSessionId as u16 => {
                    out.area_session_id = Some(u16::from_be_bytes(take::<2>(&mut ie.data)?));
                }
                t if t == IeType::MbsN4mbReqFlags as u16 => {
                    let [flags] = take::<1>(&mut ie.data)?;
                    out.provide_ll_ssm = flags & 1 != 0;
                    out.join_session_ssm = flags & 2 != 0;
                    out.restoration = flags & 4 != 0;
                }
                t if t == IeType::MulticastTransportInformation as u16 => {
                    out.transport = Some(MulticastTransport::decode(&mut ie.data)?);
                }
                _ => {}
            }
        }
        out.session_id = session_id
            .ok_or_else(|| PfcpError::MissingMandatoryIe("MBS Session Identifier".to_string()))?;
        Ok(out)
    }
}

/// IP Multicast Addressing Info (IE 188, Table 7.5.2.2-4): the multicast flow a PDR
/// matches. One group, and at most one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpMulticastAddressing {
    pub group: IpAddr,
    pub source: Option<IpAddr>,
}

impl IpMulticastAddressing {
    /// IP Multicast Address (IE 191, §8.2.137) and Source IP Address (IE 192,
    /// §8.2.138): V6 is bit 1 and V4 bit 2 in both.
    pub fn encode(&self, buf: &mut BytesMut) {
        let mut put = |ie_type, addr: IpAddr| {
            let mut v = BytesMut::new();
            match addr {
                IpAddr::V4(a) => {
                    v.put_u8(0x02);
                    v.put_slice(&a.octets());
                }
                IpAddr::V6(a) => {
                    v.put_u8(0x01);
                    v.put_slice(&a.octets());
                }
            }
            encode_bytes_ie(buf, ie_type, &v);
        };
        put(IeType::IpMulticastAddress, self.group);
        if let Some(source) = self.source {
            put(IeType::SourceIpAddress, source);
        }
    }

    /// `None` for what this type does not hold: a range, "any", or several groups or
    /// sources.
    pub fn decode(buf: &mut Bytes) -> PfcpResult<Option<Self>> {
        let mut group = None;
        let mut source = None;
        while buf.remaining() >= IeHeader::LEN {
            let mut ie = RawIe::decode(buf)?;
            let slot = match ie.ie_type {
                t if t == IeType::IpMulticastAddress as u16 => &mut group,
                t if t == IeType::SourceIpAddress as u16 => &mut source,
                _ => continue,
            };
            let [flags] = take::<1>(&mut ie.data)?;
            let addr: IpAddr = match flags & 0x0F {
                0x02 => Ipv4Addr::from(take::<4>(&mut ie.data)?).into(),
                0x01 => Ipv6Addr::from(take::<16>(&mut ie.data)?).into(),
                _ => return Ok(None),
            };
            if slot.replace(addr).is_some() {
                return Ok(None);
            }
        }
        let group =
            group.ok_or_else(|| PfcpError::MissingMandatoryIe("IP Multicast Address".into()))?;
        Ok(Some(Self { group, source }))
    }
}

/// MBS Multicast Parameters (IE 301, Table 7.5.2.3-5) of a FAR that forwards by the
/// low layer SSM (FSSM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbsMulticastParameters {
    pub destination_interface: DestinationInterface,
    pub outer_header_creation: OuterHeaderCreation,
}

impl MbsMulticastParameters {
    pub fn encode(&self, buf: &mut BytesMut) {
        encode_u8_ie(
            buf,
            IeType::DestinationInterface,
            self.destination_interface as u8,
        );
        let mut ohc = BytesMut::new();
        self.outer_header_creation.encode(&mut ohc);
        encode_bytes_ie(buf, IeType::OuterHeaderCreation, &ohc);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let mut destination_interface = None;
        let mut outer_header_creation = None;
        while buf.remaining() >= IeHeader::LEN {
            let mut ie = RawIe::decode(buf)?;
            match ie.ie_type {
                t if t == IeType::DestinationInterface as u16 => {
                    let [v] = take::<1>(&mut ie.data)?;
                    destination_interface = Some(DestinationInterface::try_from(v & 0x0F)?);
                }
                t if t == IeType::OuterHeaderCreation as u16 => {
                    outer_header_creation = Some(OuterHeaderCreation::decode(&mut ie.data)?);
                }
                _ => {}
            }
        }
        let missing = |ie: &str| PfcpError::MissingMandatoryIe(ie.to_string());
        Ok(Self {
            destination_interface: destination_interface
                .ok_or_else(|| missing("Destination Interface"))?,
            outer_header_creation: outer_header_creation
                .ok_or_else(|| missing("Outer Header Creation"))?,
        })
    }
}

/// Add MBS Unicast Parameters (IE 302, Table 7.5.2.3-6) of a FAR that sends a copy to
/// each of several GTP-U peers (MBSU): one of these peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbsUnicastParameters {
    /// Names the peer within the FAR, for its removal.
    pub id: u16,
    pub destination_interface: DestinationInterface,
    /// Holds the F-TEID of the peer.
    pub outer_header_creation: OuterHeaderCreation,
}

impl MbsUnicastParameters {
    pub fn encode(&self, buf: &mut BytesMut) {
        encode_u8_ie(
            buf,
            IeType::DestinationInterface,
            self.destination_interface as u8,
        );
        encode_u16_ie(buf, IeType::MbsUnicastParametersId, self.id);
        let mut ohc = BytesMut::new();
        self.outer_header_creation.encode(&mut ohc);
        encode_bytes_ie(buf, IeType::OuterHeaderCreation, &ohc);
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let mut id = None;
        let mut rest = BytesMut::new();
        while buf.remaining() >= IeHeader::LEN {
            let mut ie = RawIe::decode(buf)?;
            if ie.ie_type == IeType::MbsUnicastParametersId as u16 {
                id = Some(u16::from_be_bytes(take::<2>(&mut ie.data)?));
            } else {
                IeHeader::new(ie.ie_type, ie.data.len() as u16).encode(&mut rest);
                rest.put_slice(&ie.data);
            }
        }
        // The other members are those of the multicast parameters.
        let common = MbsMulticastParameters::decode(&mut rest.freeze())?;
        Ok(Self {
            id: id.ok_or_else(|| {
                PfcpError::MissingMandatoryIe("MBS Unicast Parameters ID".to_string())
            })?,
            destination_interface: common.destination_interface,
            outer_header_creation: common.outer_header_creation,
        })
    }
}

/// Remove MBS Unicast Parameters (IE 304, Table 7.5.4.3-4): the ID of the peer to
/// remove from the FAR.
pub(crate) fn encode_remove_unicast(buf: &mut BytesMut, id: u16) {
    let mut v = BytesMut::new();
    encode_u16_ie(&mut v, IeType::MbsUnicastParametersId, id);
    encode_bytes_ie(buf, IeType::RemoveMbsUnicastParameters, &v);
}

pub(crate) fn decode_remove_unicast(buf: &mut Bytes) -> PfcpResult<u16> {
    while buf.remaining() >= IeHeader::LEN {
        let mut ie = RawIe::decode(buf)?;
        if ie.ie_type == IeType::MbsUnicastParametersId as u16 {
            return Ok(u16::from_be_bytes(take::<2>(&mut ie.data)?));
        }
    }
    Err(PfcpError::MissingMandatoryIe(
        "MBS Unicast Parameters ID".to_string(),
    ))
}

/// Failed Rule ID (IE 114, §8.2.80): the rule a "Rule creation/modification
/// Failure" is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedRuleId {
    /// 0 PDR, 1 FAR, 2 QER, 3 URR, 4 BAR, 5 MAR, 6 SRR.
    pub rule_type: u8,
    pub id: u32,
}

impl FailedRuleId {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.rule_type & 0x1F);
        match self.rule_type {
            0 | 5 => buf.put_u16(self.id as u16),
            4 | 6 => buf.put_u8(self.id as u8),
            _ => buf.put_u32(self.id),
        }
    }

    pub fn decode(buf: &mut Bytes) -> PfcpResult<Self> {
        let [first] = take::<1>(buf)?;
        // Table 8.2.80-1: 7 to 31 "shall be interpreted as the value 1".
        let rule_type = match first & 0x1F {
            t @ 0..=6 => t,
            _ => 1,
        };
        let id = match rule_type {
            0 | 5 => u32::from(u16::from_be_bytes(take::<2>(buf)?)),
            4 | 6 => u32::from(take::<1>(buf)?[0]),
            _ => u32::from_be_bytes(take::<4>(buf)?),
        };
        Ok(Self { rule_type, id })
    }
}

impl std::fmt::Display for FailedRuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = ["PDR", "FAR", "QER", "URR", "BAR", "MAR", "SRR"]
            .get(usize::from(self.rule_type))
            .copied()
            .unwrap_or("rule");
        write!(f, "{name} {}", self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: IpAddr = IpAddr::V4(Ipv4Addr::new(232, 1, 2, 3));
    const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    fn bytes(encode: impl FnOnce(&mut BytesMut)) -> Bytes {
        let mut b = BytesMut::new();
        encode(&mut b);
        b.freeze()
    }

    #[test]
    fn session_identifier_holds_the_tmgi_then_the_ssm() {
        let id = MbsSessionIdentifier {
            tmgi: Some([1, 2, 3, 0x00, 0xF1, 0x10]),
            ssm: Some(SsmAddress {
                group: GROUP,
                source: SOURCE,
            }),
        };
        let mut b = bytes(|b| id.encode(b));
        assert_eq!(
            b[..],
            [3, 1, 2, 3, 0x00, 0xF1, 0x10, 0x04, 232, 1, 2, 3, 0x04, 192, 0, 2, 10]
        );
        assert_eq!(MbsSessionIdentifier::decode(&mut b).unwrap(), id);
    }

    #[test]
    fn multicast_transport_with_ipv6_uses_address_type_1() {
        let v6: IpAddr = "ff3e::1".parse().unwrap();
        let t = MulticastTransport {
            c_teid: 0x0102_0304,
            ssm: SsmAddress {
                group: v6,
                source: SOURCE,
            },
        };
        let mut b = bytes(|b| t.encode(b));
        assert_eq!(b[..6], [0, 1, 2, 3, 4, 0x50]);
        assert_eq!(b[22..], [0x04, 192, 0, 2, 10]);
        assert_eq!(MulticastTransport::decode(&mut b).unwrap(), t);

        // An IPv4 type with an IPv6 length is not valid (§8.2.207).
        let mut bad = Bytes::from_static(&[0, 0, 0, 0, 1, 0x10, 1, 2, 3, 4]);
        assert!(MulticastTransport::decode(&mut bad).is_err());
    }

    #[test]
    fn local_ingress_tunnel_choose_has_no_address() {
        for (tunnel, wire) in [
            (LocalIngressTunnel::Choose { ipv6: false }, vec![0x05]),
            (LocalIngressTunnel::Choose { ipv6: true }, vec![0x06]),
            (
                LocalIngressTunnel::Assigned {
                    addr: SOURCE,
                    port: 0x1234,
                },
                vec![0x01, 0x12, 0x34, 192, 0, 2, 10],
            ),
        ] {
            let mut b = bytes(|b| tunnel.encode(b));
            assert_eq!(b[..], wire[..]);
            assert_eq!(LocalIngressTunnel::decode(&mut b).unwrap(), tunnel);
        }
        for bad in [&[0x03u8, 0, 1][..], &[0x00], &[0x01, 0x12, 0x34, 1, 2]] {
            assert!(LocalIngressTunnel::decode(&mut Bytes::copy_from_slice(bad)).is_err());
        }
    }

    #[test]
    fn control_information_sends_the_flags_only_when_one_is_set() {
        let mut info = N4mbControlInformation {
            session_id: MbsSessionIdentifier {
                tmgi: Some([1, 2, 3, 0x00, 0xF1, 0x10]),
                ssm: None,
            },
            ..Default::default()
        };
        let id = [1, 49, 0, 7, 1, 1, 2, 3, 0x00, 0xF1, 0x10];
        assert_eq!(bytes(|b| info.encode(b))[..], id);

        info.provide_ll_ssm = true;
        info.area_session_id = Some(7);
        let mut b = bytes(|b| info.encode(b));
        assert_eq!(b[11..], [1, 58, 0, 2, 0, 7, 1, 51, 0, 1, 1]);
        assert_eq!(N4mbControlInformation::decode(&mut b).unwrap(), info);
        info.join_session_ssm = true;
        assert_eq!(bytes(|b| info.encode(b)).last(), Some(&3));

        // A session that is restored names the transport it had.
        info = N4mbControlInformation {
            session_id: info.session_id,
            restoration: true,
            transport: Some(MulticastTransport {
                c_teid: 0x0102_0304,
                ssm: SsmAddress {
                    group: GROUP,
                    source: SOURCE,
                },
            }),
            ..Default::default()
        };
        let mut b = bytes(|b| info.encode(b));
        assert_eq!(
            b[11..],
            [1, 51, 0, 1, 4, 1, 50, 0, 15, 0, 1, 2, 3, 4, 4, 232, 1, 2, 3, 4, 192, 0, 2, 10]
        );
        assert_eq!(N4mbControlInformation::decode(&mut b).unwrap(), info);

        assert!(N4mbControlInformation::decode(&mut Bytes::new()).is_err());
    }

    #[test]
    fn multicast_addressing_puts_v4_in_bit_2() {
        let info = IpMulticastAddressing {
            group: GROUP,
            source: Some(SOURCE),
        };
        let mut b = bytes(|b| info.encode(b));
        assert_eq!(
            b[..],
            [0, 191, 0, 5, 2, 232, 1, 2, 3, 0, 192, 0, 5, 2, 192, 0, 2, 10]
        );
        assert_eq!(IpMulticastAddressing::decode(&mut b).unwrap(), Some(info));
        // "Any" is not one flow.
        let mut any = Bytes::from_static(&[0, 191, 0, 1, 8]);
        assert_eq!(IpMulticastAddressing::decode(&mut any).unwrap(), None);
    }

    #[test]
    fn multicast_parameters_carry_no_address() {
        let p = MbsMulticastParameters {
            destination_interface: DestinationInterface::Access,
            outer_header_creation: OuterHeaderCreation::new_low_layer_ssm(),
        };
        let mut b = bytes(|b| p.encode(b));
        assert_eq!(b[..], [0, 42, 0, 1, 0, 0, 84, 0, 2, 0x00, 0x04]);
        assert_eq!(MbsMulticastParameters::decode(&mut b).unwrap(), p);
    }

    #[test]
    fn failed_rule_id_has_the_length_of_its_rule() {
        for (rule_type, id, wire, text) in [
            (0, 7, vec![0, 0, 7], "PDR 7"),
            (1, 7, vec![1, 0, 0, 0, 7], "FAR 7"),
            (4, 7, vec![4, 7], "BAR 7"),
        ] {
            let rule = FailedRuleId { rule_type, id };
            let mut b = bytes(|b| rule.encode(b));
            assert_eq!(b[..], wire[..]);
            assert_eq!(FailedRuleId::decode(&mut b).unwrap(), rule);
            assert_eq!(rule.to_string(), text);
        }
        let mut spare = Bytes::from_static(&[9, 0, 0, 0, 7]);
        assert_eq!(FailedRuleId::decode(&mut spare).unwrap().rule_type, 1);
    }

    /// The peers of a FAR, by hand from Tables 7.5.2.3-6 and 7.5.4.3-4.
    #[test]
    fn unicast_parameters_are_added_and_removed_by_id() {
        use crate::types::{ApplyAction, CreateFar, UpdateFar};
        let peer = MbsUnicastParameters {
            id: 0x0102,
            destination_interface: DestinationInterface::Access,
            outer_header_creation: OuterHeaderCreation::new_gtpu_ipv4(0x0A0B0C0D, [10, 0, 0, 9]),
        };
        let added = [
            &[0x01, 0x2E, 0, 25][..],  // Add MBS Unicast Parameters
            &[0, 42, 0, 1, 0],         // Destination Interface: Access
            &[0x01, 0x35, 0, 2, 1, 2], // MBS Unicast Parameters ID
            &[0, 84, 0, 10, 1, 0, 0x0A, 0x0B, 0x0C, 0x0D, 10, 0, 0, 9],
        ]
        .concat();
        let mut update = UpdateFar::new(1);
        update.apply_action = Some(ApplyAction {
            mbsu: true,
            ..Default::default()
        });
        update.add_mbs_unicast = vec![peer.clone()];
        update.remove_mbs_unicast = vec![3];
        let mut b = bytes(|b| update.encode(b));
        let expected = [
            &[0, 108, 0, 4, 0, 0, 0, 1][..],
            &[0, 44, 0, 2, 0, 0x10],
            &added,
            &[0x01, 0x30, 0, 6, 0x01, 0x35, 0, 2, 0, 3],
        ]
        .concat();
        assert_eq!(b[..], expected[..]);
        assert_eq!(UpdateFar::decode(&mut b).unwrap(), update);

        let mut create = CreateFar::new(1, ApplyAction::drop());
        create.mbs_unicast = vec![peer.clone(), MbsUnicastParameters { id: 4, ..peer }];
        let mut b = bytes(|b| create.encode(b));
        assert_eq!(b[14..14 + added.len()], added[..]);
        assert_eq!(CreateFar::decode(&mut b).unwrap(), create);
    }

    #[test]
    fn unicast_parameters_need_their_id() {
        let multicast = MbsMulticastParameters {
            destination_interface: DestinationInterface::Access,
            outer_header_creation: OuterHeaderCreation::new_gtpu_ipv4(1, [10, 0, 0, 9]),
        };
        let mut b = bytes(|b| multicast.encode(b));
        assert!(MbsUnicastParameters::decode(&mut b).is_err());
        assert!(decode_remove_unicast(&mut Bytes::new()).is_err());
    }
}
