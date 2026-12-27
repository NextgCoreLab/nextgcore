//! Values of the URSP components that have a structure of their own
//! (TS 24.526 V18.5.0 Table 5.2.1, Table 5.2.2 and Figures 5.2.5 to 5.2.9).

use super::{encode_plmn_bcd, push_len_u8, Reader};
use crate::common::types::PlmnId;
use crate::error::{NasError, NasResult};
use crate::fiveg::types::{TaiList, TaiListElement};
use bytes::{Bytes, BytesMut};

fn refused(what: impl Into<String>) -> NasError {
    NasError::EncodingError(format!("{} (TS 24.526 §5.2)", what.into()))
}

/// Remote address of an [`Ip3Tuple`]. The tuple never has both families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAddress {
    /// IPv4 address and address mask.
    Ipv4 { addr: [u8; 4], mask: [u8; 4] },
    /// IPv6 address and prefix length.
    Ipv6 { addr: [u8; 16], prefix_len: u8 },
}

/// Remote port of an [`Ip3Tuple`]: one port or a range, never both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemotePort {
    /// Single remote port.
    Single(u16),
    /// Remote port range, both limits included.
    Range { low: u16, high: u16 },
}

/// Value of the "IP 3 tuple type". At least one member is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ip3Tuple {
    pub remote: Option<RemoteAddress>,
    /// IPv4 protocol identifier or IPv6 next header.
    pub protocol: Option<u8>,
    pub port: Option<RemotePort>,
}

const TUPLE_IPV4: u8 = 0b0000_0001;
const TUPLE_IPV6: u8 = 0b0000_0010;
const TUPLE_PROTOCOL: u8 = 0b0000_0100;
const TUPLE_SINGLE_PORT: u8 = 0b0000_1000;
const TUPLE_PORT_RANGE: u8 = 0b0001_0000;

impl Ip3Tuple {
    pub(super) fn check(&self) -> NasResult<()> {
        if *self == Self::default() {
            return Err(refused("an IP 3 tuple has at least one field"));
        }
        if let Some(RemoteAddress::Ipv6 { prefix_len, .. }) = self.remote {
            if prefix_len > 128 {
                return Err(refused(format!(
                    "IP 3 tuple: IPv6 prefix length {prefix_len} exceeds 128"
                )));
            }
        }
        if let Some(RemotePort::Range { low, high }) = self.port {
            if low > high {
                return Err(refused(format!(
                    "IP 3 tuple: port range low limit {low} exceeds high limit {high}"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn encode_into(&self, out: &mut Vec<u8>) {
        let bitmap_at = out.len();
        out.push(0);
        let mut bitmap = 0;
        match self.remote {
            Some(RemoteAddress::Ipv4 { addr, mask }) => {
                bitmap |= TUPLE_IPV4;
                out.extend_from_slice(&addr);
                out.extend_from_slice(&mask);
            }
            Some(RemoteAddress::Ipv6 { addr, prefix_len }) => {
                bitmap |= TUPLE_IPV6;
                out.extend_from_slice(&addr);
                out.push(prefix_len);
            }
            None => {}
        }
        if let Some(protocol) = self.protocol {
            bitmap |= TUPLE_PROTOCOL;
            out.push(protocol);
        }
        match self.port {
            Some(RemotePort::Single(port)) => {
                bitmap |= TUPLE_SINGLE_PORT;
                out.extend_from_slice(&port.to_be_bytes());
            }
            Some(RemotePort::Range { low, high }) => {
                bitmap |= TUPLE_PORT_RANGE;
                out.extend_from_slice(&low.to_be_bytes());
                out.extend_from_slice(&high.to_be_bytes());
            }
            None => {}
        }
        out[bitmap_at] = bitmap;
    }

    /// `None` with both address families or both port forms: the receiver
    /// ignores the rule.
    pub(super) fn decode(r: &mut Reader) -> NasResult<Option<Self>> {
        let bitmap = r.u8()?;
        let has = |bit: u8| bitmap & bit != 0;
        if (has(TUPLE_IPV4) && has(TUPLE_IPV6)) || (has(TUPLE_SINGLE_PORT) && has(TUPLE_PORT_RANGE))
        {
            return Ok(None);
        }
        let remote = if has(TUPLE_IPV4) {
            Some(RemoteAddress::Ipv4 {
                addr: r.array()?,
                mask: r.array()?,
            })
        } else if has(TUPLE_IPV6) {
            Some(RemoteAddress::Ipv6 {
                addr: r.array()?,
                prefix_len: r.u8()?,
            })
        } else {
            None
        };
        let protocol = has(TUPLE_PROTOCOL).then(|| r.u8()).transpose()?;
        let port = if has(TUPLE_SINGLE_PORT) {
            Some(RemotePort::Single(r.u16()?))
        } else if has(TUPLE_PORT_RANGE) {
            Some(RemotePort::Range {
                low: r.u16()?,
                high: r.u16()?,
            })
        } else {
            None
        };
        Ok(Some(Self {
            remote,
            protocol,
            port,
        }))
    }
}

/// Priority code point (0 to 7) and drop eligible indicator of a VLAN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcpDei {
    pub pcp: u8,
    pub dei: bool,
}

impl PcpDei {
    pub(super) fn check(&self) -> NasResult<()> {
        if self.pcp > 7 {
            return Err(refused(format!("PCP {} exceeds 7", self.pcp)));
        }
        Ok(())
    }

    pub(super) fn octet(&self) -> u8 {
        (self.pcp << 1) | u8::from(self.dei)
    }

    pub(super) fn from_octet(octet: u8) -> Self {
        Self {
            pcp: (octet >> 1) & 0x07,
            dei: octet & 0x01 != 0,
        }
    }
}

/// Connection capability identifier (Table 5.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionCapability(pub u8);

impl ConnectionCapability {
    pub const IMS: Self = Self(0x01);
    pub const MMS: Self = Self(0x02);
    pub const SUPL: Self = Self(0x04);
    pub const INTERNET: Self = Self(0x08);
    pub const LCS_USER_PLANE_POSITIONING: Self = Self(0x10);
    /// First of the operator specific identifiers.
    pub const OPERATOR_SPECIFIC_MIN: Self = Self(0x20);
    /// Last of the operator specific identifiers.
    pub const OPERATOR_SPECIFIC_MAX: Self = Self(0xA0);
    pub const IOT_DELAY_TOLERANT: Self = Self(0xA1);
    pub const IOT_NON_DELAY_TOLERANT: Self = Self(0xA2);
    pub const DOWNLINK_STREAMING: Self = Self(0xA3);
    pub const UPLINK_STREAMING: Self = Self(0xA4);
    pub const VEHICULAR_COMMUNICATIONS: Self = Self(0xA5);
    pub const REAL_TIME_INTERACTIVE: Self = Self(0xA6);
    pub const UNIFIED_COMMUNICATIONS: Self = Self(0xA7);
    pub const BACKGROUND: Self = Self(0xA8);
    pub const MISSION_CRITICAL_COMMUNICATIONS: Self = Self(0xA9);
    pub const TIME_CRITICAL_COMMUNICATIONS: Self = Self(0xAA);
    pub const LOW_LATENCY_LOSS_TOLERANT: Self = Self(0xAB);

    /// Whether the table gives the value a meaning. The other values are spare.
    pub fn is_assigned(self) -> bool {
        matches!(self.0, 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20..=0xAB)
    }
}

/// 64-bit timestamp with the NTP layout. Unlike NTP the seconds count from
/// 00:00:00 on 1 January 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UrspTimestamp {
    pub seconds: u32,
    /// Fraction of a second in units of 2^-32 s.
    pub fraction: u32,
}

impl UrspTimestamp {
    fn encode_into(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.seconds.to_be_bytes());
        out.extend_from_slice(&self.fraction.to_be_bytes());
    }

    fn decode(r: &mut Reader) -> NasResult<Self> {
        Ok(Self {
            seconds: u32::from_be_bytes(r.array()?),
            fraction: u32::from_be_bytes(r.array()?),
        })
    }
}

/// Value of the "time window type".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWindow {
    pub start: UrspTimestamp,
    pub stop: UrspTimestamp,
}

impl TimeWindow {
    pub(super) fn check(&self) -> NasResult<()> {
        if self.start >= self.stop {
            return Err(refused("the time window does not stop after its start"));
        }
        Ok(())
    }

    pub(super) fn encode_into(&self, out: &mut Vec<u8>) {
        self.start.encode_into(out);
        self.stop.encode_into(out);
    }

    pub(super) fn decode(r: &mut Reader) -> NasResult<Self> {
        Ok(Self {
            start: UrspTimestamp::decode(r)?,
            stop: UrspTimestamp::decode(r)?,
        })
    }
}

/// E-UTRA cell (TS 38.413 §9.3.1.9). `cell` has 28 bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EutraCellId {
    pub plmn_id: PlmnId,
    pub cell: u32,
}

/// NR cell (TS 38.413 §9.3.1.7). `cell` has 36 bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrCellId {
    pub plmn_id: PlmnId,
    pub cell: u64,
}

/// gNB (TS 38.413 §9.3.1.6). The field does not carry the length of the
/// gNB id: an id of less than 32 bits has zeros in front (Table 5.2.2 NOTE 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalGnbId {
    pub plmn_id: PlmnId,
    pub gnb_id: u32,
}

/// One location area of the "location criteria type" (Table 5.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationArea {
    EutraCells(Vec<EutraCellId>),
    NrCells(Vec<NrCellId>),
    GlobalRanNodes(Vec<GlobalGnbId>),
    /// Partial lists of the 5GS tracking area identity list
    /// (TS 24.501 §9.11.3.9).
    Tais(Vec<TaiListElement>),
}

const AREA_EUTRA_CELLS: u8 = 1;
const AREA_NR_CELLS: u8 = 2;
const AREA_GLOBAL_RAN_NODES: u8 = 3;
const AREA_TAIS: u8 = 4;

/// The list of TS 24.501 §9.11.3.9 has at most 16 tracking areas.
const MAX_TAIS: usize = 16;

/// PLMN Identity of TS 38.413 §9.3.3.5. With an MNC of 3 digits its order
/// differs from the one of TS 24.501: the digits follow each other.
fn encode_ngap_plmn(plmn: &PlmnId) -> NasResult<[u8; 3]> {
    let nas = encode_plmn_bcd(plmn)?; // checks the digits
    if plmn.mnc_len == 2 {
        return Ok(nas);
    }
    Ok([
        nas[0],
        (plmn.mnc[0] << 4) | plmn.mcc[2],
        (plmn.mnc[2] << 4) | plmn.mnc[1],
    ])
}

fn decode_ngap_plmn(r: &mut Reader) -> NasResult<PlmnId> {
    let octets: [u8; 3] = r.array()?;
    let [_, second, third] = octets;
    let nas_order = if second >> 4 == 0x0F {
        octets
    } else {
        // MNC digit 1 is in octet 2, digits 2 and 3 are in octet 3.
        [
            octets[0],
            (third & 0xF0) | (second & 0x0F),
            (third << 4) | (second >> 4),
        ]
    };
    super::decode_plmn_bcd(&nas_order)
}

fn encode_list<T>(
    out: &mut Vec<u8>,
    area: u8,
    items: &[T],
    mut one: impl FnMut(&T, &mut Vec<u8>) -> NasResult<()>,
) -> NasResult<()> {
    if items.is_empty() {
        return Err(refused("a location area has at least one entry"));
    }
    out.push(area);
    push_len_u8(out, items.len(), "location area")?;
    items.iter().try_for_each(|item| one(item, out))
}

fn decode_list<T>(
    r: &mut Reader,
    mut one: impl FnMut(&mut Reader) -> NasResult<T>,
) -> NasResult<Vec<T>> {
    let count = r.u8()?;
    if count == 0 {
        return Err(NasError::DecodingError(
            "location area without an entry (TS 24.526 Table 5.2.2)".into(),
        ));
    }
    (0..count).map(|_| one(r)).collect()
}

impl LocationArea {
    fn encode_into(&self, out: &mut Vec<u8>) -> NasResult<()> {
        match self {
            Self::EutraCells(cells) => encode_list(out, AREA_EUTRA_CELLS, cells, |c, out| {
                if c.cell >> 28 != 0 {
                    return Err(refused("an E-UTRA cell identity has 28 bits"));
                }
                out.extend_from_slice(&encode_ngap_plmn(&c.plmn_id)?);
                // A bit string starts at bit 8 of its first octet; the last
                // four bits are spare.
                out.extend_from_slice(&(c.cell << 4).to_be_bytes());
                Ok(())
            }),
            Self::NrCells(cells) => encode_list(out, AREA_NR_CELLS, cells, |c, out| {
                if c.cell >> 36 != 0 {
                    return Err(refused("an NR cell identity has 36 bits"));
                }
                out.extend_from_slice(&encode_ngap_plmn(&c.plmn_id)?);
                out.extend_from_slice(&(c.cell << 4).to_be_bytes()[3..]);
                Ok(())
            }),
            Self::GlobalRanNodes(nodes) => {
                encode_list(out, AREA_GLOBAL_RAN_NODES, nodes, |n, out| {
                    out.extend_from_slice(&encode_ngap_plmn(&n.plmn_id)?);
                    out.extend_from_slice(&n.gnb_id.to_be_bytes());
                    Ok(())
                })
            }
            Self::Tais(elements) => {
                let mut total = 0;
                for element in elements {
                    let (plmns, count) = match element {
                        TaiListElement::PartialTaiList0 { plmn_id, tacs } => {
                            (vec![plmn_id], tacs.len())
                        }
                        TaiListElement::PartialTaiList1 { plmn_id, count, .. } => {
                            (vec![plmn_id], usize::from(*count))
                        }
                        TaiListElement::PartialTaiList2 { tais } => {
                            (tais.iter().map(|t| &t.plmn_id).collect(), tais.len())
                        }
                    };
                    if count == 0 {
                        return Err(refused("a partial tracking area list has an entry"));
                    }
                    for plmn in plmns {
                        encode_plmn_bcd(plmn)?;
                    }
                    total += count;
                }
                if !(1..=MAX_TAIS).contains(&total) {
                    return Err(refused(format!(
                        "a tracking area list has 1 to {MAX_TAIS} entries, not {total}"
                    )));
                }
                out.push(AREA_TAIS);
                let mut list = BytesMut::new();
                TaiList {
                    length: 0, // the encoder counts
                    elements: elements.clone(),
                }
                .encode(&mut list);
                out.extend_from_slice(&list);
                Ok(())
            }
        }
    }

    /// `None` for a spare type of location area.
    fn decode_one(r: &mut Reader) -> NasResult<Option<Self>> {
        Ok(Some(match r.u8()? {
            AREA_EUTRA_CELLS => Self::EutraCells(decode_list(r, |r| {
                Ok(EutraCellId {
                    plmn_id: decode_ngap_plmn(r)?,
                    cell: u32::from_be_bytes(r.array()?) >> 4,
                })
            })?),
            AREA_NR_CELLS => Self::NrCells(decode_list(r, |r| {
                let plmn_id = decode_ngap_plmn(r)?;
                let mut cell = [0; 8];
                cell[3..].copy_from_slice(r.take(5)?);
                Ok(NrCellId {
                    plmn_id,
                    cell: u64::from_be_bytes(cell) >> 4,
                })
            })?),
            AREA_GLOBAL_RAN_NODES => Self::GlobalRanNodes(decode_list(r, |r| {
                Ok(GlobalGnbId {
                    plmn_id: decode_ngap_plmn(r)?,
                    gnb_id: u32::from_be_bytes(r.array()?),
                })
            })?),
            AREA_TAIS => {
                let len = r.u8()?;
                let mut list = vec![len];
                list.extend_from_slice(r.take(usize::from(len))?);
                let elements = TaiList::decode(&mut Bytes::from(list))?.elements;
                if elements.is_empty() {
                    return Err(NasError::DecodingError(
                        "location area without an entry (TS 24.526 Table 5.2.2)".into(),
                    ));
                }
                Self::Tais(elements)
            }
            _ => return Ok(None),
        }))
    }
}

pub(super) fn encode_location_criteria(areas: &[LocationArea], out: &mut Vec<u8>) -> NasResult<()> {
    if areas.is_empty() {
        return Err(refused("location criteria have at least one location area"));
    }
    let mut contents = Vec::new();
    for area in areas {
        area.encode_into(&mut contents)?;
    }
    push_len_u8(out, contents.len(), "location criteria")?;
    out.extend_from_slice(&contents);
    Ok(())
}

/// `None` with a spare type of location area: its length is not known.
pub(super) fn decode_location_criteria(r: &mut Reader) -> NasResult<Option<Vec<LocationArea>>> {
    let len = usize::from(r.u8()?);
    let mut contents = Reader::new(r.take(len)?);
    let mut areas = Vec::new();
    while contents.remaining() > 0 {
        match LocationArea::decode_one(&mut contents)? {
            Some(area) => areas.push(area),
            None => return Ok(None),
        }
    }
    if areas.is_empty() {
        return Err(NasError::DecodingError(
            "location criteria without a location area (TS 24.526 Figure 5.2.5)".into(),
        ));
    }
    Ok(Some(areas))
}
