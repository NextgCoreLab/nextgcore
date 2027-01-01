//! TP-User-Data and its header (TS 23.040 clauses 9.2.3.16 and 9.2.3.24)

use crate::data_coding::DataCoding;
use crate::reader::{put_lv, Reader};
use crate::{SmsError, SmsResult};
use std::fmt;

/// Most octets of user data in SMS-SUBMIT and SMS-DELIVER
pub const MAX_USER_DATA: usize = 140;

const FIELD: &str = "TP-User-Data";

/// Packs septets, the first one in the low bits of the first octet (TS 23.038 clause 6.1.2.1.1).
/// `skip` bits are left zero in front of them.
pub(crate) fn pack_septets(septets: &[u8], skip: usize) -> SmsResult<Vec<u8>> {
    let mut out = vec![0; (skip + septets.len() * 7).div_ceil(8)];
    for (i, septet) in septets.iter().enumerate() {
        if *septet > 0x7f {
            return Err(SmsError::Value("septet"));
        }
        let bit = skip + i * 7;
        let [low, high] = (u16::from(*septet) << (bit % 8)).to_le_bytes();
        out[bit / 8] |= low;
        if high != 0 {
            out[bit / 8 + 1] |= high;
        }
    }
    Ok(out)
}

/// Reads `count` septets that start `skip` bits into the octets, or fewer if the octets end before
pub(crate) fn unpack_septets(octets: &[u8], skip: usize, count: usize) -> Vec<u8> {
    let available = (octets.len() * 8).saturating_sub(skip) / 7;
    (0..count.min(available))
        .map(|i| {
            let bit = skip + i * 7;
            let low = octets[bit / 8];
            let high = octets.get(bit / 8 + 1).copied().unwrap_or(0);
            (u16::from_le_bytes([low, high]) >> (bit % 8) & 0x7f) as u8
        })
        .collect()
}

/// An information element of the user data header
#[derive(Clone, PartialEq, Eq)]
pub struct InformationElement {
    /// Information element identifier
    pub id: u8,
    /// Information element data
    pub data: Vec<u8>,
}

/// The place of a message in a longer one (TS 23.040 clauses 9.2.3.24.1 and 9.2.3.24.8)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Concatenation {
    /// The reference that all parts share
    pub reference: ConcatenationReference,
    /// Number of parts, at least 1
    pub total: u8,
    /// This part, 1 to `total`
    pub sequence: u8,
}

/// The two forms of the reference
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConcatenationReference {
    /// 8 bit reference, element 00
    Short(u8),
    /// 16 bit reference, element 08
    Long(u16),
}

impl Concatenation {
    /// The information element
    pub fn element(self) -> SmsResult<InformationElement> {
        if self.sequence == 0 || self.sequence > self.total {
            return Err(SmsError::Value("sequence number of the short message"));
        }
        let (id, mut data) = match self.reference {
            ConcatenationReference::Short(reference) => (0x00, vec![reference]),
            ConcatenationReference::Long(reference) => (0x08, reference.to_be_bytes().to_vec()),
        };
        data.extend([self.total, self.sequence]);
        Ok(InformationElement { id, data })
    }

    fn of(element: &InformationElement) -> Option<Self> {
        let (reference, total, sequence) = match (element.id, element.data.as_slice()) {
            (0x00, &[reference, total, sequence]) => {
                (ConcatenationReference::Short(reference), total, sequence)
            }
            (0x08, &[high, low, total, sequence]) => (
                ConcatenationReference::Long(u16::from_be_bytes([high, low])),
                total,
                sequence,
            ),
            _ => return None,
        };
        // otherwise the whole element is ignored
        (sequence != 0 && sequence <= total).then_some(Self {
            reference,
            total,
            sequence,
        })
    }
}

/// The user data header
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserDataHeader {
    /// The elements in the order of the message, unknown ones included
    pub elements: Vec<InformationElement>,
}

impl UserDataHeader {
    /// A header with only the element of a concatenated message
    pub fn concatenated(concatenation: Concatenation) -> SmsResult<Self> {
        Ok(Self {
            elements: vec![concatenation.element()?],
        })
    }

    /// The concatenation. If there are several valid elements the last one counts.
    pub fn concatenation(&self) -> Option<Concatenation> {
        self.elements.iter().rev().find_map(Concatenation::of)
    }

    /// The header with its length octet
    fn encode(&self) -> SmsResult<Vec<u8>> {
        const MAX: usize = MAX_USER_DATA - 1;
        let mut elements = Vec::new();
        for element in &self.elements {
            elements.push(element.id);
            put_lv(&mut elements, &element.data, MAX, "user data header")?;
        }
        let mut out = Vec::new();
        put_lv(&mut out, &elements, MAX, "user data header")?;
        Ok(out)
    }

    /// The elements of a header without its length octet. If the last one does not end with the
    /// header, the whole header is ignored.
    fn decode(octets: &[u8]) -> Self {
        let mut r = Reader::new(octets);
        let mut elements = Vec::new();
        while !r.is_empty() {
            let (Ok(id), Ok(data)) = (r.octet(FIELD), r.lv(FIELD)) else {
                return Self::default();
            };
            elements.push(InformationElement {
                id,
                data: data.to_vec(),
            });
        }
        Self { elements }
    }
}

/// TP-User-Data with its length and the header indicator.
///
/// TP-User-Data-Length counts septets or octets, as TP-DCS says. A received field is read by the
/// TP-DCS of its message, and a TPDU is not encoded if its TP-DCS does not fit its user data.
#[derive(Clone, PartialEq, Eq)]
pub struct UserData {
    length: u8,
    /// What `length` counts
    in_septets: bool,
    has_header: bool,
    octets: Vec<u8>,
}

impl UserData {
    /// Text in the GSM 7 bit default alphabet, given as septets. Up to 160 without a header.
    pub fn from_septets(header: Option<&UserDataHeader>, septets: &[u8]) -> SmsResult<Self> {
        let mut octets = header
            .map(UserDataHeader::encode)
            .transpose()?
            .unwrap_or_default();
        // the text starts on a septet boundary
        let before = (octets.len() * 8).div_ceil(7);
        let text = pack_septets(septets, before * 7 - octets.len() * 8)?;
        octets.extend(text);
        Self::new(before + septets.len(), true, header.is_some(), octets)
    }

    /// 8 bit data. Up to 140 octets without a header.
    pub fn from_octets(header: Option<&UserDataHeader>, data: &[u8]) -> SmsResult<Self> {
        let mut octets = header
            .map(UserDataHeader::encode)
            .transpose()?
            .unwrap_or_default();
        octets.extend(data);
        Self::new(octets.len(), false, header.is_some(), octets)
    }

    /// Text in UCS2. Up to 70 characters without a header. A character outside of the basic
    /// multilingual plane takes the place of two.
    pub fn from_ucs2(header: Option<&UserDataHeader>, text: &str) -> SmsResult<Self> {
        let data: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        Self::from_octets(header, &data)
    }

    fn new(length: usize, in_septets: bool, has_header: bool, octets: Vec<u8>) -> SmsResult<Self> {
        let too_long = SmsError::TooLong {
            field: FIELD,
            max: MAX_USER_DATA,
        };
        if octets.len() > MAX_USER_DATA {
            return Err(too_long);
        }
        Ok(Self {
            length: u8::try_from(length).map_err(|_| too_long)?,
            in_septets,
            has_header,
            octets,
        })
    }

    /// TP-User-Data-Length: septets or octets, the header included
    pub fn length(&self) -> u8 {
        self.length
    }

    /// The field as sent, with the header
    pub fn raw(&self) -> &[u8] {
        &self.octets
    }

    /// Whether the length counts septets: 7 bit text that is not compressed
    pub fn in_septets(&self) -> bool {
        self.in_septets
    }

    /// TP-User-Data-Header-Indicator
    pub fn has_header(&self) -> bool {
        self.has_header
    }

    /// The header. Without elements if it is malformed: then it is ignored as a whole.
    pub fn header(&self) -> Option<UserDataHeader> {
        let header = self.octets.get(1..self.header_octets())?;
        self.has_header.then(|| UserDataHeader::decode(header))
    }

    /// Octets of the header, the length octet included
    fn header_octets(&self) -> usize {
        match self.octets.first() {
            Some(length) if self.has_header => 1 + usize::from(*length),
            _ => 0,
        }
    }

    /// The text behind the header as septets. An error if the length counts octets.
    pub fn septets(&self) -> SmsResult<Vec<u8>> {
        let before = (self.header_octets() * 8).div_ceil(7);
        let length = usize::from(self.length);
        if !self.in_septets || before > length {
            return Err(SmsError::Length(FIELD));
        }
        Ok(unpack_septets(&self.octets, before * 7, length - before))
    }

    /// The data behind the header: 8 bit data, UCS2 and every compressed form. An error if the
    /// length counts septets.
    pub fn octets(&self) -> SmsResult<&[u8]> {
        if self.in_septets {
            return Err(SmsError::Length(FIELD));
        }
        self.octets
            .get(self.header_octets()..)
            .ok_or(SmsError::Length(FIELD))
    }

    /// The text behind the header, for UCS2
    pub fn ucs2(&self) -> SmsResult<String> {
        let octets = self.octets()?;
        if octets.len() % 2 != 0 {
            return Err(SmsError::Length(FIELD));
        }
        let units: Vec<u16> = octets
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| SmsError::Value(FIELD))
    }

    /// Appends the length and the field of a message with this TP-DCS
    pub(crate) fn encode(&self, dcs: u8, out: &mut Vec<u8>, max: usize) -> SmsResult<()> {
        if self.in_septets != DataCoding::of(dcs).counts_septets() {
            return Err(SmsError::Value("TP-Data-Coding-Scheme"));
        }
        if self.octets.len() > max {
            return Err(SmsError::TooLong { field: FIELD, max });
        }
        out.push(self.length);
        out.extend(&self.octets);
        Ok(())
    }

    /// Reads TP-User-Data-Length and the field. The field has to end with the message; with `more`
    /// set other fields may follow, which are dropped.
    pub(crate) fn decode(
        dcs: u8,
        r: &mut Reader<'_>,
        has_header: bool,
        max: usize,
        more: bool,
    ) -> SmsResult<Self> {
        let length = r.octet("TP-User-Data-Length")?;
        let in_septets = DataCoding::of(dcs).counts_septets();
        let octets = r.take(
            if in_septets {
                (usize::from(length) * 7).div_ceil(8)
            } else {
                usize::from(length)
            },
            FIELD,
        )?;
        if !more && !r.is_empty() {
            return Err(SmsError::Length(FIELD));
        }
        if octets.len() > max {
            return Err(SmsError::TooLong { field: FIELD, max });
        }
        let out = Self {
            length,
            in_septets,
            has_header,
            octets: octets.to_vec(),
        };
        let fits = out.septets().is_ok() || out.octets().is_ok();
        if has_header && (octets.is_empty() || !fits) {
            return Err(SmsError::Length("user data header"));
        }
        Ok(out)
    }
}

/// An element can hold an address or a picture: only its length is shown.
impl fmt::Debug for InformationElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InformationElement")
            .field("id", &self.id)
            .field("octets", &self.data.len())
            .finish()
    }
}

/// This is the text of the message: only its length is shown.
impl fmt::Debug for UserData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserData")
            .field("length", &self.length)
            .field("in_septets", &self.in_septets)
            .field("has_header", &self.has_header)
            .field("octets", &self.octets.len())
            .finish()
    }
}
