//! The attributes of 3GPP in the Vendor-Specific one (RFC 2865 §5.26, TS 29.561 §11.3).

use crate::packet::{Attribute, MAX_VALUE};

const VENDOR_SPECIFIC: u8 = 26;
const VENDOR_3GPP: [u8; 4] = 10415_u32.to_be_bytes();

impl Attribute {
    /// The sub-attribute `kind` of 3GPP. `None` when `value` is too long for one.
    pub fn of_3gpp(kind: u8, value: &[u8]) -> Option<Self> {
        let length = value.len() + 2;
        let fits = VENDOR_3GPP.len() + length <= MAX_VALUE;
        fits.then(|| Self {
            kind: VENDOR_SPECIFIC,
            value: [&VENDOR_3GPP[..], &[kind, length as u8], value].concat(),
        })
    }

    pub fn is_of_3gpp(&self) -> bool {
        self.kind == VENDOR_SPECIFIC && self.value.starts_with(&VENDOR_3GPP)
    }

    /// The sub-attributes of one of 3GPP: the type and the value of each. `None` when they do
    /// not fill it, or it has none.
    pub fn parts_of_3gpp(&self) -> Option<Vec<(u8, &[u8])>> {
        let mut rest = self
            .value
            .get(VENDOR_3GPP.len()..)
            .filter(|_| self.is_of_3gpp())?;
        let mut parts = Vec::new();
        while let &[kind, length, ..] = rest {
            let length = usize::from(length);
            // A length below 2 gives no range, and so no value.
            parts.push((kind, rest.get(2..length)?));
            rest = &rest[length..];
        }
        (rest.is_empty() && !parts.is_empty()).then_some(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_attributes_of_3gpp_are_written_and_read_3682() {
        let one = Attribute::of_3gpp(117, &[1, 2]).unwrap();
        assert_eq!(
            (one.kind, one.value),
            (26, vec![0, 0, 40, 175, 117, 4, 1, 2])
        );
        assert!(Attribute::of_3gpp(1, &[0; 247]).is_some());
        assert!(Attribute::of_3gpp(1, &[0; 248]).is_none());

        let read = |kind, value: &[u8]| {
            let value = [&[0, 0, 40, 175], value].concat();
            let read = Attribute { kind, value };
            let parts = read.parts_of_3gpp();
            parts.map(|all| {
                all.iter()
                    .map(|(k, v)| (*k, v.to_vec()))
                    .collect::<Vec<_>>()
            })
        };
        let two = vec![(114, vec![7]), (3, vec![])];
        assert_eq!(read(26, &[114, 3, 7, 3, 2]), Some(two));
        assert_eq!(read(25, &[114, 3, 7]), None);
        for wrong in [
            &[][..],
            &[114],
            &[114, 1],
            &[114, 0, 1],
            &[114, 4, 7],
            &[114, 3, 7, 3],
        ] {
            assert_eq!(read(26, wrong), None, "{wrong:?}");
        }
        let other = Attribute {
            kind: 26,
            value: vec![0, 0, 0, 9, 114, 3, 7],
        };
        assert!(!other.is_of_3gpp() && other.parts_of_3gpp().is_none());
    }
}
