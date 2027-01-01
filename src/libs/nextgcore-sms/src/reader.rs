//! Reading octets from a received message, every length checked

use crate::{SmsError, SmsResult};

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(octets: &'a [u8]) -> Self {
        Self(octets)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn take(&mut self, n: usize, field: &'static str) -> SmsResult<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or(SmsError::TooShort(field))?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self, field: &'static str) -> SmsResult<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N, field)?);
        Ok(out)
    }

    pub(crate) fn octet(&mut self, field: &'static str) -> SmsResult<u8> {
        Ok(self.array::<1>(field)?[0])
    }

    /// A length octet and that many octets
    pub(crate) fn lv(&mut self, field: &'static str) -> SmsResult<&'a [u8]> {
        let n = self.octet(field)?;
        self.take(usize::from(n), field)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

/// Appends a length octet and the content, which may have at most `max` octets
pub(crate) fn put_lv(
    out: &mut Vec<u8>,
    content: &[u8],
    max: usize,
    field: &'static str,
) -> SmsResult<()> {
    match u8::try_from(content.len()) {
        Ok(n) if content.len() <= max => {
            out.push(n);
            out.extend_from_slice(content);
            Ok(())
        }
        _ => Err(SmsError::TooLong { field, max }),
    }
}
