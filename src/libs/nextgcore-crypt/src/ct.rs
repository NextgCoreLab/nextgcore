//! Comparison of authentication values

use subtle::ConstantTimeEq;

/// Whether `a` and `b` are equal, in a time that does not depend on where they
/// differ. For every received MAC or RES that is compared with a secret one.
/// Values of different lengths are unequal; the length is no secret.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_only_if_every_byte_is_2654() {
        let value = [7u8; 16];
        assert!(ct_eq(&value, &value));
        assert!(ct_eq(&[], &[]));
        for at in 0..16 {
            let mut other = value;
            other[at] ^= 1;
            assert!(!ct_eq(&value, &other), "byte {at}");
        }
        assert!(!ct_eq(&value, &value[..15]));
        assert!(!ct_eq(&value[..15], &value));
        assert!(!ct_eq(&value, &[]));
    }
}
