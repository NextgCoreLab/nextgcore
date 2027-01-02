//! The sequence number of an authentication vector, SQN = SEQ || IND with 5 bits of IND
//! (TS 33.102 Annex C.3.2). The UDM and the HSS hand out vectors from one stored SQN, so
//! both take the rules from here.

/// The largest SQN, 48 bits.
pub const MAX_SQN: u64 = 0xFFFF_FFFF_FFFF;

const IND_BITS: u32 = 5;
const IND_MASK: u64 = (1 << IND_BITS) - 1;

/// The largest lead of the stored SEQ over the USIM's that the USIM still accepts
/// (the limit on the jump of SEQ, TS 33.102 Annex C). A stored value further ahead
/// is refused by the USIM each time, so a resynchronisation has to go back to its value.
const MAX_SEQ_LEAD: u64 = 1 << 28;

/// The SQN with a SEQ that is `steps` larger and the same IND.
pub fn advance(sqn: u64, steps: u64) -> u64 {
    sqn.wrapping_add(steps << IND_BITS) & MAX_SQN
}

/// The SQN with the same SEQ and the IND `ind`.
pub fn with_ind(sqn: u64, ind: u8) -> u64 {
    (sqn & MAX_SQN & !IND_MASK) | (u64::from(ind) & IND_MASK)
}

/// The IND of an SQN.
pub fn ind(sqn: u64) -> u8 {
    (sqn & IND_MASK) as u8
}

/// The SQN to generate the next vector from after a verified AUTS (#2781).
///
/// A stored SEQ that is ahead of the USIM's is kept: the USIM accepts it, and an old
/// AUTS sent again must not take the stored SQN back to values already used. Otherwise,
/// or when the stored SEQ is so far ahead that the USIM would refuse it, generation
/// goes on with the SEQ after SEQ_MS and the same IND: a USIM may compare SEQ alone,
/// so a larger IND is not enough.
pub fn after_resync(stored: u64, sqn_ms: u64) -> u64 {
    let (seq, seq_ms) = (stored >> IND_BITS, sqn_ms >> IND_BITS);
    if seq > seq_ms && seq - seq_ms <= MAX_SEQ_LEAD {
        return stored;
    }
    advance(sqn_ms, 1)
}

/// The 6 octets of an SQN.
pub fn to_bytes(sqn: u64) -> [u8; 6] {
    let [_, _, sqn @ ..] = sqn.to_be_bytes();
    sqn
}

/// The SQN in 6 octets.
pub fn from_bytes(sqn: [u8; 6]) -> u64 {
    sqn.iter().fold(0, |v, b| (v << 8) | u64::from(*b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_changes_the_seq_and_keeps_the_ind() {
        assert_eq!(advance(0x25, 1), 0x45);
        assert_eq!(advance(0x25, 3), 0x85);
        assert_eq!(advance(MAX_SQN, 1), 0x1f);
        assert_eq!(with_ind(0x25, 1), 0x21);
        assert_eq!(with_ind(0x25, 0x21), 0x21);
        assert_eq!(ind(0x25), 5);
    }

    #[test]
    fn octets_and_number_are_the_same_sqn() {
        assert_eq!(
            to_bytes(0xff9b_b4d0_b607),
            [0xff, 0x9b, 0xb4, 0xd0, 0xb6, 7]
        );
        assert_eq!(
            from_bytes([0xff, 0x9b, 0xb4, 0xd0, 0xb6, 7]),
            0xff9b_b4d0_b607
        );
    }

    #[test]
    fn a_resynchronisation_never_goes_back_to_a_used_seq() {
        // Behind the USIM, or level with it: the SEQ after the USIM's.
        assert_eq!(after_resync(0x20, 0x105), 0x125);
        assert_eq!(after_resync(0x11f, 0x105), 0x125);
        // Ahead of it: kept.
        assert_eq!(after_resync(0x120, 0x105), 0x120);
        // Too far ahead for the USIM.
        let far = ((MAX_SEQ_LEAD + 9) << IND_BITS) + 2;
        assert_eq!(after_resync(far, 0x105), 0x125);
        assert_eq!(after_resync(far - 0x20, 0x105), far - 0x20);
    }
}
