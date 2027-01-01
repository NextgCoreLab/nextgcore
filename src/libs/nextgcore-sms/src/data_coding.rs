//! TP-Data-Coding-Scheme (TS 23.038 clause 4): what the octets of the user data are

/// The characters of the user data
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alphabet {
    /// GSM 7 bit default alphabet
    Gsm7,
    /// 8 bit data
    Data8,
    /// UCS2
    Ucs2,
}

/// What TP-DCS says about the user data. The message waiting indications and the mark for automatic
/// deletion are for the mobile station and are not read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataCoding {
    /// The characters, before the compression if there is one
    pub alphabet: Alphabet,
    /// Compressed as in TS 23.042
    pub compressed: bool,
    /// Message class, 0 to 3
    pub class: Option<u8>,
}

impl DataCoding {
    /// Reads TP-DCS. A reserved coding group and the reserved character set count as the GSM 7 bit
    /// default alphabet. A single reserved bit in another group is ignored.
    pub fn of(dcs: u8) -> Self {
        let plain = |alphabet| Self {
            alphabet,
            compressed: false,
            class: None,
        };
        let class = Some(dcs & 0b11);
        match dcs >> 4 {
            // general data coding, and the same marked for automatic deletion
            0b0000..=0b0111 => {
                let alphabet = match dcs >> 2 & 0b11 {
                    0b00 => Alphabet::Gsm7,
                    0b01 => Alphabet::Data8,
                    0b10 => Alphabet::Ucs2,
                    _ => return plain(Alphabet::Gsm7),
                };
                Self {
                    alphabet,
                    compressed: dcs & 1 << 5 != 0,
                    class: class.filter(|_| dcs & 1 << 4 != 0),
                }
            }
            // message waiting, the text in UCS2
            0b1110 => plain(Alphabet::Ucs2),
            0b1111 => Self {
                class,
                ..plain(if dcs & 1 << 2 != 0 {
                    Alphabet::Data8
                } else {
                    Alphabet::Gsm7
                })
            },
            // reserved groups, and message waiting with 7 bit text
            _ => plain(Alphabet::Gsm7),
        }
    }

    /// Whether TP-User-Data-Length counts septets. Otherwise it counts octets (TS 23.040 clause
    /// 9.2.3.16).
    pub fn counts_septets(self) -> bool {
        self.alphabet == Alphabet::Gsm7 && !self.compressed
    }
}
