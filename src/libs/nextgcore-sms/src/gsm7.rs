//! GSM 7 bit default alphabet and its extension table (TS 23.038 clauses 6.2.1 and 6.2.1.1)
//!
//! The national language tables (clause 6.2.1.2) are not supported. A message that uses them has the
//! information element 24 or 25 in its user data header.

use crate::{SmsError, SmsResult};

/// Escape to the extension table
const ESCAPE: u8 = 0x1b;

/// The default alphabet, one column of the table of clause 6.2.1 in each line. A receiver that
/// does not understand the escape shows it as a space.
const DEFAULT: [char; 128] = [
    '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å', //
    'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', ' ', 'Æ', 'æ', 'ß', 'É', //
    ' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/', //
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?', //
    '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', //
    'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§', //
    '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', //
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à', //
];

/// The extension table. 0A is a page break.
const EXTENSION: [(u8, char); 10] = [
    (0x0a, '\u{c}'),
    (0x14, '^'),
    (0x28, '{'),
    (0x29, '}'),
    (0x2f, '\\'),
    (0x3c, '['),
    (0x3d, '~'),
    (0x3e, ']'),
    (0x40, '|'),
    (0x65, '€'),
];

/// The septets of a text, two for a character of the extension table. An error if the alphabet does
/// not have a character: such a text needs UCS2.
pub fn encode(text: &str) -> SmsResult<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        // 7 bits, and the space is found at 20: the escape is skipped
        let default = (0u8..0x80)
            .zip(DEFAULT)
            .find(|(code, d)| *d == c && *code != ESCAPE);
        if let Some((code, _)) = default {
            out.push(code);
        } else if let Some((code, _)) = EXTENSION.iter().find(|(_, e)| *e == c) {
            out.extend([ESCAPE, *code]);
        } else {
            return Err(SmsError::Value(
                "character of the GSM 7 bit default alphabet",
            ));
        }
    }
    Ok(out)
}

/// The text of septets, of which only the lower 7 bits are read. A code that the extension table
/// does not have is the character of the default alphabet, and a second escape is a space.
pub fn decode(septets: &[u8]) -> String {
    let mut out = String::with_capacity(septets.len());
    let mut septets = septets.iter().map(|s| s & 0x7f);
    while let Some(septet) = septets.next() {
        let code = match septet {
            // an escape at the end stays a space
            ESCAPE => septets.next().unwrap_or(ESCAPE),
            other => {
                out.push(DEFAULT[usize::from(other)]);
                continue;
            }
        };
        let extended = EXTENSION.iter().find(|(e, _)| *e == code);
        out.push(extended.map_or(DEFAULT[usize::from(code)], |(_, c)| *c));
    }
    out
}
