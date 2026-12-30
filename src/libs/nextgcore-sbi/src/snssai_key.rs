//! An S-NSSAI as the key of a map. TS 29.571 `Snssai`: "the string shall be composed of one to
//! three digits "sst" optionally followed by "-" and 6 hexadecimal digits "sd"", so `1` or
//! `128-00000a`.
//!
//! The UDR of an older version wrote the SST in two hexadecimal digits, `01` or `80-00000a`
//! (#3911). Such a map can still come during an upgrade. `10` is SST 10 in one form and SST 16
//! in the other, so the form is found for a whole map and never for one key: a reader that
//! looked for `128` and then for `80` would take the entry of SST 80 for SST 128.

use serde_json::{Map, Value};

/// The SST, and the SD unless it is the one that stands for none.
pub type Slice = (u8, Option<u32>);

const NO_SD: u32 = 0xff_ffff;

/// The key for the slice.
pub fn key(sst: u8, sd: Option<u32>) -> String {
    match sd.filter(|sd| *sd != NO_SD) {
        Some(sd) => format!("{sst}-{sd:06x}"),
        None => sst.to_string(),
    }
}

/// How the SST is written in a map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Decimal,
    /// Two hexadecimal digits.
    Old,
}

/// The form that only this SST can have: a letter or a zero before another digit is the old
/// one, one or three digits are the new one.
fn form_of(sst: &str) -> Option<Form> {
    let has_only = |is: fn(&u8) -> bool| sst.as_bytes().iter().all(is);
    match sst.len() {
        1 | 3 if has_only(u8::is_ascii_digit) => Some(Form::Decimal),
        2 if !has_only(u8::is_ascii_hexdigit) => None,
        2 if sst.starts_with('0') || !has_only(u8::is_ascii_digit) => Some(Form::Old),
        _ => None,
    }
}

fn split(key: &str) -> (&str, Option<&str>) {
    match key.split_once('-') {
        Some((sst, sd)) => (sst, Some(sd)),
        None => (key, None),
    }
}

/// The form of all keys of a map. When none of them shows it, it is the one of the
/// specification.
fn form_of_all<'a>(keys: impl Iterator<Item = &'a String>) -> Form {
    let mut form = Form::Decimal;
    for shown in keys.filter_map(|key| form_of(split(key).0)) {
        if shown == Form::Decimal {
            return shown;
        }
        form = shown;
    }
    form
}

fn parse_as(form: Form, key: &str) -> Option<Slice> {
    let (sst, sd) = split(key);
    let is_digit = |b: u8| match form {
        Form::Decimal => b.is_ascii_digit(),
        Form::Old => b.is_ascii_hexdigit(),
    };
    // `from_str_radix` takes a sign.
    if !sst.bytes().all(is_digit) || sd.is_some_and(|sd| !sd.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let sst = match form {
        Form::Decimal => sst.parse().ok()?,
        Form::Old => u8::from_str_radix(sst, 16).ok()?,
    };
    let sd = match sd {
        Some(sd) => Some(u32::from_str_radix(sd, 16).ok()?).filter(|sd| *sd != NO_SD),
        None => None,
    };
    Some((sst, sd))
}

/// The slice of a key in the form of the specification.
pub fn parse(key: &str) -> Option<Slice> {
    parse_as(Form::Decimal, key)
}

/// The entry of the slice in `map`, whose keys are slices in either form. An SST alone is no
/// match for a slice with an SD.
pub fn find<'a>(map: &'a Map<String, Value>, sst: u8, sd: Option<u32>) -> Option<&'a Value> {
    let form = form_of_all(map.keys());
    let wanted = (sst, sd.filter(|sd| *sd != NO_SD));
    let entry = map
        .iter()
        .find(|(key, _)| parse_as(form, key) == Some(wanted));
    entry.map(|(_, value)| value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A map with each key as its own value.
    fn map(keys: &[&str]) -> Map<String, Value> {
        keys.iter()
            .map(|key| (key.to_string(), json!(key)))
            .collect()
    }

    fn found(keys: &[&str], sst: u8, sd: Option<u32>) -> Option<String> {
        let map = map(keys);
        let found = find(&map, sst, sd)?;
        found.as_str().map(str::to_string)
    }

    #[test]
    fn a_key_has_the_form_of_the_specification_3911() {
        for (slice, text) in [
            ((1, None), "1"),
            ((16, None), "16"),
            ((255, None), "255"),
            ((0, Some(0)), "0-000000"),
            ((128, Some(0xA)), "128-00000a"),
        ] {
            assert_eq!(key(slice.0, slice.1), text);
            assert_eq!(parse(text), Some(slice));
        }
        assert_eq!(key(1, Some(NO_SD)), "1");
        assert_eq!(parse("128-00000A"), Some((128, Some(0xA))));
        assert_eq!(parse("1-FFFFFF"), Some((1, None)));
        for text in [
            "", "-", "-00000a", "256", "0a", "+1", "1-", "1-+0000a", "1-xyz", " 1",
        ] {
            assert_eq!(parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn an_entry_is_found_in_a_map_of_either_form_3911() {
        // The form of the specification.
        let new = ["1", "80", "128-00000A", "16-ffffff"];
        assert_eq!(found(&new, 1, None).as_deref(), Some("1"));
        assert_eq!(found(&new, 80, None).as_deref(), Some("80"));
        assert_eq!(found(&new, 128, Some(0xA)).as_deref(), Some("128-00000A"));
        assert_eq!(found(&new, 16, None).as_deref(), Some("16-ffffff"));
        // The old one.
        let old = ["01", "80", "80-00000a", "10-ffffff", "fe"];
        assert_eq!(found(&old, 1, None).as_deref(), Some("01"));
        assert_eq!(found(&old, 128, None).as_deref(), Some("80"));
        assert_eq!(found(&old, 128, Some(0xA)).as_deref(), Some("80-00000a"));
        assert_eq!(found(&old, 16, Some(NO_SD)).as_deref(), Some("10-ffffff"));
        assert_eq!(found(&old, 254, None).as_deref(), Some("fe"));
        for sst in [80, 10] {
            assert_eq!(found(&old, sst, None), None, "SST {sst}");
        }
    }

    /// The entry of another slice is never taken for one that is not there.
    #[test]
    fn the_form_is_the_one_of_the_whole_map_3911() {
        // SST 128 is not subscribed, SST 80 is.
        assert_eq!(found(&["1", "80"], 128, None), None);
        assert_eq!(found(&["128", "80"], 80, None).as_deref(), Some("80"));
        // Each key could be both: the form of the specification.
        assert_eq!(found(&["80"], 80, None).as_deref(), Some("80"));
        assert_eq!(found(&["80", "10-00000a"], 128, None), None);
        // A letter in the SD says nothing.
        assert_eq!(found(&["80-0000ab"], 128, Some(0xAB)), None);
        // No writer mixes them. One key of the specification decides, wherever it is.
        assert_eq!(found(&["01", "80", "9"], 80, None).as_deref(), Some("80"));
        assert_eq!(found(&["9", "80", "0a"], 128, None), None);
        assert_eq!(found(&["1", "80", "fe"], 128, None), None);
        // A zero or a letter in one other key is enough for the old form.
        assert_eq!(found(&["01", "80"], 128, None).as_deref(), Some("80"));
        assert_eq!(found(&["80", "fe"], 128, None).as_deref(), Some("80"));
        // What is no slice says nothing.
        assert_eq!(found(&["x", "*", "80"], 80, None).as_deref(), Some("80"));
        assert_eq!(found(&[], 1, None), None);
        // An SST alone is another entry than the SST with an SD.
        assert_eq!(found(&["1"], 1, Some(2)), None);
        assert_eq!(found(&["1-000002"], 1, None), None);
    }
}
