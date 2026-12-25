//! The data network of a DNS context and of a DNS listener (#3051).
//!
//! Two data networks can give the same private address to two UEs (TS 23.501 §5.6.12
//! NOTE 1), so an address says which session a query belongs to only together with the
//! data network it came from. A context gets it from the SMF's create body. A listener
//! gets it from the configuration: each data network reaches its own listener address.

/// A DNN and an S-NSSAI, each if known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataNetwork {
    /// The network identifier of the DNN, in lower case.
    dnn: Option<String>,
    /// SST and SD, the SD in upper case. No SD and the value `FFFFFF` are the same (TS
    /// 23.003 §28.4.2).
    s_nssai: Option<(u8, Option<String>)>,
}

impl DataNetwork {
    /// `None` when `dnn` is empty or `sd` is not six hexadecimal digits.
    pub fn new(dnn: Option<&str>, s_nssai: Option<(u8, Option<&str>)>) -> Option<Self> {
        let dnn = match dnn {
            Some(raw) => Some(Some(network_identifier(raw)).filter(|d| !d.is_empty())?),
            None => None,
        };
        let s_nssai = match s_nssai {
            Some((sst, Some(sd))) => {
                if sd.len() != 6 || !sd.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let sd = sd.to_ascii_uppercase();
                Some((sst, Some(sd).filter(|sd| sd != "FFFFFF")))
            }
            Some((sst, None)) => Some((sst, None)),
            None => None,
        };
        Some(Self { dnn, s_nssai })
    }

    /// The `dnn` and `sNssai` of a DNS context body. A value that cannot be read counts as
    /// not given.
    pub fn from_context_body(body: &serde_json::Value) -> Self {
        let dnn = Self::new(body.get("dnn").and_then(|v| v.as_str()), None);
        let s_nssai = body.get("sNssai").and_then(|s| {
            let sst = u8::try_from(s.get("sst")?.as_u64()?).ok()?;
            Self::new(None, Some((sst, s.get("sd").and_then(|v| v.as_str()))))
        });
        Self {
            dnn: dnn.and_then(|n| n.dnn),
            s_nssai: s_nssai.and_then(|n| n.s_nssai),
        }
    }

    /// As the `sNssaiEasdfInfoList` of an EasdfInfo (TS 29.510 §6.1.6.2.78), `None` for every
    /// network. The type has no place for a DNN without a slice.
    #[cfg(feature = "dns-udp")]
    pub fn info_items(&self) -> Result<Option<serde_json::Value>, &'static str> {
        let Some((sst, sd)) = &self.s_nssai else {
            return match self.dnn {
                Some(_) => Err("it has a dnn without s_nssai"),
                None => Ok(None),
            };
        };
        let mut s_nssai = serde_json::json!({ "sst": sst });
        if let Some(sd) = sd {
            s_nssai["sd"] = serde_json::json!(sd);
        }
        let dnn = self.dnn.as_deref().unwrap_or("*");
        Ok(Some(serde_json::json!([
            { "sNssai": s_nssai, "dnnEasdfInfoList": [{ "dnn": dnn }] }
        ])))
    }

    /// Whether a listener of this network serves a session of `session`. What the listener
    /// does not name fits every session; what it names the session must have.
    pub fn serves(&self, session: &Self) -> bool {
        (self.dnn.is_none() || self.dnn == session.dnn)
            && (self.s_nssai.is_none() || self.s_nssai == session.s_nssai)
    }
}

/// A DNN without its operator identifier `mnc<MNC>.mcc<MCC>.gprs` (TS 23.003 §9.1), in lower
/// case: an SMF may send either form.
fn network_identifier(dnn: &str) -> String {
    let dnn = dnn.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = dnn.split('.').collect();
    let code = |label: &str, prefix: &str| {
        label
            .strip_prefix(prefix)
            .is_some_and(|d| d.len() == 3 && d.bytes().all(|b| b.is_ascii_digit()))
    };
    match labels.as_slice() {
        [ni @ .., mnc, mcc, "gprs"] if !ni.is_empty() && code(mnc, "mnc") && code(mcc, "mcc") => {
            ni.join(".")
        }
        _ => dnn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(dnn: Option<&str>, s_nssai: Option<(u8, Option<&str>)>) -> DataNetwork {
        DataNetwork::new(dnn, s_nssai).expect("valid")
    }

    #[test]
    fn a_listener_serves_the_sessions_of_its_network_3051() {
        let session = DataNetwork::from_context_body(&serde_json::json!({
            "dnn": "Internet.mnc001.mcc001.gprs",
            "sNssai": {"sst": 1, "sd": "00000a"},
        }));
        for serves in [
            network(None, None),
            network(Some("internet"), None),
            network(None, Some((1, Some("00000A")))),
            network(Some("INTERNET"), Some((1, Some("00000A")))),
        ] {
            assert!(serves.serves(&session), "{serves:?}");
        }
        for other in [
            network(Some("ims"), None),
            network(Some("internet"), Some((1, None))),
            network(None, Some((2, Some("00000A")))),
        ] {
            assert!(!other.serves(&session), "{other:?}");
        }
        let unnamed = DataNetwork::from_context_body(&serde_json::json!({"dnn": 5}));
        assert_eq!(unnamed, DataNetwork::default());
        assert!(!network(Some("internet"), None).serves(&unnamed));
    }

    #[test]
    fn names_are_compared_in_one_form_3051() {
        assert_eq!(network_identifier("a.b.mnc001.mcc001.gprs."), "a.b");
        assert_eq!(
            network_identifier("mnc001.mcc001.gprs"),
            "mnc001.mcc001.gprs"
        );
        assert_eq!(network_identifier("corp.gprs"), "corp.gprs");
        assert_eq!(
            network(None, Some((1, Some("ffffff")))),
            network(None, Some((1, None)))
        );
        assert!(DataNetwork::new(Some(" "), None).is_none());
        assert!(DataNetwork::new(None, Some((1, Some("10203")))).is_none());
    }
}
