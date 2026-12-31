//! The S-NSSAI of the home PLMN for the PDU session of a roamer (`hplmnSnssai`, TS 29.502 Table
//! 6.1.6.2.2-1). The subscription is in terms of the home PLMN, so the UDM gets this one, and the
//! UE and the CHF get both. The NG-RAN, the UPF, the PCF and the NSACF have the S-NSSAI of the
//! serving PLMN.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::context::PolicyBinding;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeSlice {
    pub sst: u8,
    /// 6 hexadecimal digits.
    pub sd: Option<String>,
}

impl HomeSlice {
    /// The one of a SmContextCreateData, or `Err` for a value that is no S-NSSAI.
    pub fn of_create(body: &Value) -> Result<Option<Self>, &'static str> {
        let given = match &body["hplmnSnssai"] {
            Value::Null => return Ok(None),
            given => given,
        };
        let sst = given["sst"].as_u64().and_then(|sst| sst.try_into().ok());
        let sst = sst.ok_or("hplmnSnssai.sst is not a number from 0 to 255")?;
        let sd = match &given["sd"] {
            Value::Null => None,
            Value::String(sd) if crate::policy::valid_sd(sd) => Some(sd.clone()),
            _ => return Err("hplmnSnssai.sd is not 6 hexadecimal digits"),
        };
        Ok(Some(Self { sst, sd }))
    }

    pub fn slice(&self) -> (u8, Option<&str>) {
        (self.sst, self.sd.as_deref())
    }

    pub fn to_json(&self) -> Value {
        let mut slice = json!({ "sst": self.sst });
        if let Some(sd) = &self.sd {
            slice["sd"] = sd.as_str().into();
        }
        slice
    }
}

impl PolicyBinding {
    /// The S-NSSAI that the subscription of the UE has for the session.
    pub fn subscribed_slice(&self) -> (u8, Option<&str>) {
        match &self.home_slice {
            Some(home) => home.slice(),
            None => (self.sst, self.sd.as_deref()),
        }
    }
}

/// The value of the S-NSSAI IE (TS 24.501 §9.11.2.8). `FFFFFF` is "no SD".
pub fn nas_value(sst: u8, sd: Option<u32>, home: Option<&HomeSlice>) -> Vec<u8> {
    let octets = |sd: u32| sd.to_be_bytes()[1..].to_vec();
    let own = sd.map(octets).unwrap_or_default();
    let Some(home) = home else {
        return [vec![sst], own].concat();
    };
    let home_sd = home.sd.as_deref();
    let home_sd = home_sd.and_then(|sd| u32::from_str_radix(sd, 16).ok());
    let home_sd = home_sd.filter(|sd| *sd != 0xFF_FFFF);
    let own = match own.is_empty() && home_sd.is_some() {
        // No length of the IE has a mapped SD and no SD.
        true => vec![0xFF; 3],
        false => own,
    };
    let home_sd = home_sd.map(octets).unwrap_or_default();
    [vec![sst], own, vec![home.sst], home_sd].concat()
}
