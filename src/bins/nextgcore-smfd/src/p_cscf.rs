//! The P-CSCF addresses that the UE is told in the accept of a session for IMS (#3866,
//! TS 24.501 §6.4.1.3), in the Extended protocol configuration options (TS 24.008 §10.5.6.3).
//!
//! `smf.ims` names them by DNN. The values of the options are never logged.

use crate::eps_iwk::pco_container;
use crate::event_exposure::same_dnn;
use crate::{context, SessionAddress};
use std::net::IpAddr;

/// From the UE the request, from the network one address.
const IPV6: u16 = 0x0001;
const IPV4: u16 = 0x000C;

/// One entry of `smf.ims`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImsYaml {
    dnn: String,
    p_cscf: Vec<String>,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    dnn: String,
    p_cscf: Vec<IpAddr>,
}

/// Check `smf.ims`.
pub fn parse(yaml: Vec<ImsYaml>) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    for (n, entry) in (1..).zip(yaml) {
        if entry.dnn.trim().is_empty() {
            return Err(format!("entry {n}: the DNN is empty"));
        }
        if entries.iter().any(|e| same_dnn(&e.dnn, &entry.dnn)) {
            return Err(format!("entry {n}: an entry before is for the same DNN"));
        }
        if entry.p_cscf.is_empty() {
            return Err(format!("entry {n}: p_cscf has no address"));
        }
        let mut p_cscf = Vec::new();
        for text in entry.p_cscf {
            let address = text.parse().ok().filter(|a: &IpAddr| {
                let of_all = matches!(a, IpAddr::V4(a) if a.is_broadcast());
                !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || of_all)
            });
            let address = address.ok_or_else(|| {
                format!("entry {n}: p_cscf '{text}' is not an IP address that a UE can reach")
            })?;
            if p_cscf.contains(&address) {
                return Err(format!("entry {n}: p_cscf has '{text}' twice"));
            }
            p_cscf.push(address);
        }
        let dnn = entry.dnn;
        entries.push(Entry { dnn, p_cscf });
    }
    Ok(entries)
}

/// What a UE asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Asked {
    v4: bool,
    v6: bool,
}

impl Asked {
    /// From the options in the request of the UE. Contents of a request are ignored.
    pub(crate) fn of(options: Option<&[u8]>) -> Self {
        let has = |id| options.is_some_and(|o| pco_container(o, id).is_some());
        Self {
            v4: has(IPV4),
            v6: has(IPV6),
        }
    }
}

/// The containers for a session to `dnn` of a UE that has `asked` and has the addresses `ue`:
/// one for each address, in the order of the configuration.
fn containers(entries: &[Entry], dnn: &str, ue: SessionAddress, asked: Asked) -> Vec<u8> {
    let entry = entries.iter().find(|e| same_dnn(&e.dnn, dnn));
    let mut containers = Vec::new();
    for address in entry.iter().flat_map(|e| &e.p_cscf) {
        match address {
            IpAddr::V4(a) if asked.v4 && ue.v4.is_some() => {
                containers.extend(IPV4.to_be_bytes());
                containers.push(4);
                containers.extend(a.octets());
            }
            IpAddr::V6(a) if asked.v6 && ue.v6.is_some() => {
                containers.extend(IPV6.to_be_bytes());
                containers.push(16);
                containers.extend(a.octets());
            }
            _ => {}
        }
    }
    containers
}

/// [`containers`] by the configuration.
pub(crate) fn for_ue(dnn: &str, ue: SessionAddress, asked: Asked) -> Vec<u8> {
    match context::smf_self().read() {
        Ok(ctx) => containers(&ctx.ims, dnn, ue, asked),
        Err(_) => Vec::new(),
    }
}
