//! #3406: a UPF that takes a multicast session by unicast transport over N19mb. Its SMF
//! names the tunnel in the ContextUpdate, and the MB-UPF sends one more copy there
//! (TS 23.247 §7.2.1.3 steps 11b to 11d, §7.2.2.2 steps 4 to 6).

use crate::context::MbsSession;
use crate::n4mb::N4mbError;
use crate::n4mb_apply::{self, NotChanged};
use crate::n4mb_rules::Tunnel;
use crate::{lane, mbsmf_self};
use base64::Engine;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The type of the F-TEID IE (TS 29.274 Table 8.1-1).
const F_TEID: u8 = 87;

/// Decode `dlTunnelInfo`: base64 of an F-TEID as in TS 29.274 Figure 8.22-1, from octet 1
/// (TS 29.532 Table 6.2.6.2.5-1). With both addresses the IPv4 one is taken.
pub fn parse_dl_tunnel(info: &str) -> Result<Tunnel, String> {
    let ie = base64::engine::general_purpose::STANDARD
        .decode(info)
        .map_err(|e| format!("not base64: {e}"))?;
    let [F_TEID, l1, l2, _instance, value @ ..] = ie.as_slice() else {
        return Err("not an F-TEID IE".to_string());
    };
    if usize::from(u16::from_be_bytes([*l1, *l2])) != value.len() {
        return Err("the length of the F-TEID is not that of its content".to_string());
    }
    let short = || "the F-TEID is too short".to_string();
    let (head, rest) = value.split_first_chunk::<5>().ok_or_else(short)?;
    let [flags, teid @ ..] = *head;
    let (v4, v6) = (flags & 0x80 != 0, flags & 0x40 != 0);
    let (first, rest) = if v4 {
        let (a, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        (Some(IpAddr::from(Ipv4Addr::from(*a))), rest)
    } else {
        (None, rest)
    };
    let second = if v6 {
        let (a, _) = rest.split_first_chunk::<16>().ok_or_else(short)?;
        Some(IpAddr::from(Ipv6Addr::from(*a)))
    } else {
        None
    };
    let addr = first.or(second).ok_or("the F-TEID has no address")?;
    if addr.is_unspecified() || addr.is_multicast() {
        return Err(format!("{addr} is not the address of a UPF"));
    }
    Ok(Tunnel {
        addr,
        teid: u32::from_be_bytes(teid),
    })
}

/// Have the MB-UPF send the session `id` to `tunnel`, which `smf` named. Nothing is kept
/// when it does not.
pub async fn start(id: u64, smf: String, tunnel: Tunnel) -> Result<(), NotChanged> {
    let changed = n4mb_apply::change(id, |s| {
        s.upf_tunnels.insert(tunnel, smf.clone());
        Ok(())
    })
    .await?;
    if changed.on_mb_upf {
        return Ok(());
    }
    // No MB-UPF has the session at the moment, so the start fails.
    if !changed.before.upf_tunnels.contains_key(&tunnel) {
        remove(id, |t, _| *t == tunnel).await;
    }
    Err(NotChanged::MbUpf(N4mbError::Timeout))
}

/// The SMF `smf` ends the use of `tunnel`, or of all that it named. Returns whether it has
/// others left.
///
/// A named tunnel goes whichever SMF had brought it: several may use one UPF, only the
/// first is given the new tunnel and only the last sees it released (TS 23.247 §7.2.1.3
/// step 11a, §7.2.2.2 step 3).
pub async fn end(id: u64, smf: &str, tunnel: Option<Tunnel>) -> bool {
    let left = remove(id, |t, of| match tunnel {
        Some(tunnel) => *t == tunnel,
        None => of == smf,
    })
    .await;
    left.is_some_and(|s| s.upf_tunnels.values().any(|of| of == smf))
}

/// Forget the UPF tunnels that `which` selects, and have the MB-UPF stop sending there.
/// When it cannot be reached it is told later, see [`n4mb_apply::apply`].
async fn remove(id: u64, which: impl Fn(&Tunnel, &str) -> bool) -> Option<MbsSession> {
    let find = || mbsmf_self().read().ok()?.session_find_by_id(id);
    let tmgi = find()?.tmgi;
    let (removed, session) = {
        // After a start that is still under way, or its tunnel would stay.
        let _turn = lane::enter_n4mb(&tmgi).await;
        mbsmf_self().read().ok()?.session_modify(id, |s| {
            let had = s.upf_tunnels.len();
            s.upf_tunnels.retain(|t, of| !which(t, of));
            s.upf_tunnels.len() < had
        })?
    };
    if removed {
        n4mb_apply::apply(id).await;
    }
    Some(session)
}

#[cfg(test)]
#[path = "n19mb_test.rs"]
mod tests;
