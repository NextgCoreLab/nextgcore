//! `--ue-ipv6-subnets` (#3539): the IPv6 subnets of the UEs, which the kernel is to route to the
//! TUN device, as it does the IPv4 subnet of `--tun-ip`.

use crate::nat_exclude::Outcome;
use std::collections::BTreeSet;
use std::io;
use std::net::Ipv6Addr;

/// The setting: the flag, else `UPF_UE_IPV6_SUBNETS`; `ADDRESS/LENGTH`, comma-separated. Host
/// bits are cleared, for the kernel takes no route with them, and an entry that says the same
/// as another is dropped. A bad entry is an error, so the UPF refuses to start.
pub fn setting(flag: &str, env: Option<String>) -> Result<Vec<String>, String> {
    let list = match flag.trim() {
        "" => env.unwrap_or_default(),
        flag => flag.to_string(),
    };
    let subnet = |entry: &str| {
        let parsed = entry.split_once('/').and_then(|(address, length)| {
            let address: Ipv6Addr = address.parse().ok()?;
            Some((
                address,
                length.parse().ok().filter(|l| (1..=128).contains(l))?,
            ))
        });
        let (address, length): (Ipv6Addr, u32) = parsed
            .ok_or_else(|| format!("'{entry}' is not an IPv6 subnet such as 2001:db8::/48"))?;
        Ok((u128::from(address) & (u128::MAX << (128 - length)), length))
    };
    let entries = list.split(',').map(str::trim).filter(|s| !s.is_empty());
    let subnets = entries
        .map(subnet)
        .collect::<Result<BTreeSet<_>, String>>()?;
    let text = |(address, length)| format!("{}/{length}", Ipv6Addr::from(address));
    Ok(subnets.into_iter().map(text).collect())
}

/// Route each of `subnets` to `tun` with `ip`. One that fails is logged: IPv4 works without it.
/// Returns how many are in place.
pub fn install(
    subnets: &[String],
    tun: &str,
    mut ip: impl FnMut(&[&str]) -> io::Result<Outcome>,
) -> usize {
    let mut installed = 0;
    for subnet in subnets {
        // `replace` succeeds when an earlier run or the operator has added the route already.
        let why = match ip(&["-6", "route", "replace", subnet, "dev", tun]) {
            Ok(done) if done.ok => {
                log::info!("IPv6 subnet {subnet} is routed to {tun}");
                installed += 1;
                continue;
            }
            Ok(done) => done.stderr.trim().to_string(),
            Err(e) => e.to_string(),
        };
        log::warn!(
            "IPv6 subnet {subnet} (--ue-ipv6-subnets) is not routed to {tun}, so its UEs get no \
             downlink packets: {why}. Is IPv6 on in the kernel (net.ipv6.conf.{tun}.disable_ipv6)?"
        );
    }
    installed
}

/// The real `ip` (no shell).
pub fn system_ip(args: &[&str]) -> io::Result<Outcome> {
    let out = std::process::Command::new("ip").args(args).output()?;
    Ok(Outcome {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_is_a_list_of_subnets_3539() {
        assert_eq!(setting("", None), Ok(vec![]), "nothing by default");
        assert_eq!(setting(" , ", None), Ok(vec![]));
        let env = Some("2001:db8:46::/48".to_string());
        assert_eq!(setting("", env.clone()).unwrap(), ["2001:db8:46::/48"]);
        assert_eq!(
            setting("2001:db8:45::1/48, fd00::/8,2001:db8:45::/48", env).unwrap(),
            ["2001:db8:45::/48", "fd00::/8"],
            "the flag wins, host bits are cleared, and none is there twice"
        );
        assert_eq!(setting("::1/128", None).unwrap(), ["::1/128"]);
        for bad in [
            "2001:db8::",
            "2001:db8::/0",
            "2001:db8::/129",
            "10.45.0.0/16",
            "x/48",
            "2001:db8::/",
        ] {
            assert!(setting(bad, None).unwrap_err().contains(bad), "{bad}");
        }
    }

    /// Each subnet gets its route, also when that of another fails, and a kernel without IPv6
    /// or a missing `ip` ends nothing.
    #[test]
    fn each_subnet_is_routed_to_the_device_3539() {
        let subnets = ["2001:db8:45::/48".to_string(), "fd00::/8".to_string()];
        let mut calls = Vec::new();
        let installed = install(&subnets, "ogstun", |args| {
            calls.push(args.join(" "));
            Ok(Outcome {
                ok: calls.len() == 2,
                ..Default::default()
            })
        });
        assert_eq!(installed, 1);
        assert_eq!(
            calls,
            [
                "-6 route replace 2001:db8:45::/48 dev ogstun",
                "-6 route replace fd00::/8 dev ogstun"
            ]
        );
        let missing = |_: &[&str]| Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(install(&subnets, "ogstun", missing), 0);
        let none = |_: &[&str]| -> io::Result<Outcome> { panic!("nothing to route") };
        assert_eq!(install(&[], "ogstun", none), 0);
    }
}
