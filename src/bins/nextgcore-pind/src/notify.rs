//! What the PIN server tells the PEMCs of a PIN on its own account (#3136,
//! TS 23.542 §8.5.3.2.3): that it deleted the PIN, or set it inactive. All members are told
//! that another element has the role of PEMC or PEGC, which is asked before (#3368).
//! Application servers are told of service switches (#3586) and of the gateway of a session
//! (#3137).

use crate::context::{PinElementRole, PinEvent, PinNotice};
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::log_redact::target_origin;
use nextgcore_sbi::security::TlsPaths;
use std::net::IpAddr;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// The pauses before the second and the third attempt.
const RETRY_PAUSES: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(5)];
const MAX_URI_LEN: usize = 1024;

/// Where a notification goes.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse(uri: &str) -> Option<Target> {
    if uri.len() > MAX_URI_LEN || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (https, rest) = match uri.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, uri.strip_prefix("http://")?),
    };
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if authority.contains('@') || path.contains('#') || path.starts_with('?') {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, port) = v6.split_once(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            match port {
                "" => (host, None),
                port => (host, Some(port.strip_prefix(':')?)),
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(port) => port.parse().ok().filter(|p| *p != 0)?,
        None if https => 443,
        None => 80,
    };
    if host.is_empty() || host.contains(':') && host.parse::<IpAddr>().is_err() {
        return None;
    }
    Some(Target {
        https,
        host: host.to_ascii_lowercase(),
        port,
        path: if path.is_empty() { "/" } else { path }.to_string(),
    })
}

/// Whether the PIN server sends to `uri`: an absolute http or https URI.
/// `production` takes https only, and no address that means this host or its
/// link: a client could otherwise have the server call its own neighbours.
pub fn uri_is_usable(uri: &str, production: bool) -> bool {
    let Some(target) = parse(uri) else {
        return false;
    };
    !production || target.https && !names_this_host(&target.host)
}

fn names_this_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => {
            ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast()
        }
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.segments()[0] & 0xffc0 == 0xfe80
        }
        // `127.1` and `0x7f000001` are addresses to a resolver, not names.
        Err(_) => host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_digit())),
    }
}

/// Send each notice to each of its addresses, without holding up the caller.
pub fn dispatch(notices: Vec<PinNotice>) {
    for notice in notices {
        for uri in &notice.uris {
            send(uri.clone(), notice.pin_id.clone(), body(&notice));
        }
    }
}

/// Send a notification about a PIN, without holding up the caller.
pub fn send(uri: String, pin_id: String, body: serde_json::Value) {
    tokio::spawn(async move { deliver(&uri, &pin_id, &body, &RETRY_PAUSES).await });
}

fn body(notice: &PinNotice) -> serde_json::Value {
    let mut body = serde_json::json!({"pinId": notice.pin_id});
    match &notice.event {
        PinEvent::Deleted => body["event"] = "PIN_DELETED".into(),
        PinEvent::Deactivated { validity_end } => {
            body["event"] = "PIN_DEACTIVATED".into();
            body["validityEndTime"] = (*validity_end).into();
        }
        PinEvent::RoleChanged {
            role,
            element_id,
            address,
            port,
        } => {
            let pegc = *role == PinElementRole::Pegc;
            body["event"] = if pegc { "PEGC_CHANGED" } else { "PEMC_CHANGED" }.into();
            body["elementId"] = element_id.as_str().into();
            body["pineAddress"] = address.as_deref().into();
            body["port"] = (*port).into();
        }
    }
    body
}

/// A PEMC runs in a UE and is no NF: the address says whether TLS is used, and the
/// server presents no NF certificate to it. The PEMC's certificate is verified
/// against the CA of the SBI, if there is one, else against the public ones.
fn client_config(target: &Target) -> SbiClientConfig {
    let mut config = SbiClientConfig::new(&target.host, target.port)
        .with_connect_timeout(CONNECT_TIMEOUT)
        .with_request_timeout(REQUEST_TIMEOUT);
    if target.https {
        config = config.with_https();
        config.ca_cert =
            Some(TlsPaths::from_env().ca_cert).filter(|path| std::path::Path::new(path).is_file());
    }
    config
}

/// Ask the element at `uri` whether it takes a role (TS 23.542 Table 8.5.10.3.5-1), or the
/// PEMC whether it configured a service switch: only `{"response": "ACCEPT"}` is a yes.
pub async fn ask(uri: &str, pin_id: &str, request: &serde_json::Value) -> bool {
    let Some(target) = parse(uri) else {
        return false;
    };
    let client = SbiClient::new(client_config(&target));
    let answer = match client.post_json(&target.path, request).await {
        Ok(answer) if answer.is_success() => answer.http.content,
        Ok(answer) => Some(format!("status {}", answer.status)),
        Err(e) => Some(e.to_string()),
    };
    let answer = answer.unwrap_or_default();
    let accepted = serde_json::from_str::<serde_json::Value>(&answer)
        .is_ok_and(|answer| answer["response"] == "ACCEPT");
    if !accepted {
        log::info!(
            "PIN {pin_id}: the element at {} did not accept the request",
            target_origin(uri)
        );
    }
    accepted
}

/// Whether the receiver acknowledged the notification. It is tried again after each pause.
async fn deliver(uri: &str, pin_id: &str, body: &serde_json::Value, pauses: &[Duration]) -> bool {
    let Some(target) = parse(uri) else {
        return false;
    };
    let client = SbiClient::new(client_config(&target));
    for attempt in 0..=pauses.len() {
        if attempt > 0 {
            tokio::time::sleep(pauses[attempt - 1]).await;
        }
        let failure = match client.post_json(&target.path, body).await {
            Ok(answer) if answer.is_success() => return true,
            Ok(answer) => format!("status {}", answer.status),
            Err(e) => e.to_string(),
        };
        log::warn!(
            "PIN {pin_id}: the receiver at {} did not take the notification: {failure}",
            target_origin(uri)
        );
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_notification_address_is_an_absolute_uri_3136() {
        let target = |https, host: &str, port, path: &str| {
            Some(Target {
                https,
                host: host.into(),
                port,
                path: path.into(),
            })
        };
        assert_eq!(
            parse("https://Pemc.example/a/b?c=1"),
            target(true, "pemc.example", 443, "/a/b?c=1")
        );
        assert_eq!(
            parse("http://192.0.2.1:8080"),
            target(false, "192.0.2.1", 8080, "/")
        );
        assert_eq!(
            parse("https://[2001:db8::1]:8443/n"),
            target(true, "2001:db8::1", 8443, "/n")
        );
        for bad in [
            "",
            "pemc.example/n",
            "ftp://pemc.example/n",
            "https:///n",
            "https://user@pemc.example/n",
            "https://pemc.example:0/n",
            "https://pemc.example:99999/n",
            "https://2001:db8::1/n",
            "https://[2001:db8::1/n",
            "https://[nonsense]/n",
            "https://pemc.example/n#part",
            "https://pemc.example/a b",
            "https://pemc.example/\r\nx: y",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert!(parse(&format!("https://pemc.example/{}", "a".repeat(MAX_URI_LEN))).is_none());
    }

    #[test]
    fn production_sends_over_https_and_not_to_itself_3136() {
        for (uri, production) in [
            ("https://pemc.example/n", true),
            ("https://192.0.2.1:8443/n", true),
            ("https://[2001:db8::1]/n", true),
            ("http://pemc.example/n", false),
            ("https://localhost/n", false),
            ("https://pemc.localhost./n", false),
            ("https://127.0.0.1/n", false),
            ("https://127.1/n", false),
            ("https://2130706433/n", false),
            ("https://0x7f000001/n", false),
            ("https://0.0.0.0/n", false),
            ("https://169.254.169.254/n", false),
            ("https://[::1]/n", false),
            ("https://[::ffff:127.0.0.1]/n", false),
            ("https://[fe80::1]/n", false),
        ] {
            assert_eq!(uri_is_usable(uri, true), production, "{uri}");
            assert!(uri_is_usable(uri, false), "{uri}");
        }
    }

    #[test]
    fn the_address_says_whether_tls_is_used_3136() {
        let config = |uri| client_config(&parse(uri).unwrap());
        assert_eq!(
            config("https://p.example/n").base_uri(),
            "https://p.example:443"
        );
        assert_eq!(
            config("http://p.example/n").base_uri(),
            "http://p.example:80"
        );
        assert!(config("https://p.example/n").client_cert.is_none());
        assert!(!config("https://p.example/n").insecure_skip_verify);
    }

    /// A PEMC that answers the first request with 503, then 204.
    #[tokio::test]
    async fn a_pemc_gets_the_notice_and_a_failure_is_tried_again_3136() {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let seen: Arc<Mutex<Vec<(String, serde_json::Value)>>> = Arc::default();
        let log = seen.clone();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |request: SbiRequest| {
                let log = log.clone();
                async move {
                    let body = request.http.content.as_deref().unwrap_or("null");
                    let mut log = log.lock().unwrap();
                    log.push((
                        request.header.uri.clone(),
                        serde_json::from_str(body).unwrap(),
                    ));
                    SbiResponse::with_status(if log.len() == 1 { 503 } else { 204 })
                }
            })
            .await
            .unwrap();
        let uri = format!("http://{addr}/pemc/notify");
        let notice = |event| {
            body(&PinNotice {
                pin_id: "pin-1".into(),
                uris: Vec::new(),
                event,
            })
        };
        let deleted = notice(PinEvent::Deleted);
        let refused = deliver(&uri, "pin-1", &deleted, &[]).await;
        assert!(!refused, "503 is no answer");
        assert!(deliver(&uri, "pin-1", &deleted, &[Duration::ZERO]).await);
        assert!(
            deliver(
                &uri,
                "pin-1",
                &notice(PinEvent::Deactivated { validity_end: 77 }),
                &[]
            )
            .await
        );
        let seen = seen.lock().unwrap().clone();
        assert!(seen.iter().all(|(path, _)| path.ends_with("/pemc/notify")));
        assert_eq!(
            seen[1].1,
            serde_json::json!({"pinId": "pin-1", "event": "PIN_DELETED"})
        );
        assert_eq!(
            seen[2].1,
            serde_json::json!({"pinId": "pin-1", "event": "PIN_DEACTIVATED", "validityEndTime": 77})
        );
    }
}
