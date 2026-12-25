//! Redaction of callback URIs before they reach a log line (#940 review).
//!
//! Some callback URIs carry a bearer secret in their path: the AMF's NF status
//! notification URI (`.../nf-status-notify/{token}`, #940), its UECM
//! deregistration callback (`.../dereg-notify/{token}`, #753) and the NWDAF's
//! AMF location-report callback (`.../amf-location-notify/{token}`,
//! nextgsim#466) and its AMF UES_IN_AREA callback
//! (`.../amf-ues-in-area-notify/{token}`, nextgsim#465), and the AnLF's
//! MLModelProvision notify callback (`.../mtlf-model-notify/{token}`,
//! nextgsim#468). Anyone who reads
//! the log could use the token to forge a notification, and logs are shipped and
//! retained far more widely than the NF that holds the token.

/// Path segments whose NEXT segment is a callback token.
pub const CALLBACK_TOKEN_SEGMENTS: [&str; 31] = [
    "nf-status-notify",
    "dereg-notify",
    "amf-location-notify",
    "amf-ues-in-area-notify",
    // udmd's Namf_EventExposure subsChangeNotifyUri (nextgcore#1440).
    "ee-amf-subs-change",
    // The AnLF's Nnwdaf_MLModelProvision notifUri (nextgsim#468).
    "mtlf-model-notify",
    // The MTLF's Nnwdaf_MLModelMonitor notificationUri (nextgsim#468).
    "mlmodel-monitor-notify",
    // The FL server's Nnwdaf_MLModelTraining notifUri (nextgsim#482).
    "fl-train",
    // The federated model consumer's Nnwdaf_MLModelProvision notifUri
    // (nextgsim#482).
    "hfl-prov",
    // eesd's notificationDestination at the NEF for UE locations (#3044).
    "ees-ue-location-notify",
    // eesd's demo d443a QOS_MON notify route (#1519).
    "qos-mon",
    // amfd's ucmfNotificationUri, AM / UE policy notificationUris and
    // smContextStatusUri (nextgcore#1518).
    "ucmf-notify",
    "am-policy-notify",
    "ue-policy-notify",
    "sm-context-status",
    // smfd's SmPolicyContextData notificationUri and Nudm_SDM callbackReference
    // (nextgcore#1518).
    "sm-policy-notify",
    "sdm-notify",
    // smfd's paging n1n2FailureTxfNotifURI (nextgcore#1631).
    "n1-n2-failure",
    // smfd's EASDF DNS context notificationUri (nextgcore#1518).
    "easdf-dns-report",
    // pcfd's PolicyDataSubscription notificationUri, and its UE-policy
    // n1NotifyCallbackUri, CONNECTIVITY_STATE_REPORT eventNotifyUri and
    // n1n2FailureTxfNotifURI (nextgcore#1518).
    "policy-data-change-notify",
    // pcfd's cleanUpCallbackUri at the BSF (nextgcore#3009).
    "bsf-stale-registration",
    "n1-message-notify",
    "connectivity-state-notify",
    "n1n2-failure-notify",
    // nefd's producer (AMF/UDM) eventNotifyUri / callbackReference (nextgcore#1518).
    "nef-ee-notify",
    // lmfd's N1N2MessageSubscribe / NonUeN2InfoSubscribe n2NotifyCallbackUri; its
    // n1NotifyCallbackUri uses `n1-message-notify` above (nextgcore#1518).
    "n2-info-notify",
    // dccfd's producer event-exposure notificationURI (nextgcore#1518).
    "dccf-data-notify",
    // smfd's REACHABILITY_REPORT eventNotifyUri (nextgcore#1707).
    "ue-reachability",
    // amfd's Nudm_SDM callbackReference (nextgcore#1748).
    "sdmsubscription-notify",
    // udmd's Nudr_DM data-change callbackReference (nextgcore#1775).
    "udr-data-change",
    // mbsmfd's Namf_MBSBroadcast ContextCreate notifyUri (nextgcore#1796).
    "amf-context-status",
];

/// What a redacted segment is replaced with.
pub const REDACTED: &str = "<redacted>";

/// `uri` (an absolute URI or a path) with the segment after each
/// [`CALLBACK_TOKEN_SEGMENTS`] entry replaced by [`REDACTED`]. Everything else,
/// the query included, is kept.
pub fn redact_callback_tokens(uri: &str) -> String {
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (uri, None),
    };
    let mut out: Vec<&str> = Vec::new();
    let mut redact_next = false;
    for segment in path.split('/') {
        if redact_next && !segment.is_empty() {
            out.push(REDACTED);
        } else {
            out.push(segment);
        }
        redact_next = CALLBACK_TOKEN_SEGMENTS.contains(&segment);
    }
    let mut redacted = out.join("/");
    if let Some(q) = query {
        redacted.push('?');
        redacted.push_str(q);
    }
    redacted
}

/// A subscriber-supplied callback URI as it may be logged by the NF that calls
/// it: scheme and authority kept, the last path segment replaced by
/// [`REDACTED`], the query dropped. The NRF cannot know which part of a third
/// party's callback URI is secret; the last segment is where a per-subscription
/// token goes (TS 29.510 leaves `nfStatusNotificationUri` opaque).
pub fn redact_last_segment(uri: &str) -> String {
    let uri = uri.split(['?', '#']).next().unwrap_or(uri);
    let after_scheme = uri.find("://").map_or(0, |i| i + 3);
    let Some(path_at) = uri[after_scheme..].find('/').map(|i| i + after_scheme) else {
        return uri.to_string();
    };
    let path = uri[path_at..].trim_end_matches('/');
    match path.rfind('/') {
        Some(last) if last + 1 < path.len() => {
            format!("{}{}/{REDACTED}", &uri[..path_at], &path[..last])
        }
        _ => uri.to_string(),
    }
}

/// What a callback URI that cannot be read as `http(s)://authority/...` is
/// named as: no part of it.
pub const UNPARSEABLE: &str = "<unparseable callback URI>";

/// A subscriber-supplied callback URI as an error string or a log line may
/// name it (#2575), whoever the subscriber is: `scheme://host[:port]` plus the
/// path with its last non-empty segment, and every segment after a
/// [`CALLBACK_TOKEN_SEGMENTS`] entry, replaced by [`REDACTED`]. The query, the
/// fragment and any userinfo are dropped.
///
/// It does not rely on the known-segment list alone: a third-party consumer's
/// token segment is not in it, and the last segment is where a
/// per-subscription token goes. Unlike [`redact_last_segment`], a string that
/// is not an absolute `http`/`https` URI is named as [`UNPARSEABLE`] only, and
/// an authority with anything but host and port characters is redacted too.
pub fn redact_callback_uri(uri: &str) -> String {
    let lower = uri.get(..8).unwrap_or(uri).to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("https://") {
        ("https", &uri[8..])
    } else if lower.starts_with("http://") {
        ("http", &uri[7..])
    } else {
        return UNPARSEABLE.to_string();
    };
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    // Userinfo (`user:secret@host`) is dropped: it is a credential.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host_chars = |c: char| c.is_ascii_alphanumeric() || ".-_:[]%".contains(c);
    let authority = if !authority.is_empty() && authority.chars().all(host_chars) {
        authority
    } else {
        REDACTED
    };
    let known = redact_callback_tokens(path);
    let mut segments: Vec<&str> = known.split('/').collect();
    if let Some(last) = segments.iter().rposition(|s| !s.is_empty()) {
        segments[last] = REDACTED;
        segments.truncate(last + 1);
    }
    format!("{scheme}://{authority}{}", segments.join("/"))
}

/// What the SBI client's own errors name of a target URI (#2576):
/// `scheme://host[:port]`, never the path, query, fragment or userinfo. The
/// target of a notification is the subscriber's callback URI, token included,
/// and callers log these errors. An authority that is not host and port
/// characters with a numeric port is replaced by [`REDACTED`]; anything but an
/// absolute `http`/`https` URI is named as `<not an absolute URI>`.
pub fn target_origin(uri: &str) -> String {
    let (scheme, rest) = match uri.split_once("://") {
        Some((s, rest)) if s.eq_ignore_ascii_case("https") => ("https", rest),
        Some((s, rest)) if s.eq_ignore_ascii_case("http") => ("http", rest),
        _ => return "<not an absolute URI>".to_string(),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    // `[v6]`, `[v6]:port`, `host` or `host:port`.
    let (host, port) = match authority.strip_prefix('[').and_then(|a| a.split_once(']')) {
        Some((v6, "")) => (v6, None),
        Some((v6, after)) => (v6, Some(after.strip_prefix(':').unwrap_or("?"))),
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let v6 = authority.starts_with('[');
    let host_ok = !host.is_empty()
        && host.chars().all(|c| {
            if v6 {
                c.is_ascii_hexdigit() || c == ':' || c == '.'
            } else {
                c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'
            }
        });
    if host_ok && port.is_none_or(|p| p.parse::<u16>().is_ok()) {
        format!("{scheme}://{authority}")
    } else {
        format!("{scheme}://{REDACTED}")
    }
}

/// Why a send to a subscriber-supplied callback failed, as an error string or
/// a log line may say it (#2575): the kind only, never the client's own text
/// (which names at most the target's origin since #2576).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailure {
    /// The client refused the target URI before sending.
    InvalidUri,
    /// No connection: refused, unreachable, TLS or a connect timeout.
    Connect,
    /// Sent, and no answer in time.
    Timeout,
    /// Answered with a non-2xx status.
    Status(u16),
    /// Any other transport failure.
    Transport,
}

impl SendFailure {
    /// The kind of `error`, read from its variant only.
    pub fn of(error: &crate::error::SbiError) -> Self {
        use crate::error::SbiError;
        match error {
            SbiError::InvalidUri(_) => Self::InvalidUri,
            SbiError::ConnectionError(_) | SbiError::TlsError(_) => Self::Connect,
            SbiError::Timeout => Self::Timeout,
            SbiError::HttpError { status, .. } => Self::Status(*status),
            _ => Self::Transport,
        }
    }
}

impl std::fmt::Display for SendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUri => f.write_str("invalid-uri"),
            Self::Connect => f.write_str("connect"),
            Self::Timeout => f.write_str("timeout"),
            Self::Status(status) => write!(f, "status {status}"),
            Self::Transport => f.write_str("transport"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// nextgcore#1440: udmd's subsChangeNotifyUri token.
    #[test]
    fn the_udm_subscription_change_token_is_redacted() {
        assert_eq!(
            redact_callback_tokens("http://udm:7777/nudm-callback/v1/ee-1/ee-amf-subs-change/f00d"),
            "http://udm:7777/nudm-callback/v1/ee-1/ee-amf-subs-change/<redacted>"
        );
    }

    /// nextgcore#1518: smfd's SM policy and SDM notification URIs.
    #[test]
    fn the_smf_policy_and_sdm_notify_tokens_are_redacted_1518() {
        assert_eq!(
            redact_callback_tokens(
                "http://smf:7777/nsmf-callback/v1/7/sm-policy-notify/f00d/update"
            ),
            "http://smf:7777/nsmf-callback/v1/7/sm-policy-notify/<redacted>/update"
        );
        assert_eq!(
            redact_callback_tokens("/nsmf-callback/v1/7/sdm-notify/f00d"),
            "/nsmf-callback/v1/7/sdm-notify/<redacted>"
        );
    }

    #[test]
    fn callback_tokens_are_redacted_and_the_rest_kept() {
        assert_eq!(
            redact_callback_tokens("/namf-callback/v1/nf-status-notify/0123abcd"),
            "/namf-callback/v1/nf-status-notify/<redacted>"
        );
        assert_eq!(
            redact_callback_tokens(
                "http://amf:7777/namf-callback/v1/imsi-001/dereg-notify/feed?x=1"
            ),
            "http://amf:7777/namf-callback/v1/imsi-001/dereg-notify/<redacted>?x=1"
        );
        // nextgsim#466: the NWDAF's AMF location-report callback.
        assert_eq!(
            redact_callback_tokens("/nnwdaf-callback/v1/amf-location-notify/9f0e1d2c"),
            "/nnwdaf-callback/v1/amf-location-notify/<redacted>"
        );
        // nextgsim#465: the NWDAF's AMF UES_IN_AREA callback.
        assert_eq!(
            redact_callback_tokens("/nnwdaf-callback/v1/amf-ues-in-area-notify/0a1b2c3d"),
            "/nnwdaf-callback/v1/amf-ues-in-area-notify/<redacted>"
        );
        // nextgsim#468: the MTLF's MLModelMonitor notify callback.
        assert_eq!(
            redact_callback_tokens("/nnwdaf-callback/v1/mlmodel-monitor-notify/abc1"),
            "/nnwdaf-callback/v1/mlmodel-monitor-notify/<redacted>"
        );
        assert_eq!(
            redact_callback_tokens("/nnwdaf-callback/v1/fl-train/abc1"),
            "/nnwdaf-callback/v1/fl-train/<redacted>"
        );
        assert_eq!(
            redact_callback_tokens("/nnwdaf-callback/v1/hfl-prov/abc1"),
            "/nnwdaf-callback/v1/hfl-prov/<redacted>"
        );
        // nextgsim#468: the AnLF's MLModelProvision notify callback.
        assert_eq!(
            redact_callback_tokens("/nnwdaf-callback/v1/mtlf-model-notify/77aa"),
            "/nnwdaf-callback/v1/mtlf-model-notify/<redacted>"
        );
        assert_eq!(
            redact_callback_tokens("/namf-callback/v1/nf-status-notify"),
            "/namf-callback/v1/nf-status-notify"
        );
        assert_eq!(
            redact_callback_tokens("/nsmf-pdusession/v1/sm-contexts/1/modify"),
            "/nsmf-pdusession/v1/sm-contexts/1/modify"
        );
    }

    #[test]
    fn the_last_segment_of_a_subscriber_uri_is_redacted() {
        assert_eq!(
            redact_last_segment("http://10.0.0.1:7777/namf-callback/v1/nf-status-notify/s3cr3t"),
            "http://10.0.0.1:7777/namf-callback/v1/nf-status-notify/<redacted>"
        );
        assert_eq!(
            redact_last_segment("http://smf.example.com/notify?token=s3cr3t"),
            "http://smf.example.com/<redacted>"
        );
        assert_eq!(
            redact_last_segment("http://smf.example.com"),
            "http://smf.example.com"
        );
        assert_eq!(
            redact_last_segment("http://smf.example.com/"),
            "http://smf.example.com/"
        );
    }

    /// #2576: only scheme, host and port of a target URI are ever named.
    #[test]
    fn a_target_uri_is_named_by_its_origin_2576() {
        for (uri, want) in [
            (
                "http://10.0.0.1:7777/cb/SECRET?k=SECRET#SECRET",
                "http://10.0.0.1:7777",
            ),
            ("HTTPS://af.example/SECRET", "https://af.example"),
            ("http://af.example?k=SECRET", "http://af.example"),
            ("http://af.example#SECRET", "http://af.example"),
            ("https://[::1]:8443/SECRET x", "https://[::1]:8443"),
            ("https://[fd00::1]/SECRET", "https://[fd00::1]"),
            // Userinfo is a credential, also where its password looks like a port.
            ("http://u:SECRET@h:80/x", "http://h:80"),
            ("http://u:SECRET/x@h", "http://<redacted>"),
            // Not host characters, or not a port: a token could be there.
            ("http://SECRET x/y", "http://<redacted>"),
            ("http://h:SECRET/y", "http://<redacted>"),
            ("http://[SECRET]/y", "http://<redacted>"),
            ("http://[::1]SECRET/y", "http://<redacted>"),
            ("http:///SECRET", "http://<redacted>"),
            ("/cb/SECRET", "<not an absolute URI>"),
            ("ftp://h/SECRET", "<not an absolute URI>"),
            ("", "<not an absolute URI>"),
        ] {
            assert_eq!(target_origin(uri), want, "{uri}");
        }
    }

    /// #2575: any consumer's callback URI, named for an error string or a log
    /// line. No 8-character piece of the planted token survives in any shape.
    #[test]
    fn a_callback_uri_is_named_without_its_token_2575() {
        const TOKEN: &str = "c0ffee5ecret7a1b2c3d4e";
        let pieces = |s: &str| {
            (0..=TOKEN.len() - 8)
                .map(|i| &TOKEN[i..i + 8])
                .filter(|p| s.contains(p))
                .count()
        };
        let cases = [
            // A known segment, the last one.
            (
                format!("http://nwdaf:7777/nnwdaf-callback/v1/amf-location-notify/{TOKEN}"),
                "http://nwdaf:7777/nnwdaf-callback/v1/amf-location-notify/<redacted>",
            ),
            // A third party's unknown segment, a trailing slash, a query.
            (
                format!("https://af.example:8443/cb/{TOKEN}/?k={TOKEN}#{TOKEN}"),
                "https://af.example:8443/cb/<redacted>",
            ),
            // A known segment followed by more path: both are redacted.
            (
                format!("http://10.0.0.5/x/dereg-notify/{TOKEN}/tail"),
                "http://10.0.0.5/x/dereg-notify/<redacted>/<redacted>",
            ),
            // A space (the client refuses it): the last segment goes whole.
            (
                format!("http://127.0.0.1:9/amf-location-notify/{TOKEN} x"),
                "http://127.0.0.1:9/amf-location-notify/<redacted>",
            ),
            // Userinfo is a credential; an IPv6 authority is kept.
            (
                format!("http://u:{TOKEN}@[::1]:80/n/{TOKEN}"),
                "http://[::1]:80/n/<redacted>",
            ),
            // Not an absolute http(s) URI, or a token in the authority.
            (format!("ftp://h/{TOKEN}"), UNPARSEABLE),
            (TOKEN.to_string(), UNPARSEABLE),
            (
                format!("http://{TOKEN} h/x"),
                "http://<redacted>/<redacted>",
            ),
            // No path at all.
            ("http://nwdaf:7777".to_string(), "http://nwdaf:7777"),
            (
                "HTTPS://nwdaf:7777/a".to_string(),
                "https://nwdaf:7777/<redacted>",
            ),
        ];
        for (uri, want) in &cases {
            let got = redact_callback_uri(uri);
            assert_eq!(got, *want, "{uri}");
            assert_eq!(pieces(&got), 0, "{got}");
        }
    }

    /// #2575: the failure kind comes from the variant, never its text.
    #[test]
    fn a_send_failure_names_its_kind_only_2575() {
        use crate::error::SbiError;
        let uri = "http://h:1/amf-location-notify/c0ffee5ecret7a1b2c3d4e x";
        let cases = [
            (
                SbiError::InvalidUri(format!("{uri}: invalid uri character")),
                "invalid-uri",
            ),
            (
                SbiError::ConnectionError(format!("refused {uri}")),
                "connect",
            ),
            (SbiError::TlsError(uri.to_string()), "connect"),
            (SbiError::Timeout, "timeout"),
            (
                SbiError::HttpError {
                    status: 500,
                    message: uri.to_string(),
                },
                "status 500",
            ),
            (SbiError::ClientError(uri.to_string()), "transport"),
        ];
        for (error, want) in &cases {
            assert_eq!(SendFailure::of(error).to_string(), *want);
        }
    }
}
