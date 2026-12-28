//! Redaction of URIs before they reach a log line: callback tokens (#940 review)
//! and the identities of subscribers (#3168). [`redact_uri`] does both.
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
pub const CALLBACK_TOKEN_SEGMENTS: [&str; 35] = [
    "nf-status-notify",
    // amfd's DATA_RESTORATION_NOTIFICATION callbackUri (#3567).
    "data-restoration-notify",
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
    // smfd's notifyUri at the CHF (nextgcore#2737).
    "charging-notify",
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
    // amfd's Nnssf_NSSAIAvailability nfNssaiAvailabilityUri (nextgcore#3716).
    "nssai-availability-notify",
    // udmd's Nudr_DM data-change callbackReference (nextgcore#1775).
    "udr-data-change",
    // udmd's default subscription at the UDR (nextgcore#2979).
    "udr-data-restoration",
    // mbsmfd's Namf_MBSBroadcast ContextCreate notifyUri (nextgcore#1796).
    "amf-context-status",
];

/// Collections whose NEXT segment is an ID that is a secret for a time: a data
/// subscription that a DCCF took over belongs to the first consumer that uses its
/// URI (#3321). Only `Ndccf_DataManagement` has a collection of this name, so the
/// paths of other services are logged as before.
const SECRET_ID_COLLECTIONS: [&str; 1] = ["data-subscriptions"];

/// What a redacted segment is replaced with.
pub const REDACTED: &str = "<redacted>";

/// How the identity of a subscriber or a device starts (TS 29.571: `Supi`,
/// `Gpsi`, `SupiOrSuci`, `Pei`; TS 29.518: a 5G-GUTI as `ueContextId`). `mac-`
/// and `eui-` are in [`HEX_IDENTITY_PREFIXES`].
const IDENTITY_PREFIXES: [&str; 10] = [
    "imsi-", "nai-", "gci-", "gli-", "msisdn-", "extid-", "imei-", "imeisv-", "suci-", "5g-guti-",
];

/// PEI forms made of hexadecimal pairs (`mac-00-00-5E-00-53-00`), matched with
/// the first pair, so that a name such as `mac-address` is no identity.
const HEX_IDENTITY_PREFIXES: [&str; 2] = ["mac-", "eui-"];

/// Services whose first segment after the version is the identity of a UE
/// (TS 29.503, TS 29.509, TS 29.518). The patterns of TS 29.571 allow any other
/// string too, so the segment is hidden whatever its form.
const UE_FIRST_SERVICES: [&str; 12] = [
    "nudm-sdm",
    "nudm-uecm",
    "nudm-ueau",
    "nudm-ee",
    "nudm-pp",
    "nudm-mt",
    "nudm-ssau",
    "nudm-niddau",
    "nudm-rsds",
    "namf-loc",
    "nausf-sorprotection",
    "nausf-upuprotection",
];

/// Collections whose members are named by the identity of a UE (TS 29.518
/// `ue-contexts`; TS 29.505 `subscription-data`; TS 29.519 `exposure-data` and
/// `policy-data/ues`).
const UE_COLLECTIONS: [&str; 4] = ["ue-contexts", "subscription-data", "exposure-data", "ues"];

/// Resources that stand where another resource of the same service has the
/// identity.
const RESOURCES_BESIDE_A_UE: [&str; 8] = [
    "shared-data",
    "shared-data-subscriptions",
    "group-data",
    "multiple-identifiers",
    "restore-pcscf",
    "5g-vn-groups",
    "mbs-group-membership",
    "subs-to-notify",
];

/// Query parameters whose value names a UE whatever its form: its identity, or
/// its address (TS 29.510, TS 29.519, TS 29.521). In lower case.
const UE_QUERY_KEYS: [&str; 14] = [
    "supi",
    "supis",
    "suci",
    "gpsi",
    "gpsis",
    "pei",
    "ue-id",
    "ueid",
    "tgt-ue",
    "ipv4addr",
    "ipv6prefix",
    "macaddr48",
    "ue-ipv4-address",
    "ue-ipv6-prefix",
];

/// `text` with every valid `%XX` decoded, in lower case.
fn decoded_lowercase(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |at: usize| {
        bytes
            .get(at)
            .and_then(|b| char::from(*b).to_digit(16))
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match (byte, hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push(high * 16 + low);
                at += 3;
            }
            _ => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

/// Whether `text` (decoded, in lower case) has an identity in one of its known
/// forms, at the start of a word.
fn has_identity(text: &str) -> bool {
    let at_word_start = |prefix: &str, rest_ok: fn(&[u8]) -> bool| {
        text.match_indices(prefix).any(|(at, _)| {
            !text[..at].ends_with(|c: char| c.is_ascii_alphanumeric())
                && rest_ok(&text.as_bytes()[at + prefix.len()..])
        })
    };
    IDENTITY_PREFIXES.iter().any(|p| at_word_start(p, |_| true))
        || HEX_IDENTITY_PREFIXES.iter().any(|p| {
            at_word_start(p, |rest| {
                matches!(rest, [a, b, b'-', ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
            })
        })
}

/// What the next segment of a path is, from the segments before it.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    Plain,
    /// A callback token or a secret ID.
    Token,
    /// The version of a service in [`UE_FIRST_SERVICES`].
    Version,
    /// The identity of a UE, or a resource beside it.
    Ue,
}

/// `uri` (an absolute URI, a path, or a text with one in it) as a log line may
/// show it. [`REDACTED`] replaces
/// - the segment after each of [`CALLBACK_TOKEN_SEGMENTS`] and of the collections with
///   secret IDs,
/// - a segment or query value with a SUPI, SUCI, GPSI, PEI or 5G-GUTI in it,
///   percent-encoded or not, and
/// - the segment or query value where a service carries the identity of a UE,
///   whatever its form.
///
/// The service, the resource names and the rest of the query stay readable.
pub fn redact_uri(uri: &str) -> String {
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (uri, None),
    };
    let mut out: Vec<&str> = Vec::new();
    let mut next = Next::Plain;
    for segment in path.split('/') {
        if segment.is_empty() {
            // `//` does not move the identity or the token to another place.
            out.push(segment);
            continue;
        }
        let name = decoded_lowercase(segment);
        let name = name.as_str();
        let is_version = name
            .strip_prefix('v')
            .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
        if next == Next::Version && is_version {
            out.push(segment);
            next = Next::Ue;
            continue;
        }
        let is_token_segment =
            CALLBACK_TOKEN_SEGMENTS.contains(&name) || SECRET_ID_COLLECTIONS.contains(&name);
        let hidden = match next {
            Next::Token => true,
            Next::Version | Next::Ue => !is_token_segment && !RESOURCES_BESIDE_A_UE.contains(&name),
            Next::Plain => false,
        } || has_identity(name);
        out.push(if hidden { REDACTED } else { segment });
        next = if is_token_segment {
            Next::Token
        } else if hidden {
            Next::Plain
        } else if UE_FIRST_SERVICES.contains(&name) {
            Next::Version
        } else if UE_COLLECTIONS.contains(&name) {
            Next::Ue
        } else {
            Next::Plain
        };
    }
    let mut redacted = out.join("/");
    if let Some(query) = query {
        for (i, pair) in query.split('&').enumerate() {
            redacted.push(if i == 0 { '?' } else { '&' });
            match pair.split_once('=') {
                Some((key, value))
                    if UE_QUERY_KEYS.contains(&decoded_lowercase(key).as_str())
                        || has_identity(&decoded_lowercase(value)) =>
                {
                    redacted.push_str(key);
                    redacted.push('=');
                    redacted.push_str(REDACTED);
                }
                None if has_identity(&decoded_lowercase(pair)) => redacted.push_str(REDACTED),
                _ => redacted.push_str(pair),
            }
        }
    }
    redacted
}

/// [`redact_uri`], under the name the NFs call it by. It hid callback tokens
/// only before #3168; the lines that use it hide the identities too.
pub fn redact_callback_tokens(uri: &str) -> String {
    redact_uri(uri)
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

/// The name of a UE for a log line at info level or above (#2656): the same for one
/// identity (SUPI, SUCI, GPSI or PEI) in all lines of one run of the NF, and it says
/// nothing of the identity. The key is random and not kept, so nobody can try the
/// SUPIs one after the other. An NF that uses it logs at debug level which identity a
/// name stands for.
pub fn log_ue<S: AsRef<str> + ?Sized>(ue: &S) -> String {
    static KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    let name = std::hash::BuildHasher::hash_one(KEY.get_or_init(Default::default), ue.as_ref());
    format!("ue-{:08x}", name as u32)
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
    let known = redact_uri(path);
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
            SbiError::ConnectionError(_)
            | SbiError::ScpUnreachable(_)
            | SbiError::TargetNotReached(_)
            | SbiError::TlsError(_) => Self::Connect,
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

    #[test]
    fn the_id_of_a_data_subscription_is_hidden_3321() {
        let api = "http://dccf/ndccf-datamanagement/v1/data-subscriptions";
        assert_eq!(
            redact_uri(&format!("{api}/1-2-3")),
            format!("{api}/<redacted>")
        );
        assert_eq!(redact_uri(api), api);
    }

    /// #2656: one name for one identity, with nothing of the identity in it.
    #[test]
    fn the_name_of_a_ue_is_stable_and_names_nobody_2656() {
        for id in [
            "imsi-001010000002656",
            "suci-0-001-01-0-0-0-0000002656",
            "msisdn-491710002656",
            "",
        ] {
            let name = log_ue(id);
            assert_eq!(name, log_ue(&id.to_string()));
            assert_ne!(name, log_ue(&format!("{id}7")));
            let digits = name.strip_prefix("ue-").expect("the prefix");
            assert!(digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    /// Segments and query keys are compared in lower case, so an entry with a capital
    /// letter would match nothing and its token or identity would be logged.
    #[test]
    fn every_name_to_match_is_in_lower_case() {
        let lists: [&[&str]; 7] = [
            &CALLBACK_TOKEN_SEGMENTS,
            &IDENTITY_PREFIXES,
            &HEX_IDENTITY_PREFIXES,
            &UE_FIRST_SERVICES,
            &UE_COLLECTIONS,
            &RESOURCES_BESIDE_A_UE,
            &UE_QUERY_KEYS,
        ];
        for name in lists.into_iter().flatten() {
            assert_eq!(*name, name.to_ascii_lowercase());
        }
    }

    /// #3168: a table of paths and queries, what is hidden and what stays.
    #[test]
    fn identities_are_hidden_and_names_are_kept_3168() {
        for (uri, want) in [
            // The forms of TS 29.571, in any service.
            ("/x/v1/imsi-001010000003168/r", "/x/v1/<redacted>/r"),
            ("/x/v1/nai-user@example.com", "/x/v1/<redacted>"),
            ("/x/v1/gci-3168@realm", "/x/v1/<redacted>"),
            ("/x/v1/gli-3168@realm", "/x/v1/<redacted>"),
            ("/x/v1/msisdn-491710003168", "/x/v1/<redacted>"),
            ("/x/v1/extid-3168@af.example", "/x/v1/<redacted>"),
            ("/x/v1/imei-490154203237518", "/x/v1/<redacted>"),
            ("/x/v1/imeisv-4901542032375181", "/x/v1/<redacted>"),
            ("/x/v1/mac-00-00-5E-00-53-00", "/x/v1/<redacted>"),
            ("/x/v1/eui-00-00-5E-EF-10-00-00-00", "/x/v1/<redacted>"),
            ("/x/v1/suci-0-001-01-0-0-0-0000003168", "/x/v1/<redacted>"),
            ("/x/v1/5g-guti-00101020040c0003168", "/x/v1/<redacted>"),
            // Encoded, in another case, inside a segment.
            ("/x/v1/imsi%2D001010000003168/r", "/x/v1/<redacted>/r"),
            ("/x/v1/%69msi-001010000003168", "/x/v1/<redacted>"),
            ("/x/v1/IMSI-001010000003168", "/x/v1/<redacted>"),
            ("/x/v1/sdm-imsi-001010000003168", "/x/v1/<redacted>"),
            // Where a service has the identity, any form is hidden.
            (
                "/nudm-sdm/v2/001010000003168/am-data",
                "/nudm-sdm/v2/<redacted>/am-data",
            ),
            (
                "/nudm-sdm/v2//3168/am-data",
                "/nudm-sdm/v2//<redacted>/am-data",
            ),
            ("/nudm-sdm/3168", "/nudm-sdm/<redacted>"),
            (
                "http://udm:7777/prefix/nudm-uecm/v1/3168/registrations/amf-3gpp-access",
                "http://udm:7777/prefix/nudm-uecm/v1/<redacted>/registrations/amf-3gpp-access",
            ),
            (
                "/namf-comm/v1/ue-contexts/3168/n1-n2-messages",
                "/namf-comm/v1/ue-contexts/<redacted>/n1-n2-messages",
            ),
            (
                "/namf-loc/v1/3168/provide-pos-info",
                "/namf-loc/v1/<redacted>/provide-pos-info",
            ),
            (
                "/nudr-dr/v2/subscription-data/3168/context-data/pei-info",
                "/nudr-dr/v2/subscription-data/<redacted>/context-data/pei-info",
            ),
            (
                "/nudr-dr/v2/policy-data/ues/3168/sm-data",
                "/nudr-dr/v2/policy-data/ues/<redacted>/sm-data",
            ),
            (
                "/nausf-sorprotection/v1/3168/ue-sor",
                "/nausf-sorprotection/v1/<redacted>/ue-sor",
            ),
            // The query: by name, by form, encoded, inside JSON.
            (
                "/nudm-sdm/v2/shared-data?supi=3168&dnn=internet",
                "/nudm-sdm/v2/shared-data?supi=<redacted>&dnn=internet",
            ),
            (
                "/nnrf-disc/v1/nf-instances?target-nf-type=UDM&supi=imsi-3168",
                "/nnrf-disc/v1/nf-instances?target-nf-type=UDM&supi=<redacted>",
            ),
            (
                "/x/v1/r?who=%7B%22supi%22%3A%22imsi-3168%22%7D&a=b",
                "/x/v1/r?who=<redacted>&a=b",
            ),
            ("/x/v1/r?imsi-3168", "/x/v1/r?<redacted>"),
            (
                "/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.3.168",
                "/nbsf-management/v1/pcfBindings?ipv4Addr=<redacted>",
            ),
            // An identity and a token in one path; a text around a URI.
            (
                "/namf-callback/v1/imsi-3168/5/sm-context-status/f00d",
                "/namf-callback/v1/<redacted>/5/sm-context-status/<redacted>",
            ),
            (
                "POST http://h:1/nudm-ee/v1/msisdn-3168/ee-subscriptions failed: refused",
                "POST http://h:1/nudm-ee/v1/<redacted>/ee-subscriptions failed: refused",
            ),
        ] {
            assert_eq!(redact_uri(uri), want, "{uri}");
            assert_eq!(redact_callback_tokens(uri), want, "{uri}");
        }
        for kept in [
            "",
            "/",
            "/nudm-sdm/v2",
            "/nudm-sdm/v2/shared-data/abc",
            "/nudm-sdm/v2/shared-data-subscriptions/7",
            "/nudm-sdm/v2/group-data/group-identifiers?ext-group-id=g",
            "/nudm-uecm/v1/restore-pcscf",
            "/nudm-pp/v1/5g-vn-groups/g",
            "/nudr-dr/v2/subscription-data/subs-to-notify/7",
            "/nudr-dr/v2/exposure-data/subs-to-notify/7",
            "/namf-comm/v1/subscriptions/7",
            "/nnrf-nfm/v1/nf-instances/6b1d7e3c-0000-4000-8000-000000003168",
            "/x/v1/mac-address/eui-list/simsi-1",
            "/x/v1/100%/%zz?a=%&b",
            "/nsmf-pdusession/v1/sm-contexts/1/modify",
        ] {
            assert_eq!(redact_uri(kept), kept);
        }
    }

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
            "http://amf:7777/namf-callback/v1/<redacted>/dereg-notify/<redacted>?x=1"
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
