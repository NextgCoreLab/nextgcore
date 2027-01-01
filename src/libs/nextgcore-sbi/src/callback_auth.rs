//! Callback routes that authenticate by their own token instead of an OAuth2
//! bearer (#1421).
//!
//! TS 33.501 §13.4.1: "The OAuth 2.0 framework does not apply to the
//! notification operation"; TS 29.500 §6.10.7 NOTE: "access token is not used
//! in notification / callback". A conformant notification sender therefore
//! sends no bearer, and a listener with `require_oauth2` answered 401 to every
//! notification its own NF subscribed for.
//!
//! An NF lists, per server, the callback routes it serves whose URI ends in an
//! unguessable per-subscription token it minted (the #940 / #753 pattern, the
//! segments in [`crate::log_redact::CALLBACK_TOKEN_SEGMENTS`]). Each entry is an
//! exact route shape plus the NF's own check that the token in the path is one
//! it currently holds. The server skips bearer verification only when the
//! method matches, the raw path matches the shape segment for segment, and the
//! NF's check accepts the token. Anything else (another route, a variant
//! spelling of this one, a wrong, stale or missing token) is held to the bearer
//! check exactly as before, so the default stays "every route requires a
//! token".
//!
//! The match is deliberately strict, so that a request the matcher admits is
//! routed by the NF's router to the callback arm and nowhere else:
//! - exact segment count; no empty segment (so no `//` and no trailing `/`);
//! - literal segments compared byte for byte against the raw (still
//!   percent-encoded) path, so `%2D` for `-` is a different, non-exempt path;
//! - variable and token segments drawn from a small unreserved charset with no
//!   `%`, and never `.` or `..`.
//!
//! The query string is not part of the match: the server matches on the path
//! alone and the NF routers route on the path alone.
//!
//! #1522: a token that does not by itself show who sent the request (the UECM
//! `deregCallbackUri`'s, which any Nudm_UECM Get consumer can read) is registered
//! with [`OAuth2CallbackExemption::for_verified_peer`]. Its check also sees the
//! connection's VERIFIED mutual-TLS client ([`VerifiedPeer`]: the certificate's NF
//! Instance ID and RFC 9310 NF types, TS 33.501 §13.1.0, TS 33.310 §6.1.3c), and a
//! request without one (plaintext, server-only TLS, HTTP/3) is never admitted by it.

use std::fmt;
use std::sync::Arc;

/// The variable parts of a matched callback path, handed to the NF's check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackPath<'a> {
    /// The `{var}` segments, in path order.
    pub vars: Vec<&'a str>,
    /// The `{token}` segment (followed by literal segments only, #1518).
    pub token: &'a str,
}

/// The NF's verdict on a callback token: `true` only for a token it holds now.
pub type CallbackTokenCheck = Arc<dyn Fn(&CallbackPath<'_>) -> bool + Send + Sync>;

/// A matched callback path, owned, for a [`PeerCallbackCheck`] that may await.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedCallbackPath {
    /// The `{var}` segments, in path order.
    pub vars: Vec<String>,
    /// The `{token}` segment.
    pub token: String,
}

/// The verified mutual-TLS client of a connection (#1522), read only from a
/// certificate rustls verified: its URI SAN's NF Instance ID (TS 33.310) and the
/// NF types of its RFC 9310 NFTypes extension (TS 33.310 §6.1.3c.2), empty when
/// the certificate has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// NF Instance ID from the URI SubjectAltName.
    pub nf_instance_id: String,
    /// NF types from the NFTypes extension; empty when absent.
    pub nf_types: Vec<String>,
}

impl VerifiedPeer {
    /// Whether the certificate's NFTypes extension names `nf_type` (an NFType
    /// value of TS 29.510, such as `UDM`). Case-insensitive.
    pub fn has_nf_type(&self, nf_type: &str) -> bool {
        self.nf_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(nf_type))
    }
}

/// What an NF's check says of a notification. The reasons are for the log, so they are fixed
/// texts: no token, certificate content or subscriber can get into one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It is taken without a bearer.
    Admitted,
    /// It needs a bearer, because of this.
    Refused(&'static str),
    /// Who sent it cannot be found out now, because of this. Without a bearer the answer is
    /// 503, so that the sender tries again.
    Unknown(&'static str),
}

impl From<bool> for Verdict {
    fn from(admitted: bool) -> Self {
        if admitted {
            Self::Admitted
        } else {
            Self::Refused("the callback token or the sender is not the expected one")
        }
    }
}

/// The NF's verdict on a callback token AND the verified mutual-TLS peer that sent
/// it (#1522): the matched path and the peer.
pub type PeerCallbackCheck = Arc<
    dyn Fn(
            OwnedCallbackPath,
            VerifiedPeer,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Verdict> + Send>>
        + Send
        + Sync,
>;

/// What decides a matched path.
#[derive(Clone)]
enum Check {
    /// The token alone (#1421).
    Token(CallbackTokenCheck),
    /// The token and a verified mutual-TLS peer identity (#1522).
    VerifiedPeer(PeerCallbackCheck),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Var,
    Token,
}

/// One callback route exempt from bearer verification, authenticated by the
/// token in its last path segment instead.
#[derive(Clone)]
pub struct OAuth2CallbackExemption {
    method: String,
    pattern: String,
    segments: Vec<Segment>,
    check: Check,
}

impl fmt::Debug for OAuth2CallbackExemption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.pattern)
    }
}

/// Longest variable or token segment the matcher considers.
const MAX_SEGMENT_LEN: usize = 256;

fn is_literal(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A `{var}` segment, such as a SUPI (`imsi-…`, `nai-user@realm`) or an id.
fn is_var(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SEGMENT_LEN
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// A `{token}` segment: the NFs mint simple-form UUIDs (32 hex digits).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SEGMENT_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl OAuth2CallbackExemption {
    /// A callback route `method pattern`, admitted without a bearer when
    /// `check` accepts the token in its path.
    ///
    /// `pattern` is an absolute path of `/`-separated segments: lowercase
    /// literals (`[a-z0-9-]+`), `{var}` placeholders, and exactly one `{token}`.
    /// The first segment must be a literal. The `{token}` is the last segment,
    /// or is followed only by literals: a notifier that appends an operation to
    /// the URI it was given (TS 29.507 / TS 29.512 / TS 29.525
    /// `{notificationUri}/update`, `/terminate`) keeps the token in place (#1518).
    /// The segment before `{token}` must be one of
    /// [`crate::log_redact::CALLBACK_TOKEN_SEGMENTS`], so that every token a route
    /// admits on is also redacted from the logs.
    ///
    /// # Panics
    /// On a malformed pattern or method: both are fixed at the NF's
    /// composition root, so a bad one is a programming error that must not
    /// start a server with an exemption nobody meant.
    pub fn new(
        method: &str,
        pattern: impl Into<String>,
        check: impl Fn(&CallbackPath<'_>) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::with_check(method, pattern.into(), Check::Token(Arc::new(check)))
    }

    /// A callback route `method pattern` admitted without a bearer only on a
    /// connection whose client presented a VERIFIED mutual-TLS certificate, and only
    /// when `check` accepts the path's token together with that certificate's NF
    /// Instance ID (#1522). For a token that does not by itself show who sent the
    /// request. A request without a verified peer identity is held to the bearer.
    ///
    /// # Panics
    /// As [`Self::new`].
    pub fn for_verified_peer<F, Fut>(method: &str, pattern: impl Into<String>, check: F) -> Self
    where
        F: Fn(OwnedCallbackPath, VerifiedPeer) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future + Send + 'static,
        Fut::Output: Into<Verdict>,
    {
        let check: PeerCallbackCheck = Arc::new(move |cb, peer| {
            let verdict = check(cb, peer);
            Box::pin(async move { verdict.await.into() })
        });
        Self::with_check(method, pattern.into(), Check::VerifiedPeer(check))
    }

    fn with_check(method: &str, pattern: String, check: Check) -> Self {
        assert!(
            !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase()),
            "callback exemption {pattern:?}: method {method:?} is not an HTTP method"
        );
        let body = pattern
            .strip_prefix('/')
            .unwrap_or_else(|| panic!("callback exemption {pattern:?} must start with '/'"));
        let segments: Vec<Segment> = body
            .split('/')
            .map(|s| match s {
                "{var}" => Segment::Var,
                "{token}" => Segment::Token,
                lit if is_literal(lit) => Segment::Literal(lit.to_string()),
                bad => panic!("callback exemption {pattern:?}: bad segment {bad:?}"),
            })
            .collect();
        assert!(
            matches!(segments.first(), Some(Segment::Literal(_))),
            "callback exemption {pattern:?} must start with a literal segment"
        );
        let token_at = segments.iter().position(|s| *s == Segment::Token);
        assert!(
            segments.iter().filter(|s| **s == Segment::Token).count() == 1
                && token_at.is_some_and(|at| {
                    segments[at + 1..]
                        .iter()
                        .all(|s| matches!(s, Segment::Literal(_)))
                }),
            "callback exemption {pattern:?} needs exactly one {{token}}, followed by literal \
             segments only"
        );
        assert!(
            token_at.is_some_and(|at| matches!(
                segments.get(at.wrapping_sub(1)),
                Some(Segment::Literal(lit))
                    if crate::log_redact::CALLBACK_TOKEN_SEGMENTS.contains(&lit.as_str())
            )),
            "callback exemption {pattern:?}: the segment before {{token}} must be listed in \
             log_redact::CALLBACK_TOKEN_SEGMENTS"
        );
        Self {
            method: method.to_string(),
            pattern,
            segments,
            check,
        }
    }

    /// The route, as `METHOD /pattern`.
    pub fn route(&self) -> String {
        format!("{} {}", self.method, self.pattern)
    }

    /// The variable parts of `path` when `method path` has this route's exact
    /// shape; `None` otherwise. Does not consult the token check.
    pub fn match_path<'a>(&self, method: &str, path: &'a str) -> Option<CallbackPath<'a>> {
        if method != self.method {
            return None;
        }
        let body = path.strip_prefix('/')?;
        let mut parts = body.split('/');
        let mut vars = Vec::new();
        let mut token = None;
        for seg in &self.segments {
            let part = parts.next()?;
            match seg {
                Segment::Literal(lit) if part == lit => {}
                Segment::Literal(_) => return None,
                Segment::Var if is_var(part) => vars.push(part),
                Segment::Token if is_token(part) => token = Some(part),
                Segment::Var | Segment::Token => return None,
            }
        }
        if parts.next().is_some() {
            return None;
        }
        Some(CallbackPath {
            vars,
            token: token?,
        })
    }

    /// Whether `method path` is this route AND carries a token the NF holds.
    ///
    /// A [`Self::for_verified_peer`] route is never admitted here, where no peer
    /// identity is known: see [`Self::admits_from`].
    pub fn admits(&self, method: &str, path: &str) -> bool {
        match &self.check {
            Check::Token(check) => self.match_path(method, path).is_some_and(|cb| check(&cb)),
            Check::VerifiedPeer(_) => false,
        }
    }

    /// [`Self::admits`] for a request whose connection's verified mutual-TLS client
    /// is `peer`, or `None` when it presented no certificate (#1522).
    pub async fn admits_from(&self, method: &str, path: &str, peer: Option<&VerifiedPeer>) -> bool {
        self.verdict(method, path, peer).await == Some(Verdict::Admitted)
    }

    /// What the NF says of `method path` from `peer`; `None` when it is not this route.
    async fn verdict(
        &self,
        method: &str,
        path: &str,
        peer: Option<&VerifiedPeer>,
    ) -> Option<Verdict> {
        let cb = self.match_path(method, path)?;
        Some(match &self.check {
            Check::Token(check) => check(&cb).into(),
            Check::VerifiedPeer(check) => {
                let Some(peer) = peer else {
                    return Some(Verdict::Refused("its sender has no client certificate"));
                };
                let owned = OwnedCallbackPath {
                    vars: cb.vars.iter().map(|v| v.to_string()).collect(),
                    token: cb.token.to_string(),
                };
                check(owned, peer.clone()).await
            }
        })
    }
}

/// `a == b`, without an early exit on the first differing byte: for an NF's
/// check of a callback token against the one it holds.
pub fn token_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// A callback-URI token an NF minted for one subscription or association (#1518): a
/// v4 UUID in simple form, 122 random bits. Persisted as its plain string
/// (`serde(transparent)`), but its `Debug` output is redacted, so a state struct
/// holding one can still derive `Debug` without printing the secret. There is no
/// `Display` and no `PartialEq`: a URI takes it through [`CallbackToken::as_str`],
/// and a presented token is compared through [`CallbackToken::matches`], in
/// constant time.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct CallbackToken(String);

impl CallbackToken {
    /// A fresh token.
    pub fn mint() -> Self {
        Self(uuid::Uuid::new_v4().simple().to_string())
    }

    /// The token, for the callback URI it is minted into.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `presented` is this token ([`token_eq`]). An empty token, which
    /// only a damaged record could hold, matches nothing.
    pub fn matches(&self, presented: &str) -> bool {
        !self.0.is_empty() && token_eq(&self.0, presented)
    }
}

impl fmt::Debug for CallbackToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallbackToken(")?;
        f.write_str(crate::log_redact::REDACTED)?;
        f.write_str(")")
    }
}

/// Whether any of `exemptions` admits `method path` without a bearer.
pub fn admits_without_bearer(
    exemptions: &[OAuth2CallbackExemption],
    method: &str,
    path: &str,
) -> bool {
    exemptions.iter().any(|e| e.admits(method, path))
}

/// [`admits_without_bearer`] for a request whose connection's verified mutual-TLS
/// client certificate named `peer` (#1522). The server's admission check.
pub async fn admits_without_bearer_from(
    exemptions: &[OAuth2CallbackExemption],
    method: &str,
    path: &str,
    peer: Option<&VerifiedPeer>,
) -> bool {
    matches!(
        verdict_of(exemptions, method, path, peer).await,
        Some((_, Verdict::Admitted))
    )
}

/// The route of `exemptions` that `method path` is, and what the NF says of the request from
/// `peer`; `None` when it is none of them. One that admits it comes before one that does not.
pub(crate) async fn verdict_of<'a>(
    exemptions: &'a [OAuth2CallbackExemption],
    method: &str,
    path: &str,
    peer: Option<&VerifiedPeer>,
) -> Option<(&'a OAuth2CallbackExemption, Verdict)> {
    let mut first = None;
    for e in exemptions {
        match e.verdict(method, path, peer).await {
            Some(Verdict::Admitted) => return Some((e, Verdict::Admitted)),
            Some(verdict) => first = first.or(Some((e, verdict))),
            None => {}
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "0123456789abcdef0123456789abcdef";

    fn dereg_like() -> OAuth2CallbackExemption {
        OAuth2CallbackExemption::new("POST", "/nx-callback/v1/{var}/dereg-notify/{token}", |cb| {
            cb.vars == ["imsi-001010000000001"] && cb.token == GOOD
        })
    }

    #[test]
    fn the_exact_route_with_a_held_token_is_admitted() {
        let e = dereg_like();
        let path = format!("/nx-callback/v1/imsi-001010000000001/dereg-notify/{GOOD}");
        assert_eq!(
            e.match_path("POST", &path),
            Some(CallbackPath {
                vars: vec!["imsi-001010000000001"],
                token: GOOD
            })
        );
        assert!(e.admits("POST", &path));
    }

    /// Every spelling that is not the route byte for byte, and every token the
    /// NF does not hold, is left to the bearer check.
    #[test]
    fn no_variant_spelling_or_foreign_token_is_admitted() {
        let e = dereg_like();
        let ue = "imsi-001010000000001";
        let refused = [
            // Wrong or missing token.
            format!("/nx-callback/v1/{ue}/dereg-notify/{}", "f".repeat(32)),
            format!("/nx-callback/v1/{ue}/dereg-notify/"),
            format!("/nx-callback/v1/{ue}/dereg-notify"),
            // Another UE's path with this UE's token.
            format!("/nx-callback/v1/imsi-001010000000002/dereg-notify/{GOOD}"),
            // Trailing slash, doubled slashes, no leading slash.
            format!("/nx-callback/v1/{ue}/dereg-notify/{GOOD}/"),
            format!("//nx-callback/v1/{ue}/dereg-notify/{GOOD}"),
            format!("/nx-callback//v1/{ue}/dereg-notify/{GOOD}"),
            format!("nx-callback/v1/{ue}/dereg-notify/{GOOD}"),
            // Extra segments, including a service path appended after the token.
            format!("/nx-callback/v1/{ue}/dereg-notify/{GOOD}/x"),
            format!("/nx-callback/v1/{ue}/dereg-notify/{GOOD}/../../../../nx-svc/v1/ue"),
            // Dot segments in place of a variable.
            format!("/nx-callback/v1/../dereg-notify/{GOOD}"),
            format!("/nx-callback/v1/./dereg-notify/{GOOD}"),
            // Percent-encoding anywhere.
            format!("/nx%2Dcallback/v1/{ue}/dereg-notify/{GOOD}"),
            format!("/nx-callback/v1/{ue}/dereg%2Dnotify/{GOOD}"),
            format!("/nx-callback/v1/imsi%2D001010000000001/dereg-notify/{GOOD}"),
            format!("/nx-callback/v1/{ue}/dereg-notify/{GOOD}%2F"),
            format!("/nx-callback/v1/{ue}%2Fdereg-notify/{GOOD}"),
            // Case.
            format!("/NX-callback/v1/{ue}/dereg-notify/{GOOD}"),
            format!("/nx-callback/V1/{ue}/dereg-notify/{GOOD}"),
            // A query glued to the path (the server hands the matcher the path only).
            format!("/nx-callback/v1/{ue}/dereg-notify/{GOOD}?x=1"),
            // Over-long token.
            format!("/nx-callback/v1/{ue}/dereg-notify/{}", "a".repeat(300)),
        ];
        for path in &refused {
            assert!(!e.admits("POST", path), "admitted {path}");
        }
        let path = format!("/nx-callback/v1/{ue}/dereg-notify/{GOOD}");
        for method in ["GET", "PUT", "DELETE", "PATCH", "post", ""] {
            assert!(!e.admits(method, &path), "admitted {method} {path}");
        }
    }

    /// Variable and token segments match only a small unreserved charset, so a
    /// check that accepts any id still never sees a dot segment or an encoded
    /// byte.
    #[test]
    fn variable_and_token_segments_are_drawn_from_a_safe_charset() {
        let any = OAuth2CallbackExemption::new(
            "POST",
            "/nx-callback/v1/{var}/dereg-notify/{token}",
            |_| true,
        );
        for ok in ["imsi-001010000000001", "nai-user@realm.example", "ee_1.2"] {
            assert!(
                any.admits("POST", &format!("/nx-callback/v1/{ok}/dereg-notify/{GOOD}")),
                "{ok}"
            );
        }
        // "" too: amfd's router drops empty segments, so an empty {var} would
        // be routed with the segments after it shifted by one.
        for bad in [
            "", ".", "..", "a%2Fb", "%2e%2e", "a b", "a+b", "a;b", "a\\b",
        ] {
            let path = format!("/nx-callback/v1/{bad}/dereg-notify/{GOOD}");
            assert!(any.match_path("POST", &path).is_none(), "{path}");
        }
        for bad in ["a.b", "a@b", "a%41", "..", "a~b"] {
            let path = format!("/nx-callback/v1/ue/dereg-notify/{bad}");
            assert!(any.match_path("POST", &path).is_none(), "{path}");
        }
    }

    #[test]
    fn the_check_decides_even_for_a_well_formed_path() {
        let deny = OAuth2CallbackExemption::new(
            "POST",
            "/nx-callback/v1/nf-status-notify/{token}",
            |_| false,
        );
        assert!(deny
            .match_path("POST", &format!("/nx-callback/v1/nf-status-notify/{GOOD}"))
            .is_some());
        assert!(!deny.admits("POST", &format!("/nx-callback/v1/nf-status-notify/{GOOD}")));
    }

    /// #1522: a verified-peer route is decided only with a peer identity. The sync
    /// `admits` (no identity known) never admits it, nor `admits_from` with none;
    /// with one, its check sees the path's parts and the peer.
    #[tokio::test]
    async fn a_verified_peer_route_needs_a_peer_identity_1522() {
        let e = OAuth2CallbackExemption::for_verified_peer(
            "POST",
            "/nx-callback/v1/{var}/dereg-notify/{token}",
            |cb, peer| async move {
                cb.vars == ["ue-1"]
                    && cb.token == GOOD
                    && peer.nf_instance_id == "udm-1"
                    && peer.has_nf_type("udm")
            },
        );
        let peer = |id: &str, types: &[&str]| VerifiedPeer {
            nf_instance_id: id.to_string(),
            nf_types: types.iter().map(|t| t.to_string()).collect(),
        };
        let udm = peer("udm-1", &["UDM"]);
        let path = format!("/nx-callback/v1/ue-1/dereg-notify/{GOOD}");
        assert!(!e.admits("POST", &path), "no identity: not admitted");
        assert!(!e.admits_from("POST", &path, None).await);
        assert!(e.admits_from("POST", &path, Some(&udm)).await);
        assert!(
            !e.admits_from("POST", &path, Some(&peer("amf-1", &["AMF"])))
                .await
        );
        assert!(
            !e.admits_from("POST", &path, Some(&peer("udm-1", &[])))
                .await,
            "the check sees the certificate's NF types"
        );
        assert!(
            !e.admits_from(
                "POST",
                "/nx-callback/v1/ue-1/dereg-notify/x%2Fy",
                Some(&udm)
            )
            .await,
            "the route shape is still matched strictly"
        );
        assert!(!admits_without_bearer(
            std::slice::from_ref(&e),
            "POST",
            &path
        ));
        assert!(
            admits_without_bearer_from(std::slice::from_ref(&e), "POST", &path, Some(&udm)).await
        );
    }

    #[test]
    fn token_eq_compares_whole_tokens() {
        assert!(token_eq(GOOD, GOOD));
        assert!(!token_eq(GOOD, &GOOD[..31]));
        assert!(!token_eq(GOOD, "0123456789abcdef0123456789abcdee"));
        assert!(!token_eq("", GOOD));
    }

    #[test]
    fn an_empty_list_admits_nothing() {
        assert!(!admits_without_bearer(
            &[],
            "POST",
            "/nx-callback/v1/notify/abc"
        ));
    }

    #[test]
    fn the_route_reads_back_as_registered() {
        assert_eq!(
            dereg_like().route(),
            "POST /nx-callback/v1/{var}/dereg-notify/{token}"
        );
        assert_eq!(
            format!("{:?}", dereg_like()),
            "POST /nx-callback/v1/{var}/dereg-notify/{token}"
        );
    }

    #[test]
    #[should_panic(expected = "exactly one {token}")]
    fn a_pattern_without_a_token_is_refused() {
        OAuth2CallbackExemption::new("POST", "/nx-callback/v1/notify", |_| true);
    }

    #[test]
    #[should_panic(expected = "exactly one {token}")]
    fn a_token_followed_by_a_variable_is_refused() {
        OAuth2CallbackExemption::new("POST", "/nx-callback/v1/dereg-notify/{token}/{var}", |_| {
            true
        });
    }

    #[test]
    #[should_panic(expected = "CALLBACK_TOKEN_SEGMENTS")]
    fn a_token_after_an_unredacted_segment_is_refused_1518() {
        OAuth2CallbackExemption::new("POST", "/nx-callback/v1/notify/{token}", |_| true);
    }

    /// #1518: a notifier that appends `/update` or `/terminate` to the URI it was
    /// given (TS 29.507 §4.2.4) keeps the token where it was, followed only by
    /// the exact literal; no other suffix, and no missing one, is the route.
    #[test]
    fn literal_segments_after_the_token_are_matched_exactly_1518() {
        let route = OAuth2CallbackExemption::new(
            "POST",
            "/nx-callback/v1/{var}/am-policy-notify/{token}/update",
            |cb| cb.token == "t0k",
        );
        assert!(route.admits("POST", "/nx-callback/v1/imsi-1/am-policy-notify/t0k/update"));
        let cb = route
            .match_path("POST", "/nx-callback/v1/imsi-1/am-policy-notify/t0k/update")
            .expect("matches");
        assert_eq!((cb.vars, cb.token), (vec!["imsi-1"], "t0k"));
        for path in [
            "/nx-callback/v1/imsi-1/am-policy-notify/t0k",
            "/nx-callback/v1/imsi-1/am-policy-notify/t0k/terminate",
            "/nx-callback/v1/imsi-1/am-policy-notify/t0k/update/x",
            "/nx-callback/v1/imsi-1/am-policy-notify/t0k/update/",
            "/nx-callback/v1/imsi-1/am-policy-notify/bad/update",
        ] {
            assert!(!route.admits("POST", path), "{path}");
        }
    }

    #[test]
    #[should_panic(expected = "start with a literal")]
    fn a_pattern_starting_with_a_variable_is_refused() {
        OAuth2CallbackExemption::new("POST", "/{var}/v1/{token}", |_| true);
    }

    #[test]
    #[should_panic(expected = "bad segment")]
    fn a_pattern_with_an_empty_segment_is_refused() {
        OAuth2CallbackExemption::new("POST", "/nx-callback//{token}", |_| true);
    }

    #[test]
    #[should_panic(expected = "bad segment")]
    fn a_wildcard_prefix_pattern_is_refused() {
        OAuth2CallbackExemption::new("POST", "/nx-callback/*/{token}", |_| true);
    }

    #[test]
    #[should_panic(expected = "not an HTTP method")]
    fn a_lowercase_method_is_refused() {
        OAuth2CallbackExemption::new("post", "/nx-callback/v1/nf-status-notify/{token}", |_| true);
    }

    /// #1518: a minted token goes into URIs and persists as its plain string, is
    /// compared only through `matches`, and never shows in `Debug` output.
    #[test]
    fn a_callback_token_persists_plainly_and_debugs_redacted_1518() {
        let token = CallbackToken::mint();
        assert_eq!(token.as_str().len(), 32);
        assert_ne!(token.as_str(), CallbackToken::mint().as_str());
        assert!(token.matches(token.as_str()));
        assert!(!token.matches(&token.as_str()[..31]));
        assert!(!token.matches(""));
        let json = serde_json::to_string(&token).expect("ser");
        assert_eq!(json, format!("\"{}\"", token.as_str()));
        let back: CallbackToken = serde_json::from_str(&json).expect("de");
        assert!(back.matches(token.as_str()));
        let shown = format!("{token:?} {:?}", Some(token.clone()));
        assert!(!shown.contains(token.as_str()), "{shown}");
        assert!(shown.contains(crate::log_redact::REDACTED), "{shown}");
        // A damaged record's empty token names nothing.
        let empty: CallbackToken = serde_json::from_str("\"\"").expect("de");
        assert!(!empty.matches(""));
    }
}
