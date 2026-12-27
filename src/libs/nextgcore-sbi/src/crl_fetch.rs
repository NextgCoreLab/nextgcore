//! Revocation lists from the CRL distribution points of the certificates of peers
//! (TS 33.310 §6.1a and §7.2, RFC 5280 §4.2.1.13), for N32 (#3456).
//!
//! The check of a certificate runs inside the TLS handshake and cannot wait for a list. A
//! peer whose list is not there yet is refused, the list is fetched, and the next handshake
//! of the peer finds it. From then on the list is renewed before its `nextUpdate`.
//!
//! What is fetched, and from where, is limited: only for a certificate that a configured CA
//! issued, only from a host that the operator named, with a limit on size and time, and
//! without following a redirect.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, ServerName, SignatureVerificationAlgorithm,
    TrustAnchor, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage, OwnedCertRevocationList,
    RevocationOptionsBuilder, UnknownStatusPolicy,
};
use x509_cert::crl::CertificateList;
use x509_cert::der::asn1::AnyRef;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{Decode, Reader, SliceReader};
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::CrlDistributionPoints;

use crate::revocation::Crls;

/// The longest list that is read, in bytes.
const MAX_LIST: usize = 4 * 1024 * 1024;
/// How long a fetch takes at most, with the connection.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// A list is renewed after half of the time to its `nextUpdate`, and after this at the
/// latest: a CA can publish a new one before that.
const MAX_AGE: Duration = Duration::from_secs(3600);
/// The time between two fetches after failures: it doubles from the first to the second.
const RETRY: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(60));
/// The distribution points used for the certificates below one configured CA. With more,
/// the one that no certificate needed for the longest time is given up.
const MAX_POINTS_PER_CA: usize = 16;
/// The distribution points used of one certificate.
const MAX_POINTS_PER_CERTIFICATE: usize = 4;
const MAX_URL: usize = 1024;
/// The hosts named in the log as not allowed.
const MAX_HOSTS_LOGGED: usize = 64;

/// The hosts that lists are fetched from, and the lists. Clones share them.
#[derive(Clone)]
pub struct CrlFetcher(Arc<Shared>);

struct Shared {
    hosts: Vec<(String, u16)>,
    points: Mutex<HashMap<Point, State>>,
    /// Counts the changes of the lists.
    changes: AtomicU64,
    not_allowed: Mutex<HashSet<String>>,
}

/// A distribution point, for the lists of one CA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Point {
    url: String,
    /// The public key of the CA, the value of a `SubjectPublicKeyInfo`.
    key: Vec<u8>,
    /// The same of the configured CA above it.
    root: Vec<u8>,
}

struct State {
    list: Option<Arc<List>>,
    used: Instant,
    task: tokio::task::AbortHandle,
}

#[derive(Debug)]
struct List {
    parsed: CertRevocationList<'static>,
    der: Vec<u8>,
    this_update: Duration,
    next_update: Duration,
}

impl fmt::Debug for CrlFetcher {
    /// The hosts only: settings with the same hosts read the same.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CrlFetcher").field(&self.0.hosts).finish()
    }
}

impl PartialEq for CrlFetcher {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CrlFetcher {}

impl CrlFetcher {
    /// Fetch from `hosts`, each `host` (port 80) or `host:port`.
    ///
    /// # Errors
    ///
    /// The entry that is neither, or that no entry is given.
    pub fn new<S: AsRef<str>>(hosts: &[S]) -> Result<Self, String> {
        let hosts: Vec<_> = hosts
            .iter()
            .map(|host| {
                let host = host.as_ref();
                authority(host).ok_or_else(|| format!("{host:?} is not a host or host:port"))
            })
            .collect::<Result<_, _>>()?;
        if hosts.is_empty() {
            return Err("no host for revocation lists".to_string());
        }
        Ok(Self(Arc::new(Shared {
            hosts,
            points: Mutex::default(),
            changes: AtomicU64::new(0),
            not_allowed: Mutex::default(),
        })))
    }

    /// Another number after each change of a list.
    pub fn changes(&self) -> u64 {
        self.0.changes.load(Ordering::Acquire)
    }

    /// Count a change of a list that there was not.
    #[cfg(any(test, feature = "test-support"))]
    pub fn count_change(&self) {
        self.0.changes.fetch_add(1, Ordering::Release);
    }

    /// The lists of the CAs with `keys`.
    fn lists(&self, keys: &[Vec<u8>]) -> Vec<Arc<List>> {
        let mut points = self.0.points();
        points
            .iter_mut()
            .filter(|(point, _)| keys.contains(&point.key))
            .filter_map(|(_, state)| {
                state.used = Instant::now();
                state.list.clone()
            })
            .collect()
    }

    /// Fetch the lists of the distribution points of `issued`, from now on.
    fn want(&self, issued: &[Issued]) {
        for certificate in issued {
            for url in self.0.usable_points(&certificate.der) {
                self.0.clone().start(Point {
                    url,
                    key: certificate.issuer_key.clone(),
                    root: certificate.root_key.clone(),
                });
            }
        }
    }
}

impl Shared {
    fn points(&self) -> MutexGuard<'_, HashMap<Point, State>> {
        self.points.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The distribution points of a certificate that this NF may fetch from.
    fn usable_points(&self, certificate: &[u8]) -> Vec<String> {
        let mut usable = Vec::new();
        for url in distribution_points(certificate) {
            let http = url
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("http://"));
            let uri = (http && url.len() <= MAX_URL).then(|| url.parse::<hyper::Uri>().ok());
            let Some(host) = uri
                .flatten()
                .and_then(|uri| authority(uri.authority()?.as_str()))
            else {
                continue;
            };
            if self.hosts.contains(&host) {
                usable.push(url);
            } else {
                self.not_allowed(&format!("{}:{}", host.0, host.1));
            }
        }
        usable.truncate(MAX_POINTS_PER_CERTIFICATE);
        usable
    }

    fn not_allowed(&self, host: &str) {
        let mut logged = self
            .not_allowed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if logged.len() < MAX_HOSTS_LOGGED && logged.insert(host.to_string()) {
            log::warn!(
                "a certificate of a peer has its revocation list at {host}, which is not one of \
                 the hosts that lists are fetched from"
            );
        }
    }

    fn start(self: Arc<Self>, point: Point) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut points = self.points();
        if points.contains_key(&point) {
            return;
        }
        let of_ca = points.iter().filter(|(other, _)| other.root == point.root);
        if of_ca.clone().count() >= MAX_POINTS_PER_CA {
            let oldest = of_ca.min_by_key(|(_, state)| state.used);
            if let Some(oldest) = oldest.map(|(other, _)| other.clone()) {
                if let Some(given_up) = points.remove(&oldest) {
                    given_up.task.abort();
                }
            }
        }
        let task = runtime.spawn(keep(Arc::downgrade(&self), point.clone()));
        let state = State {
            list: None,
            used: Instant::now(),
            task: task.abort_handle(),
        };
        points.insert(point, state);
    }

    /// Take the `list` of `point` if it is not older than the one there. Returns the time to
    /// the next fetch.
    fn take(&self, point: &Point, list: List) -> Result<Duration, String> {
        let now = since_epoch(SystemTime::now());
        let left = list.next_update.saturating_sub(now);
        if left.is_zero() {
            return Err("it is past its nextUpdate".to_string());
        }
        let mut points = self.points();
        let state = points.get_mut(point).ok_or("it is not needed any more")?;
        match &state.list {
            Some(have) if have.der == list.der => {}
            Some(have) if have.this_update > list.this_update => {
                return Err("it is older than the one in use".to_string());
            }
            have => {
                if have.is_none() {
                    log::info!("revocation list of {} is in use", point.url);
                }
                state.list = Some(Arc::new(list));
                self.changes.fetch_add(1, Ordering::Release);
            }
        }
        Ok((left / 2).clamp(Duration::from_secs(1), MAX_AGE))
    }
}

/// Fetch the list of `point` again and again, as long as somebody has the fetcher.
async fn keep(shared: Weak<Shared>, point: Point) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let mut retry = RETRY.0;
    loop {
        let fetched = fetch(&client, &point).await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let wait = match fetched.and_then(|list| shared.take(&point, list)) {
            Ok(wait) => {
                retry = RETRY.0;
                wait
            }
            Err(why) => {
                let level = match retry == RETRY.0 {
                    true => log::Level::Warn,
                    false => log::Level::Debug,
                };
                log::log!(level, "revocation list of {} not fetched: {why}", point.url);
                let wait = retry;
                retry = (2 * retry).min(RETRY.1);
                wait
            }
        };
        drop(shared);
        tokio::time::sleep(wait).await;
    }
}

async fn fetch(
    client: &Client<HttpConnector, Empty<Bytes>>,
    point: &Point,
) -> Result<List, String> {
    let get = async {
        let uri = point.url.parse().map_err(|e| format!("{e}"))?;
        let answer = client.get(uri).await.map_err(|e| format!("{e}"))?;
        // A redirect would lead to a host that nobody allowed.
        if answer.status() != hyper::StatusCode::OK {
            return Err(format!("answered {}", answer.status().as_u16()));
        }
        let body = Limited::new(answer.into_body(), MAX_LIST).collect().await;
        Ok(body.map_err(|e| format!("{e}"))?.to_bytes())
    };
    let body = tokio::time::timeout(FETCH_TIMEOUT, get)
        .await
        .map_err(|_| "no answer in time".to_string())??;
    list_of(&body, &point.key)
}

/// The list in `body`, DER or PEM, if the CA with the public `key` signed it.
fn list_of(body: &[u8], key: &[u8]) -> Result<List, String> {
    let der = match rustls_pemfile::crls(&mut &body[..]).next() {
        Some(list) => list.map_err(|e| e.to_string())?.to_vec(),
        None => body.to_vec(),
    };
    signed_by(&der, key)?;
    let parsed = OwnedCertRevocationList::from_der(&der)
        .map_err(|e| format!("not a list that can be used: {e}"))?;
    let (this_update, next_update) = updates(&der)?;
    let next_update = next_update.ok_or("it has no nextUpdate")?;
    Ok(List {
        parsed: CertRevocationList::Owned(parsed),
        der,
        this_update,
        next_update,
    })
}

fn updates(der: &[u8]) -> Result<(Duration, Option<Duration>), String> {
    let list = CertificateList::from_der(der).map_err(|e| format!("not a list: {e}"))?;
    let next = list.tbs_cert_list.next_update.map(|t| t.to_unix_duration());
    Ok((list.tbs_cert_list.this_update.to_unix_duration(), next))
}

/// Check the signature of the list `der` with the public `key` of its CA.
fn signed_by(der: &[u8], key: &[u8]) -> Result<(), String> {
    let malformed = |e: x509_cert::der::Error| format!("not a signed list: {e}");
    let (signed, algorithm, signature) = parts(value(der).map_err(malformed)?)
        .and_then(|mut parts| Ok((parts.tlv_bytes()?, parts.tlv_bytes()?, bits(&mut parts)?)))
        .map_err(malformed)?;
    let algorithm = value(algorithm).map_err(malformed)?;
    let (key_algorithm, key) = parts(key)
        .and_then(|mut parts| Ok((value(parts.tlv_bytes()?)?, bits(&mut parts)?)))
        .map_err(malformed)?;
    let fits = |known: &&&dyn SignatureVerificationAlgorithm| {
        known.signature_alg_id().as_ref() == algorithm
            && known.public_key_alg_id().as_ref() == key_algorithm
    };
    let mut known = algorithms().iter().filter(fits).peekable();
    if known.peek().is_none() {
        return Err("its signature algorithm is not supported".to_string());
    }
    if known.any(|a| a.verify_signature(key, signed, signature).is_ok()) {
        return Ok(());
    }
    Err("the CA of the certificate did not sign it".to_string())
}

fn algorithms() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
        .all
}

type DerResult<T> = Result<T, x509_cert::der::Error>;

/// The value of the DER element `der`.
fn value(der: &[u8]) -> DerResult<&[u8]> {
    Ok(AnyRef::from_der(der)?.value())
}

/// A reader of the elements in `value`.
fn parts(value: &[u8]) -> DerResult<SliceReader<'_>> {
    SliceReader::new(value)
}

/// The octets of the BIT STRING that comes next.
fn bits<'a>(parts: &mut SliceReader<'a>) -> DerResult<&'a [u8]> {
    let bits = x509_cert::der::asn1::BitStringRef::from_der(parts.tlv_bytes()?)?;
    Ok(bits.raw_bytes())
}

/// The URLs of the distribution points in a certificate that have the whole list of its CA.
fn distribution_points(certificate: &[u8]) -> Vec<String> {
    let Ok(certificate) = x509_cert::Certificate::from_der(certificate) else {
        return Vec::new();
    };
    let extensions = certificate.tbs_certificate.extensions.unwrap_or_default();
    let points = extensions
        .iter()
        .find(|extension| extension.extn_id == CrlDistributionPoints::OID)
        .and_then(|found| CrlDistributionPoints::from_der(found.extn_value.as_bytes()).ok());
    let whole = points.map(|points| points.0).unwrap_or_default();
    let names = whole
        .into_iter()
        .filter(|point| point.crl_issuer.is_none() && point.reasons.is_none())
        .filter_map(|point| match point.distribution_point {
            Some(DistributionPointName::FullName(names)) => Some(names),
            _ => None,
        });
    names
        .flatten()
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(url) => Some(url.to_string()),
            _ => None,
        })
        .collect()
}

/// `host` or `host:port`, with the port of HTTP when there is none.
fn authority(text: &str) -> Option<(String, u16)> {
    let parsed: hyper::http::uri::Authority = text.parse().ok()?;
    let host = parsed.host();
    let port = match text.strip_prefix(host)? {
        "" => 80,
        port => port.strip_prefix(':')?.parse().ok().filter(|p| *p != 0)?,
    };
    (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
}

fn since_epoch(time: SystemTime) -> Duration {
    time.duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// A certificate of a verified path.
struct Issued {
    der: Vec<u8>,
    issuer_key: Vec<u8>,
    root_key: Vec<u8>,
}

/// A verifier that has checked everything but the revocation, and this check.
#[derive(Debug)]
pub(crate) struct Checked<V: ?Sized> {
    verifier: Arc<V>,
    roots: Vec<TrustAnchor<'static>>,
    /// The lists of the operator.
    given: Vec<Arc<List>>,
    lenient: bool,
    fetcher: CrlFetcher,
}

impl<V: ?Sized> Checked<V> {
    /// `verifier` was made without the lists of `crls`, and for `roots`.
    pub(crate) fn new(
        verifier: Arc<V>,
        roots: Vec<TrustAnchor<'static>>,
        crls: &Crls,
        fetcher: &CrlFetcher,
    ) -> Self {
        Self {
            verifier,
            roots,
            given: given_lists(crls.lists()),
            lenient: crls.lenient(),
            fetcher: fetcher.clone(),
        }
    }

    /// Check a certificate that `verifier` takes. One that a list names is refused. One that
    /// cannot be checked is refused unless the policy is lenient.
    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        usage: KeyUsage,
    ) -> Result<(), rustls::Error> {
        let issued = self.path(end_entity, intermediates, now, usage)?;
        // Also when a list of the operator will do: the fetched one can be later.
        self.fetcher.want(&issued);
        let keys: Vec<Vec<u8>> = issued.iter().map(|c| c.issuer_key.clone()).collect();
        let mut lists = self.fetcher.lists(&keys);
        lists.extend(self.given.iter().cloned());
        // The first list of a CA is the one that counts: the latest that has not ended.
        let now_s = Duration::from_secs(now.as_secs());
        lists.sort_by_key(|list| std::cmp::Reverse((list.next_update > now_s, list.this_update)));
        let lists: Vec<&CertRevocationList<'_>> = lists.iter().map(|list| &list.parsed).collect();
        let verify = |unknown, expiration| {
            let options = RevocationOptionsBuilder::new(&lists)
                .map_err(|_| webpki::Error::UnknownRevocationStatus)?
                .with_status_policy(unknown)
                .with_expiration_policy(expiration)
                .build();
            EndEntityCert::try_from(end_entity)?.verify_for_usage(
                algorithms(),
                &self.roots,
                intermediates,
                now,
                usage,
                Some(options),
                None,
            )?;
            Ok(())
        };
        let refused = |why| match why {
            webpki::Error::CertRevoked => CertificateError::Revoked,
            _ => CertificateError::UnknownRevocationStatus,
        };
        match verify(UnknownStatusPolicy::Deny, ExpirationPolicy::Enforce).map_err(refused) {
            Err(CertificateError::UnknownRevocationStatus) => {}
            known => return Ok(known?),
        }
        match (self.lenient, lists.is_empty()) {
            (false, _) => Err(CertificateError::UnknownRevocationStatus.into()),
            (true, true) => Ok(()),
            (true, false) => Ok(
                verify(UnknownStatusPolicy::Allow, ExpirationPolicy::Ignore).map_err(refused)?
            ),
        }
    }

    /// The certificates from `end_entity` up to a configured CA, each with the key of its
    /// issuer. A certificate that is in no such path has no say in what is fetched.
    fn path(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        usage: KeyUsage,
    ) -> Result<Vec<Issued>, rustls::Error> {
        let refused = |_| CertificateError::UnknownIssuer;
        let leaf = EndEntityCert::try_from(end_entity).map_err(refused)?;
        let path = leaf
            .verify_for_usage(
                algorithms(),
                &self.roots,
                intermediates,
                now,
                usage,
                None,
                None,
            )
            .map_err(refused)?;
        let root_key = path.anchor().subject_public_key_info.as_ref().to_vec();
        let mut issued = Vec::new();
        let mut issuer_key = root_key.clone();
        for certificate in path.intermediate_certificates().rev() {
            let own_key = certificate.subject_public_key_info();
            let own_key = value(own_key.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
            issued.push(Issued {
                der: certificate.der().to_vec(),
                issuer_key: std::mem::replace(&mut issuer_key, own_key.to_vec()),
                root_key: root_key.clone(),
            });
        }
        issued.push(Issued {
            der: end_entity.to_vec(),
            issuer_key,
            root_key,
        });
        Ok(issued)
    }
}

/// The lists of the operator. One without a `nextUpdate` counts as one that has ended.
fn given_lists(lists: &[CertificateRevocationListDer<'static>]) -> Vec<Arc<List>> {
    let list = |der: &CertificateRevocationListDer<'static>| {
        let (this_update, next_update) = updates(der).ok()?;
        let parsed = OwnedCertRevocationList::from_der(der).ok()?;
        Some(Arc::new(List {
            parsed: CertRevocationList::Owned(parsed),
            der: der.to_vec(),
            this_update,
            next_update: next_update.unwrap_or_default(),
        }))
    };
    lists.iter().filter_map(list).collect()
}

impl ServerCertVerifier for Checked<dyn ServerCertVerifier> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.check(end_entity, intermediates, now, KeyUsage::server_auth())?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

impl ClientCertVerifier for Checked<dyn ClientCertVerifier> {
    fn offer_client_auth(&self) -> bool {
        self.verifier.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.verifier.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.verifier.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .verifier
            .verify_client_cert(end_entity, intermediates, now)?;
        self.check(end_entity, intermediates, now, KeyUsage::client_auth())?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(url: &str, root: u8) -> Point {
        Point {
            url: url.to_string(),
            key: vec![root],
            root: vec![root],
        }
    }

    fn list(this_update: u64, next_update: u64) -> List {
        let ca = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&ca).unwrap();
        let at = |s: u64| (UNIX_EPOCH + Duration::from_secs(s)).into();
        let made = rcgen::CertificateRevocationListParams {
            this_update: at(this_update),
            next_update: at(next_update),
            crl_number: 1.into(),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let made = made.signed_by(&cert, &ca).unwrap();
        let anchor = webpki::anchor_from_trusted_cert(cert.der()).unwrap();
        let key = anchor.subject_public_key_info.to_vec();
        // PEM, which a distribution point should not have, is read too.
        let pem = made.pem().unwrap();
        assert!(list_of(pem.as_bytes(), &key).is_ok());
        list_of(made.der(), &key).unwrap()
    }

    #[test]
    fn a_host_has_the_port_of_http_unless_it_names_one_3456() {
        let hosts = [
            ("CRL.visited.example", "crl.visited.example", 80),
            ("10.0.0.1:8080", "10.0.0.1", 8080),
            ("[2001:db8::1]", "[2001:db8::1]", 80),
            ("[2001:db8::1]:81", "[2001:db8::1]", 81),
        ];
        for (text, host, port) in hosts {
            assert_eq!(authority(text), Some((host.to_string(), port)), "{text}");
        }
        for wrong in [
            "", ":80", "a:", "a:0", "a:70000", "user@a", "http://a", "a/b", "a b",
        ] {
            assert_eq!(authority(wrong), None, "{wrong}");
            assert!(CrlFetcher::new(&["a", wrong]).is_err(), "{wrong}");
        }
        assert!(CrlFetcher::new::<&str>(&[]).is_err());
    }

    #[tokio::test]
    async fn a_list_gives_way_to_a_later_one_only_3456() {
        let fetcher = CrlFetcher::new(&["127.0.0.1:1"]).unwrap();
        let wanted = point("http://127.0.0.1:1/", 1);
        let now = since_epoch(SystemTime::now()).as_secs();
        let take = |this, next| fetcher.0.take(&wanted, list(now - this, now + next));
        assert!(take(50, 1000).is_err(), "nobody needs it");
        fetcher.0.clone().start(wanted.clone());
        let wait = take(50, 1000).unwrap().as_secs();
        assert!((490..=500).contains(&wait), "{wait}");
        assert!(take(60, 2000).is_err(), "it is older");
        assert_eq!(fetcher.changes(), 1);
        let later = || list(now - 40, now + 1_000_000);
        let (first, mut same) = (later(), later());
        same.der.clone_from(&first.der);
        for list in [first, same] {
            assert_eq!(fetcher.0.take(&wanted, list).unwrap(), MAX_AGE);
            assert_eq!(fetcher.changes(), 2, "the same list is no change");
        }
        assert!(take(30, 0).is_err(), "it has ended");
        let used = fetcher.lists(&[vec![1]]);
        assert_eq!(used[0].this_update.as_secs(), now - 40);
        assert!(fetcher.lists(&[vec![2]]).is_empty());
    }

    /// The first few URLs that can be used, whatever else the certificate has.
    #[test]
    fn a_certificate_names_a_few_distribution_points_3456() {
        let fetcher = CrlFetcher::new(&["a.example", "b.example:81"]).unwrap();
        let usable = |urls: Vec<String>| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["nf".to_string()]).unwrap();
            let point = |url| rcgen::CrlDistributionPoint { uris: vec![url] };
            params.crl_distribution_points = urls.into_iter().map(point).collect();
            let certificate = params.self_signed(&key).unwrap();
            fetcher.0.usable_points(certificate.der())
        };
        let long = format!("http://a.example/{}", "x".repeat(MAX_URL));
        for url in [
            "https://a.example/1",
            "https://b.example:81/1",
            "ldap://a.example/cn=1",
            "http://b.example/1",
            "a.example",
            &long,
        ] {
            assert!(usable(vec![url.to_string()]).is_empty(), "{url}");
        }
        let few = ["HTTP://A.example/1", "http://b.example:81/1"].map(String::from);
        assert_eq!(usable(few.to_vec()), few);
        let many = (0..9).map(|i| format!("http://a.example/{i}"));
        assert_eq!(usable(many.collect()).len(), MAX_POINTS_PER_CERTIFICATE);
    }

    /// RFC 5280 §4.2.1.13: a list for some reasons only, or of another issuer, does not
    /// have every certificate that the CA revoked.
    #[test]
    fn a_distribution_point_has_the_whole_list_of_the_ca_3456() {
        use x509_cert::der::{asn1::Ia5String, Encode};
        use x509_cert::ext::pkix::crl::dp::{DistributionPoint, Reasons};
        let names = |url: &str| {
            let url = Ia5String::new(url).unwrap();
            vec![GeneralName::UniformResourceIdentifier(url)]
        };
        let point = |url| DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(names(url))),
            reasons: None,
            crl_issuer: None,
        };
        let mut some = point("http://a/some");
        some.reasons = Some(Reasons::KeyCompromise.into());
        let mut other = point("http://a/other");
        other.crl_issuer = Some(names("http://another-ca"));
        let points = CrlDistributionPoints(vec![some, other, point("http://a/whole")]);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 31],
            points.to_der().unwrap(),
        )];
        let certificate = params.self_signed(&key).unwrap();
        assert_eq!(distribution_points(certificate.der()), ["http://a/whole"]);
    }

    #[tokio::test]
    async fn one_ca_has_a_limited_number_of_distribution_points_3456() {
        let fetcher = CrlFetcher::new(&["127.0.0.1:1"]).unwrap();
        let named = |name: usize, root| Point {
            key: vec![root, name as u8],
            ..point(&format!("http://127.0.0.1:1/{name}"), root)
        };
        let start = |name: usize, root| {
            fetcher.0.clone().start(named(name, root));
        };
        start(0, 2);
        (0..MAX_POINTS_PER_CA).for_each(|name| start(name, 1));
        // A certificate needs the list of the first one again.
        fetcher.lists(&[named(0, 1).key]);
        (0..2).for_each(|name| start(MAX_POINTS_PER_CA + name, 1));
        {
            let points = fetcher.0.points();
            assert_eq!(points.len(), MAX_POINTS_PER_CA + 1);
            let has = |name, root| points.contains_key(&named(name, root));
            assert!(has(0, 2) && has(0, 1) && !has(1, 1) && !has(2, 1) && has(3, 1));
        }
        // The fetches of those that were given up have ended.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let alive = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        assert_eq!(alive, MAX_POINTS_PER_CA + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_without_an_answer_ends_3456() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let client = Client::builder(TokioExecutor::new()).build_http();
        let start = tokio::time::Instant::now();
        let answer = fetch(&client, &point(&url, 1)).await;
        assert_eq!(start.elapsed().as_secs(), FETCH_TIMEOUT.as_secs());
        assert_eq!(answer.unwrap_err(), "no answer in time");
    }

    /// The task of a fetcher that nobody has any more ends.
    #[tokio::test(start_paused = true)]
    async fn the_fetches_end_with_the_fetcher_3456() {
        let fetcher = CrlFetcher::new(&["127.0.0.1:1"]).unwrap();
        fetcher.0.clone().start(point("http://127.0.0.1:1/", 1));
        let alive = || {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        };
        tokio::time::sleep(RETRY.1).await;
        assert!(alive() > 0);
        drop(fetcher);
        tokio::time::sleep(3 * RETRY.1).await;
        assert_eq!(alive(), 0);
    }
}
