//! Which redirects to another producer a client follows by itself, and where a
//! resource is after one (TS 29.500 §6.5.3.3 steps 3 and 5, §6.10.9.1, #2925).
//!
//! A redirect names an address that nobody has vouched for. It is followed when a
//! producer known from discovery serves the same API there, and with an access token
//! only when the token is for that producer. One of the NRF is followed to an instance
//! that the operator lists ([`crate::other_nrfs`]).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};

use crate::client::ConnectTarget;
use crate::constants::custom_header;
use crate::context::SbiContext;
use crate::message::{SbiRequest, SbiResponse};
use crate::types::{NfType, SbiServiceType};

/// The most moved resources remembered; the least recently used one goes first.
const MAX_MOVED: usize = 4096;

/// The path of a request URI, absolute or not, without its query.
fn path_of(uri: &str) -> &str {
    let path = match uri.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("", |i| &rest[i..]),
        None => uri,
    };
    &path[..path.find(['?', '#']).unwrap_or(path.len())]
}

/// The API a request invokes. `None` for a callback.
fn service_of(uri: &str) -> Option<SbiServiceType> {
    let name = path_of(uri).trim_start_matches('/').split('/').next()?;
    SbiServiceType::from_name(name)
}

/// Whether the NRF serves it. Token requests do not come here ([`crate::oauth`]).
fn is_of_the_nrf(service: SbiServiceType) -> bool {
    matches!(service, SbiServiceType::NnrfNfm | SbiServiceType::NnrfDisc)
}

/// Whether the request goes through an SCP or SEPP: a redirect then concerns the
/// target it names, which this client does not dial.
fn is_indirect(request: &SbiRequest) -> bool {
    let h = &request.http;
    h.get_header(custom_header::TARGET_APIROOT).is_some()
        || h.headers
            .keys()
            .any(|k| k.to_ascii_lowercase().starts_with("3gpp-sbi-discovery-"))
}

/// The producer that a redirect led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Producer {
    nf_type: NfType,
    id: String,
}

impl Producer {
    /// The NRF at `target`, one that the operator lists. Its ID is that of the NRF which gave
    /// a token there last (#3950). Without one only a token for the type NRF is for it.
    fn nrf_at(target: &ConnectTarget) -> Self {
        Self {
            nf_type: NfType::Nrf,
            id: crate::other_nrfs::id_at(target).unwrap_or_default(),
        }
    }
}

/// Whether the access token of `request`, if any, is for `producer`: its audience is
/// the NF type or names the instance (TS 33.501 §13.4.1.1). A token that cannot be
/// read is not.
fn token_is_for(request: &SbiRequest, producer: &Producer) -> bool {
    let Some(value) = request.http.get_header("Authorization") else {
        return true;
    };
    let audience = value
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .and_then(|(_, token)| crate::oauth::decode_jwt_parts(token.trim()).ok())
        .and_then(|(_, claims, _)| serde_json::from_slice::<serde_json::Value>(&claims).ok())
        .map(|claims| claims["aud"].clone());
    match audience {
        Some(serde_json::Value::String(aud)) => {
            aud == producer.nf_type.to_str() || aud.eq_ignore_ascii_case(&producer.id)
        }
        Some(serde_json::Value::Array(ids)) => ids
            .iter()
            .filter_map(|id| id.as_str())
            .any(|id| id.eq_ignore_ascii_case(&producer.id)),
        _ => false,
    }
}

/// The producer at `target` that `request` may follow `redirect` to, or why not.
///
/// One that is not in the discovery cache is looked for at the NRF once, when this NF
/// can do that.
pub(crate) async fn admit(
    ctx: &SbiContext,
    request: &SbiRequest,
    redirect: &SbiResponse,
    target: &ConnectTarget,
    nf_type: Option<NfType>,
) -> Result<Producer, &'static str> {
    if is_indirect(request) {
        return Err("the request goes through an SCP");
    }
    let service = service_of(&request.header.uri).ok_or("the request invokes no known API")?;
    if is_of_the_nrf(service) {
        // Discovery does not find an NRF: the operator lists the others (#3360).
        if !crate::other_nrfs::is_one(target) {
            return Err("no NRF instance is configured there");
        }
        let nrf = Producer::nrf_at(target);
        return match token_is_for(request, &nrf) {
            true => Ok(nrf),
            false => Err("the access token is not for the NRF there"),
        };
    }
    let named = redirect
        .http
        .get_header(custom_header::TARGET_NF_ID)
        .and_then(|v| crate::client::nf_instance_of(&v.trim().to_ascii_lowercase()));
    let find = || async {
        ctx.producers_at(service, &target.host, target.port)
            .await
            .into_iter()
            .find(|i| {
                named
                    .as_deref()
                    .is_none_or(|id| i.id.eq_ignore_ascii_case(id))
            })
            .map(|i| Producer {
                nf_type: i.nf_type,
                id: i.id,
            })
    };
    let mut producer = find().await;
    if producer.is_none() {
        let nf_type = match nf_type {
            Some(t) => Some(t),
            None => ctx
                .find_nf_instances_by_service(service)
                .await
                .first()
                .map(|i| i.nf_type),
        };
        if let Some(t) = nf_type {
            if ctx.rediscover(t, service.to_name()).await {
                producer = find().await;
            }
        }
    }
    let producer = producer.ok_or("no known producer of this API is there")?;
    if !token_is_for(request, &producer) {
        return Err("the access token is not for that producer");
    }
    Ok(producer)
}

/// Where a resource is now.
#[derive(Debug, Clone)]
pub(crate) struct Moved {
    /// The resource's absolute URI.
    base: String,
    pub(crate) target: ConnectTarget,
    producer: Producer,
}

/// The resources of other NFs that a redirect showed to be elsewhere, by the root they
/// were at and their path there.
#[derive(Debug, Default)]
pub(crate) struct MovedResources {
    entries: Mutex<Entries>,
}

#[derive(Debug, Default)]
struct Entries {
    uses: u64,
    by_resource: HashMap<(String, String), (Moved, u64)>,
}

/// `path` as the resource it is about, `/{api}/{version}/{collection}/{id}`, and what
/// follows. `None` for a shorter one, which is about no single resource.
fn split_resource(path: &str) -> Option<(&str, &str)> {
    let end = path
        .char_indices()
        .filter(|(i, c)| *i > 0 && *c == '/')
        .map(|(i, _)| i)
        .nth(3)
        .unwrap_or(path.len());
    let (resource, rest) = path.split_at(end);
    let segments = resource.split('/').skip(1);
    (segments.clone().count() == 4 && segments.into_iter().all(|s| !s.is_empty()))
        .then_some((resource, rest))
}

impl MovedResources {
    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The new place of what `request`, for the producer at `root`, is about, and its
    /// URI there. `None` also when the access token is not for the new producer.
    pub(crate) fn find(&self, root: &str, request: &SbiRequest) -> Option<(String, Moved)> {
        let uri = &request.header.uri;
        let mut entries = self.entries();
        if entries.by_resource.is_empty() || is_indirect(request) {
            return None;
        }
        let (resource, rest) = split_resource(path_of(uri))?;
        entries.uses += 1;
        let uses = entries.uses;
        let (moved, used) = entries
            .by_resource
            .get_mut(&(root.to_string(), resource.to_string()))?;
        if moved.producer.nf_type == NfType::Nrf {
            // Another NRF can be at the address by now.
            moved.producer = Producer::nrf_at(&moved.target);
        }
        if !token_is_for(request, &moved.producer) {
            return None;
        }
        *used = uses;
        let query = uri.find('?').map_or("", |i| &uri[i..]);
        Some((format!("{}{rest}{query}", moved.base), moved.clone()))
    }

    /// What `request`, for the producer at `root`, is about is at its old place.
    pub(crate) fn forget(&self, root: &str, uri: &str) {
        if let Some((resource, _)) = split_resource(path_of(uri)) {
            self.entries()
                .by_resource
                .remove(&(root.to_string(), resource.to_string()));
        }
    }

    /// `answer` (201) says that a request to `uri` at `root` created a resource. An entry
    /// under its ID is about an earlier one, which ended without this client. With
    /// `at_root` it is at the old place, and so is what `uri` itself is about.
    pub(crate) fn forget_former(&self, root: &str, uri: &str, answer: &SbiResponse, at_root: bool) {
        let location = answer.http.get_header("Location").map(|l| l.trim());
        if let Some(resource) = location.and_then(|l| created_path(path_of(uri), l)) {
            self.forget(root, &resource);
        }
        if at_root {
            self.forget(root, uri);
        }
    }

    /// A request to `uri` at `root` was redirected to `new_uri` at `target`, where
    /// `producer` gave `answer`. Remember the new place of the resource it is about, or
    /// of the one it created.
    pub(crate) fn learn(
        &self,
        root: &str,
        uri: &str,
        new_uri: &str,
        target: &ConnectTarget,
        producer: Producer,
        answer: &SbiResponse,
    ) {
        if !(200..300).contains(&answer.status) {
            return;
        }
        let path = path_of(uri);
        let new_uri = &new_uri[..new_uri.find(['?', '#']).unwrap_or(new_uri.len())];
        let (resource, base) = match split_resource(path) {
            Some((resource, rest)) => match new_uri.strip_suffix(rest) {
                Some(base) => (resource.to_string(), base.to_string()),
                None => return,
            },
            None => match created(path, target, answer) {
                Some(found) => found,
                None => return,
            },
        };
        let mut entries = self.entries();
        entries.uses += 1;
        let uses = entries.uses;
        let key = (root.to_string(), resource);
        if entries.by_resource.len() >= MAX_MOVED && !entries.by_resource.contains_key(&key) {
            let oldest = entries
                .by_resource
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                entries.by_resource.remove(&oldest);
            }
        }
        let moved = Moved {
            base,
            target: target.clone(),
            producer,
        };
        entries.by_resource.insert(key, (moved, uses));
    }
}

/// The resource that a creation in `collection` made at `target`: the path a consumer
/// that keeps the ID only gives it, and its URI. `None` when its `Location` names
/// another host.
fn created(
    collection: &str,
    target: &ConnectTarget,
    answer: &SbiResponse,
) -> Option<(String, String)> {
    let location = answer.http.get_header("Location")?.trim();
    let uri = if location.contains("://") {
        let at = crate::client::parse_connect_target(location).ok()?;
        let same = at.scheme == target.scheme && at.host == target.host && at.port == target.port;
        same.then(|| location.to_string())?
    } else {
        format!("{}{location}", target.base_uri())
    };
    Some((created_path(collection, &uri)?, uri))
}

/// The path in `collection` of the resource at `location`. `None` in a deeper collection
/// than `/{api}/{version}/{collection}`.
fn created_path(collection: &str, location: &str) -> Option<String> {
    let id = path_of(location).trim_end_matches('/').rsplit('/').next()?;
    let resource = format!("{}/{id}", collection.trim_end_matches('/'));
    split_resource(&resource)?.1.is_empty().then_some(resource)
}

/// Whether a success of `request` ends the resource it is about: `DELETE`, or the
/// `release` of an SM context or PDU session (TS 29.502 §5.2.2.4, §5.2.2.9).
pub(crate) fn ends_resource(request: &SbiRequest) -> bool {
    let path = path_of(&request.header.uri).trim_end_matches('/');
    match request.header.method.to_ascii_uppercase().as_str() {
        "DELETE" => true,
        "POST" => path.ends_with("/release"),
        _ => false,
    }
}

/// This process's moved resources: many NFs build a new client for each call.
pub(crate) fn moved_resources() -> &'static MovedResources {
    static MOVED: LazyLock<MovedResources> = LazyLock::new(MovedResources::default);
    &MOVED
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::UriScheme;

    const ROOT: &str = "http://old:80";

    fn new_place() -> ConnectTarget {
        ConnectTarget {
            scheme: UriScheme::Http,
            host: "new".to_string(),
            port: 80,
        }
    }

    fn producer() -> Producer {
        Producer {
            nf_type: NfType::Smf,
            id: "smf-new".to_string(),
        }
    }

    fn learn(m: &MovedResources, uri: &str, new_uri: &str, answer: &SbiResponse) {
        m.learn(ROOT, uri, new_uri, &new_place(), producer(), answer);
    }

    fn found(m: &MovedResources, uri: &str) -> Option<String> {
        m.find(ROOT, &SbiRequest::get(uri)).map(|(uri, _)| uri)
    }

    #[test]
    fn a_path_is_split_after_the_resource_id() {
        for (path, want) in [
            ("/a/v1/c/7", Some(("/a/v1/c/7", ""))),
            ("/a/v1/c/7/modify", Some(("/a/v1/c/7", "/modify"))),
            ("/a/v1/c/7/", Some(("/a/v1/c/7", "/"))),
            ("/a/v1/c", None),
            ("/a/v1/c/", None),
            ("/a//c/7", None),
            ("", None),
            ("a/v1/c/7", None),
        ] {
            assert_eq!(split_resource(path), want, "{path:?}");
        }
    }

    #[test]
    fn only_a_success_moves_a_resource() {
        let m = MovedResources::default();
        for status in [307, 400, 404, 503] {
            let answer = SbiResponse::with_status(status);
            learn(&m, "/a/v1/c/7", "http://new:80/a/v1/c/7", &answer);
        }
        assert_eq!(found(&m, "/a/v1/c/7"), None);
        let done = SbiResponse::with_status(204);
        learn(&m, "/a/v1/c/7/x?y=1", "http://new:80/p/a/v1/c/8/x", &done);
        assert_eq!(
            found(&m, "/a/v1/c/7/z?q=/2").as_deref(),
            Some("http://new:80/p/a/v1/c/8/z?q=/2")
        );
        // The same path at another producer is another resource.
        let elsewhere = m.find("http://other:80", &SbiRequest::get("/a/v1/c/7"));
        assert!(elsewhere.is_none());
        m.forget(ROOT, "/a/v1/c/7/x");
        assert_eq!(found(&m, "/a/v1/c/7"), None);
    }

    #[test]
    fn a_creation_ends_what_is_known_of_the_same_id() {
        let known = |uri: &str, location: Option<&str>, at_root| {
            let m = MovedResources::default();
            let done = SbiResponse::with_status(200);
            learn(&m, "/a/v1/c/7", "http://new:80/a/v1/c/7", &done);
            let answer = SbiResponse::with_status(201);
            let answer = match location {
                Some(l) => answer.with_header("Location", l),
                None => answer,
            };
            m.forget_former(ROOT, uri, &answer, at_root);
            found(&m, "/a/v1/c/7").is_some()
        };
        for at_root in [true, false] {
            assert!(!known("/a/v1/c", Some("/a/v1/c/7"), at_root));
            assert!(!known(
                "/a/v1/c",
                Some("https://public/x/a/v1/c/7/"),
                at_root
            ));
            assert!(known("/a/v1/c", Some("/a/v1/c/8"), at_root));
            assert!(known("/a/v1/d", Some("/a/v1/d/7"), at_root));
            assert!(known("/a/v1/c", None, at_root));
        }
        // `PUT` of the resource, and a creation below it.
        for (uri, location) in [("/a/v1/c/7", None), ("/a/v1/c/7/s", Some("/a/v1/c/7/s/1"))] {
            assert!(!known(uri, location, true));
            assert!(known(uri, location, false));
        }
    }

    #[test]
    fn a_created_resource_is_where_its_location_says_or_nowhere() {
        let created_at = |location: Option<&str>| {
            let m = MovedResources::default();
            let answer = SbiResponse::with_status(201);
            let answer = match location {
                Some(l) => answer.with_header("Location", l),
                None => answer,
            };
            learn(&m, "/a/v1/c", "http://new:80/a/v1/c", &answer);
            found(&m, "/a/v1/c/9/x")
        };
        let there = Some("http://new:80/a/v1/c/9/x".to_string());
        assert_eq!(created_at(Some("/a/v1/c/9")), there);
        assert_eq!(created_at(Some("http://new:80/a/v1/c/9")), there);
        for other in [
            None,
            Some("http://evil/a/v1/c/9"),
            Some(""),
            Some("http://"),
        ] {
            assert_eq!(created_at(other), None, "{other:?}");
        }
    }

    #[test]
    fn the_least_used_resource_makes_room() {
        let m = MovedResources::default();
        let done = SbiResponse::with_status(200);
        let path = |i: usize| format!("/a/v1/c/{i}");
        for i in 0..MAX_MOVED {
            learn(&m, &path(i), &format!("http://new:80{}", path(i)), &done);
        }
        assert!(found(&m, &path(0)).is_some());
        learn(&m, "/a/v1/c/more", "http://new:80/a/v1/c/more", &done);
        assert_eq!(m.entries().by_resource.len(), MAX_MOVED);
        assert!(found(&m, &path(0)).is_some());
        assert_eq!(found(&m, &path(1)), None);
    }
}
