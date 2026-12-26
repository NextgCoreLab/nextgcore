//! Entity tags and conditional requests (#2981; TS 29.504 §6.1.2.2.4 to §6.1.2.2.5a, RFC 9110 §13).

use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

use nextgcore_sbi::message::{SbiHttpMessage, SbiRequest, SbiResponse};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

/// A write holds the lock of its [`subject`] shared, one with a condition holds it alone, so
/// that nothing is written between the check of the condition and the write.
static WRITES: LazyLock<[RwLock<()>; 64]> =
    LazyLock::new(|| std::array::from_fn(|_| RwLock::new(())));

/// What `uri` is about: the UE of its data, else the collection.
fn subject(uri: &str) -> Vec<&str> {
    let path = uri.split('?').next().unwrap_or(uri);
    let mut parts = path.trim_matches('/').split('/').skip(2).peekable();
    let depth = match parts.peek() {
        Some(&"policy-data") => 3,
        _ => 2,
    };
    parts.take(depth).collect()
}

fn lock_of(uri: &str) -> &'static RwLock<()> {
    let mut hasher = DefaultHasher::new();
    subject(uri).hash(&mut hasher);
    &WRITES[hasher.finish() as usize % WRITES.len()]
}

/// Whether the resource gets a tag. The authentication data does not: a tag is no secret, and
/// it would be a hash of the keys.
fn is_tagged(uri: &str) -> bool {
    !uri.contains("/authentication-data")
}

/// The strong tag of the representation in `response`, if it has one.
fn tag_of(uri: &str, response: &SbiResponse) -> Option<String> {
    let body = response.http.content.as_deref().filter(|b| !b.is_empty())?;
    if response.status != 200 || !is_tagged(uri) {
        return None;
    }
    let hash = Sha256::digest(body.as_bytes());
    let hex: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("\"{hex}\""))
}

/// Whether the field value `condition` names `tag`, the tag of a representation that there
/// is: `*`, or a list of tags. If-None-Match compares weakly; If-Match strongly, so there a weak
/// tag never matches (RFC 9110 §8.8.3.2, §13.1.1, §13.1.2).
fn names(condition: &str, tag: Option<&str>, weak_too: bool) -> bool {
    condition.split(',').map(str::trim).any(|one| {
        let one = match one.strip_prefix("W/") {
            Some(opaque) if weak_too => opaque,
            _ => one,
        };
        one == "*" || Some(one) == tag
    })
}

fn failed() -> SbiResponse {
    nextgcore_sbi::server::send_error(
        412,
        "Precondition Failed",
        "The resource is not in the state that the request asks for",
        None,
    )
}

/// The read of `path` by the caller of `request`, with all that says who that is.
fn read_of(request: &SbiRequest, path: &str) -> SbiRequest {
    let mut read = request.clone();
    read.header.method = "GET".to_string();
    read.header.uri = path.to_string();
    read.header.query = None;
    read.http = SbiHttpMessage {
        headers: request.http.headers.clone(),
        ..Default::default()
    };
    read
}

/// Serve `request` with `route`, if its conditions hold. A 200 to a GET gets its `ETag`.
pub async fn serve<F>(request: SbiRequest, route: impl Fn(SbiRequest) -> F) -> SbiResponse
where
    F: Future<Output = SbiResponse>,
{
    let uri = request.header.uri.clone();
    let header = |name| request.http.get_header(name).cloned();
    let (matches, none) = (header("if-match"), header("if-none-match"));
    if request.header.method == "GET" {
        let mut response = route(request).await;
        let Some(tag) = tag_of(&uri, &response) else {
            return response;
        };
        if none.is_some_and(|none| names(&none, Some(&tag), true)) {
            response = SbiResponse::with_status(304);
        }
        return response.with_header("ETag", tag);
    }
    let lock = lock_of(&uri);
    if matches.is_none() && none.is_none() {
        let _shared = lock.read().await;
        return route(request).await;
    }
    let _alone = lock.write().await;
    let path = uri.split('?').next().unwrap_or(&uri);
    let now = route(read_of(&request, path)).await;
    // The caller may not see its state, or nobody knows it.
    if matches!(now.status, 401 | 403) || now.status >= 500 {
        return now;
    }
    let tag = tag_of(path, &now);
    let exists = |one: &str, weak_too| now.status == 200 && names(one, tag.as_deref(), weak_too);
    if matches.is_some_and(|one| !exists(&one, false)) || none.is_some_and(|one| exists(&one, true))
    {
        return failed();
    }
    route(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_names_a_tag_2981() {
        let tag = Some("\"a\"");
        for (condition, strong, weak) in [
            ("\"a\"", true, true),
            ("\"b\", \"a\"", true, true),
            ("*", true, true),
            ("W/\"a\"", false, true),
            ("\"b\"", false, false),
            ("a", false, false),
            ("", false, false),
        ] {
            assert_eq!(names(condition, tag, false), strong, "{condition}");
            assert_eq!(names(condition, tag, true), weak, "{condition}");
        }
    }

    #[test]
    fn the_resources_of_one_ue_have_one_lock_2981() {
        let base = "/nudr-dr/v2";
        for (a, b, same) in [
            (
                "subscription-data/u/context-data/smf-registrations",
                "subscription-data/u/context-data/smf-registrations/5",
                true,
            ),
            (
                "policy-data/ues/u/sm-data",
                "policy-data/ues/u/sm-data/m",
                true,
            ),
            ("application-data/pfds", "application-data/pfds/a?x=1", true),
            (
                "policy-data/ues/u/sm-data",
                "policy-data/ues/v/sm-data",
                false,
            ),
        ] {
            let (a, b) = (format!("{base}/{a}"), format!("/nudr-dr/v1/{b}"));
            assert_eq!(subject(&a) == subject(&b), same, "{a} {b}");
        }
    }

    /// The state is read as the caller of the write, and without what the write carries.
    #[tokio::test]
    async fn the_state_is_read_as_the_caller_2981() {
        let uri = "/nudr-dr/v2/policy-data/ues/u/am-data";
        let route = |request: SbiRequest| async move {
            assert_eq!(request.header.method, "GET", "nothing is written");
            assert_eq!(request.header.uri, uri);
            assert_eq!(request.header.query, None);
            assert!(request.http.params.is_empty());
            assert_eq!(request.http.content, None);
            assert_eq!(request.http.binary_content, None);
            assert!(request.http.parts.is_empty());
            assert_eq!(request.peer_cert_nf_instance_id.as_deref(), Some("nf"));
            assert_eq!(request.peer_cert_nf_types, ["PCF"]);
            assert_eq!(request.oauth2_subject.as_deref(), Some("sub"));
            assert!(request.peer_cert_present);
            SbiResponse::with_status(404)
        };
        let mut put = SbiRequest::put(format!("{uri}?a=b"));
        put.http.set_header("If-Match", "*");
        put.http.params.insert("a".to_string(), "b".to_string());
        put.header.query = Some("a=b".to_string());
        put.http.content = Some("{}".to_string());
        put.http.binary_content = Some(vec![1].into());
        put.http.parts.push(Default::default());
        put.peer_cert_present = true;
        put.peer_cert_nf_instance_id = Some("nf".to_string());
        put.peer_cert_nf_types = vec!["PCF".to_string()];
        put.oauth2_subject = Some("sub".to_string());
        assert_eq!(serve(put, route).await.status, 412);
    }

    /// A write whose condition cannot be checked, as the store does not answer or the caller
    /// may not read, is not made, and the answer says why.
    #[tokio::test]
    async fn an_unknown_state_is_no_failed_condition_2981() {
        for status in [401, 403, 500, 503] {
            let route = |request: SbiRequest| async move {
                assert_eq!(request.header.method, "GET", "nothing is written");
                SbiResponse::with_status(status)
            };
            for (condition, value) in [("If-Match", "\"a\""), ("If-None-Match", "*")] {
                let mut put = SbiRequest::put("/nudr-dr/v2/policy-data/ues/u/am-data");
                put.http.set_header(condition, value);
                assert_eq!(serve(put, route).await.status, status, "{condition}");
            }
        }
    }

    /// Between the check of a condition and its write, no other write of the UE gets in.
    #[tokio::test(start_paused = true)]
    async fn a_write_without_a_condition_waits_for_one_with_2981() {
        let seen = std::sync::Mutex::new(Vec::new());
        let route = |request: SbiRequest| {
            let seen = &seen;
            async move {
                let what = request.header.method.clone();
                seen.lock().expect("seen").push(what.clone());
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                seen.lock().expect("seen").push(format!("{what} done"));
                SbiResponse::with_status(200).with_body("{}", "application/json")
            }
        };
        let uri = "/nudr-dr/v2/policy-data/ues/u-2981/am-data";
        let mut put = SbiRequest::put(uri);
        put.http.set_header("If-Match", "*");
        let mut patch = SbiRequest::get(uri);
        patch.header.method = "PATCH".to_string();
        tokio::join!(serve(put, route), serve(patch, route));
        let expected = ["GET", "GET done", "PUT", "PUT done", "PATCH", "PATCH done"];
        assert_eq!(*seen.lock().expect("seen"), expected);
    }
}
