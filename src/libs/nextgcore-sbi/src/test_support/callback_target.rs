//! What a test of a callback sender needs (#3265): the production profile, and a look at the
//! first octet that arrives.

use std::process::Command;

use tokio::io::AsyncReadExt;

/// The `dev` profile for the whole process: this test gives a callback URI in clear.
pub fn use_dev_profile() {
    crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
}

/// Run the ignored test `name` of this test program in a process of its own, under the
/// production profile. The profile belongs to the whole process, and the tests beside it use
/// `dev`.
pub fn run_in_production(name: &str) {
    let run = Command::new(std::env::current_exe().expect("this program"))
        .args(["--exact", name, "--ignored", "--nocapture"])
        .env(crate::security::SBI_PROFILE_ENV, "production")
        .output()
        .expect("it runs");
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

/// A consumer that only looks how it is dialled.
pub struct FirstOctet {
    authority: String,
    seen: tokio::task::JoinHandle<u8>,
}

impl FirstOctet {
    pub async fn listen() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("a port");
        let authority = listener.local_addr().expect("bound").to_string();
        let seen = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.expect("a connection");
            peer.read_u8().await.expect("an octet")
        });
        Self { authority, seen }
    }

    /// `scheme://127.0.0.1:port/cb`.
    pub fn uri(&self, scheme: &str) -> String {
        format!("{scheme}://{}/cb", self.authority)
    }

    /// Whether the sender began with a TLS handshake (RFC 8446 §5.1), and not with HTTP/2 in
    /// clear.
    pub async fn was_tls(self) -> bool {
        let wait = std::time::Duration::from_secs(10);
        let octet = tokio::time::timeout(wait, self.seen).await;
        match octet.expect("dialled").expect("read") {
            22 => true,
            b'P' => false,
            other => panic!("neither TLS nor HTTP/2: {other}"),
        }
    }
}

/// `send` posts to the callback URI it is given. It uses TLS for an `https` one, and no TLS for
/// an `http` one, under the `dev` profile.
pub async fn the_scheme_decides_on_tls<F: std::future::Future<Output = ()>>(
    send: impl Fn(String) -> F,
) {
    use_dev_profile();
    for (scheme, tls) in [("https", true), ("http", false)] {
        let consumer = FirstOctet::listen().await;
        send(consumer.uri(scheme)).await;
        assert_eq!(consumer.was_tls().await, tls, "{scheme}");
    }
}

/// `refusal` is the text of the answer that refuses a subscription with the callback URI it is
/// given, if there is one. An `http` URI is refused under the `production` profile only, and
/// one without a scheme always.
pub fn the_profile_decides_on_http(refusal: impl Fn(&str) -> Option<String>) {
    let says = |uri: &str, what: &str| refusal(uri).is_some_and(|text| text.contains(what));
    let https_only = crate::security::SbiProfile::resolve().is_production();
    let unusable = |uri: &str| says(uri, "not an https URI") || says(uri, "not an absolute http");
    assert_eq!(says("http://nf.example/cb", "not an https URI"), https_only);
    assert!(says("nf.example/cb", "not an absolute http or https URI"));
    assert!(!unusable("https://nf.example/cb"));
    assert!(https_only || !unusable("http://nf.example/cb"));
}
