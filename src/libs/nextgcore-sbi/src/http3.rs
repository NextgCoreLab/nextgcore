//! HTTP/3 (QUIC) SBI Transport Prototype (issue #15)
//!
//! 3GPP TS 29.500 mandates HTTP/2 as the SBI transport; 6G "SBA 2.0"
//! discussions raise HTTP/3/QUIC as a candidate successor. **There is no
//! frozen 3GPP Rel-20/6G Stage-3 specification for any alternate SBI
//! transport**, so this module is explicitly non-normative research, out of
//! scope for the TS 29.500 conformance work — like [`crate::grpc`], but
//! unlike that type-only stub this module performs real wire I/O
//! (RFC 9114 HTTP/3 over RFC 9000 QUIC via `h3` + `quinn`).
//!
//! # Status
//!
//! **Loopback research prototype.** No NF binary uses this transport; it is
//! feature-gated (`http3`), off by default, and served only by
//! [`Http3LoopbackServer`] for benchmarks and tests. The transport seam is
//! the existing message layer: the server drives the same
//! [`SbiRequestHandler`] the HTTP/2 [`crate::server::SbiServer`] drives, and
//! [`Http3Client`] returns the same [`SbiResponse`] shape the HTTP/2
//! [`crate::client::SbiClient`] returns, so a handler's response body is
//! byte-identical across both transports (see the round-trip parity test).
//!
//! Unlike TCP/TLS, QUIC has no plaintext mode — every connection runs
//! TLS 1.3 with ALPN `h3`. Callers supply a DER certificate/key pair
//! (tests and benches generate one with `rcgen`); compare against the
//! HTTP/2-over-TLS path, not h2c, for a like-for-like benchmark.
//!
//! # Known parity limitations (deliberate spike scope)
//!
//! Relative to the HTTP/2 server's message conversion, this prototype does
//! not encode/decode `multipart/related` N1/N2 binary containers
//! (`http.parts` is ignored in both directions) and does not stamp
//! `application/problem+json` on untyped 4xx/5xx bodies. Handlers using
//! plain JSON bodies — the benchmarked and parity-tested surface — behave
//! identically across transports.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};

use crate::error::{SbiError, SbiResult};
use crate::message::{SbiRequest, SbiResponse};
use crate::server::{OAuthVerifier, SbiRequestHandler, SbiServerConfig};

/// ALPN protocol identifier for HTTP/3 (RFC 9114 §3.1).
const ALPN_H3: &[u8] = b"h3";

/// TLS material and bind address for the loopback HTTP/3 server.
///
/// Certificates are DER blobs rather than file paths (the HTTP/2
/// `SbiServerConfig` takes paths) so tests and benches can feed `rcgen`
/// output directly without touching the filesystem.
pub struct Http3ServerConfig {
    /// Bind address; use port 0 and read back [`Http3LoopbackServer::local_addr`].
    pub addr: SocketAddr,
    /// DER-encoded server certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded private key (PKCS#8 or SEC1).
    pub key_der: Vec<u8>,
    /// What the HTTP/2 server of the NF checks of a request, and this one too: the access
    /// token (`require_oauth2` and the `oauth2_` settings, #3500) and the size of the body
    /// (`max_request_body_size`, #2483). The rest of it is not read, but for
    /// `verify_client`: this server asks for no client certificate and does not start then.
    pub checks: SbiServerConfig,
}

impl Http3ServerConfig {
    /// A config for `addr` with this certificate and key, and the checks of an HTTP/2 server
    /// with `checks`.
    pub fn new(
        addr: SocketAddr,
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        checks: SbiServerConfig,
    ) -> Self {
        Self {
            addr,
            cert_der,
            key_der,
            checks,
        }
    }
}

/// Loopback HTTP/3 server driving an [`SbiRequestHandler`].
///
/// Accepts QUIC connections, resolves HTTP/3 request streams, converts each
/// request into an [`SbiRequest`] (lowercased headers, buffered UTF-8 body —
/// mirroring the HTTP/2 server's message conversion), and writes the
/// handler's [`SbiResponse`] back on the stream.
pub struct Http3LoopbackServer {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
}

impl Http3LoopbackServer {
    /// Bind a QUIC endpoint and start serving `handler`.
    ///
    /// Returns once the endpoint is bound; connections are accepted on a
    /// spawned task until [`stop`](Self::stop) closes the endpoint.
    pub async fn start<H: SbiRequestHandler>(
        config: Http3ServerConfig,
        handler: H,
    ) -> SbiResult<Self> {
        if config.checks.verify_client {
            return Err(SbiError::TlsError(
                "the HTTP/3 server does not verify client certificates".into(),
            ));
        }
        let cert = rustls::pki_types::CertificateDer::from(config.cert_der);
        let key = rustls::pki_types::PrivateKeyDer::try_from(config.key_der)
            .map_err(|e| SbiError::TlsError(format!("invalid private key DER: {e}")))?;

        // QUIC negotiates TLS 1.3 only (RFC 9001), so build a TLS 1.3-only
        // config rather than reusing tls::build_server_config (TLS 1.2+1.3).
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| SbiError::TlsError(format!("TLS 1.3 config: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| SbiError::TlsError(format!("server cert: {e}")))?;
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];

        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .map_err(|e| SbiError::TlsError(format!("QUIC TLS config: {e}")))?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let endpoint = quinn::Endpoint::server(server_config, config.addr)?;
        let local_addr = endpoint.local_addr()?;

        let handler = Arc::new(handler);
        let checks = Arc::new(Checks {
            oauth: OAuthVerifier::from_config(&config.checks),
            max_body: config.checks.max_request_body_size,
        });
        let accept_endpoint = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let (handler, checks) = (Arc::clone(&handler), Arc::clone(&checks));
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        serve_connection(connection, handler, checks).await;
                    }
                });
            }
        });

        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    /// The bound address (real port when started on port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Close the endpoint and stop accepting connections.
    pub async fn stop(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
        self.endpoint.wait_idle().await;
    }
}

/// What is checked of each request before the handler gets it.
struct Checks {
    oauth: Option<OAuthVerifier>,
    max_body: usize,
}

/// Serve one QUIC connection: resolve HTTP/3 request streams and dispatch
/// each to the handler on its own task (streams multiplex like HTTP/2).
async fn serve_connection<H: SbiRequestHandler>(
    connection: quinn::Connection,
    handler: Arc<H>,
    checks: Arc<Checks>,
) {
    // #2321: the QUIC peer, for `SbiRequest::peer_addr`.
    let peer = connection.remote_address();
    let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(connection)).await
    {
        Ok(conn) => conn,
        Err(_) => return,
    };
    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let (handler, checks) = (Arc::clone(&handler), Arc::clone(&checks));
                tokio::spawn(async move {
                    if let Ok((request, stream)) = resolver.resolve_request().await {
                        let _ = serve_request(request, stream, handler, peer, &checks).await;
                    }
                });
            }
            // Peer closed the connection or a connection-level error occurred.
            Ok(None) | Err(_) => return,
        }
    }
}

/// Convert one HTTP/3 request to an [`SbiRequest`], run the handler, and
/// write the [`SbiResponse`] back — mirroring the HTTP/2 server's
/// buffered-body, lowercased-header message conversion.
async fn serve_request<H, S>(
    request: http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    handler: Arc<H>,
    peer: SocketAddr,
    checks: &Checks,
) -> SbiResult<()>
where
    H: SbiRequestHandler,
    S: h3::quic::BidiStream<Bytes>,
{
    let (parts, ()) = request.into_parts();

    // #1939 item 2: the same path check the HTTP/2 server makes before routing
    // (#1934), so this transport cannot reintroduce a router / scope-check
    // disagreement once it is wired. #2490: the same answer too (400,
    // ProblemDetails, cause INVALID_MSG_FORMAT), not a bare 400.
    if let Some(defect) = crate::server::path_segment_refusal(parts.uri.path()) {
        // #940: the path may carry a callback token, so it is logged redacted,
        // as on the HTTP/2 server.
        log::debug!(
            "{} {} refused 400: malformed path (HTTP/3)",
            parts.method,
            crate::log_redact::redact_uri(parts.uri.path())
        );
        return send_sbi_response(&mut stream, crate::server::malformed_path_response(&defect))
            .await;
    }

    // Mirror the HTTP/2 server's convert_request: headers into the message
    // map, correlation-ID extraction, query string split into params (and
    // stripped from the URI), then TS 29.501 URI decomposition.
    let mut http = crate::message::SbiHttpMessage::new();
    for (name, value) in &parts.headers {
        if let Ok(value) = value.to_str() {
            http.set_header(name.as_str().to_string(), value.to_string());
        }
    }
    let correlation_id = crate::server::extract_or_generate_correlation_id(&http);
    if let Some(query) = parts.uri.query() {
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                http.set_param(key.to_string(), value.to_string());
            }
        }
    }

    if let Some(refusal) = crate::server::content_coding_refusal(&http) {
        return send_sbi_response(&mut stream, refusal).await;
    }

    let max_body = checks.max_body;
    let mut body = BytesMut::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| SbiError::ConnectionError(format!("h3 recv_data: {e}")))?
    {
        let bytes = chunk.copy_to_bytes(chunk.remaining());
        body.extend_from_slice(&bytes);
        if body.len() > max_body {
            // #2483: the configured cap and the same answer as the HTTP/2 server
            // (413, ProblemDetails, cause MAX_JSON_SIZE_EXCEEDED), not a bare 413
            // against the default cap.
            // #940: the path may carry a callback token, so it is logged redacted,
            // as on the HTTP/2 server.
            let logged_uri = crate::log_redact::redact_uri(parts.uri.path());
            log::warn!(
                "cid={correlation_id} method={} path={logged_uri} \
                 reason=MAX_JSON_SIZE_EXCEEDED: body exceeds {max_body}-byte limit (HTTP/3)",
                parts.method
            );
            return send_sbi_response(
                &mut stream,
                crate::server::body_too_large_response(max_body),
            )
            .await;
        }
    }
    if !body.is_empty() {
        // Same lossy UTF-8 conversion as the HTTP/2 server/client message
        // layer; SBI payloads are JSON, so this is byte-faithful in practice.
        http.content = Some(String::from_utf8_lossy(&body).to_string());
        if crate::json_limits::body_nests_too_deeply(&http) {
            return send_sbi_response(&mut stream, crate::server::body_too_deep_response()).await;
        }
    }

    let mut header = crate::message::SbiHeader::with_method_uri(
        parts.method.as_str().to_string(),
        parts.uri.path().to_string(),
    );
    header.decompose_received();
    let mut sbi_request = SbiRequest {
        header,
        http,
        correlation_id,
        // The N32 RFC 5705 exporter is not wired for QUIC-TLS (see the
        // evaluation doc); rustls exposes one, but SEPP-over-HTTP/3 has no
        // spec basis yet.
        tls_exporter_secret: None,
        // The HTTP/3 listener asks for no client certificate, so none is verified.
        peer_cert_nf_instance_id: None,
        peer_cert_nf_types: Vec::new(),
        peer_cert_present: false,
        peer_cert_uri_sans: Vec::new(),
        peer_cert_dns_sans: Vec::new(),
        peer_cert_der: None,
        // Set by `OAuthVerifier::admit` below, when a token is required.
        oauth2_subject: None,
        oauth2_scope: None,
        peer_addr: Some(peer),
    };

    if let Some(verifier) = &checks.oauth {
        if let Err(refusal) = verifier.admit(&mut sbi_request).await {
            return send_sbi_response(&mut stream, refusal).await;
        }
    }

    // As the HTTP/2 server: the requests the handler sends inherit both.
    let sbi_response = crate::message_priority::in_trace(
        crate::trace_context::Trace::of(&sbi_request.http),
        crate::message_priority::stated_priority(&sbi_request.http),
        handler.handle(sbi_request),
    )
    .await;
    send_sbi_response(&mut stream, sbi_response).await
}

/// Write `sbi_response` on an HTTP/3 request stream: status, headers, body,
/// then FIN.
async fn send_sbi_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    sbi_response: SbiResponse,
) -> SbiResult<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let mut response = http::Response::builder().status(
        http::StatusCode::from_u16(sbi_response.status)
            .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR),
    );
    for (key, value) in &sbi_response.http.headers {
        response = response.header(key.as_str(), value.as_str());
    }
    let response = response
        .body(())
        .map_err(|e| SbiError::ServerError(format!("h3 response build: {e}")))?;

    stream
        .send_response(response)
        .await
        .map_err(|e| SbiError::ConnectionError(format!("h3 send_response: {e}")))?;
    if let Some(content) = sbi_response.http.content {
        stream
            .send_data(Bytes::from(content))
            .await
            .map_err(|e| SbiError::ConnectionError(format!("h3 send_data: {e}")))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| SbiError::ConnectionError(format!("h3 finish: {e}")))?;
    Ok(())
}

/// Minimal HTTP/3 client for the loopback prototype.
///
/// Holds one QUIC connection and multiplexes each request onto its own
/// HTTP/3 stream — the semantic equivalent of the HTTP/2 client reusing one
/// pooled connection.
pub struct Http3Client {
    endpoint: quinn::Endpoint,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    authority: String,
}

impl Http3Client {
    /// Connect to `server_addr`, trusting exactly the given DER certificate
    /// (the self-signed-leaf-as-root pattern the TLS tests use). The server
    /// certificate must cover the name `localhost`.
    pub async fn connect(server_addr: SocketAddr, server_cert_der: &[u8]) -> SbiResult<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                server_cert_der.to_vec(),
            ))
            .map_err(|e| SbiError::TlsError(format!("trust anchor: {e}")))?;

        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| SbiError::TlsError(format!("TLS 1.3 config: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];

        let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| SbiError::TlsError(format!("QUIC TLS config: {e}")))?;
        let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));

        let connection = endpoint
            .connect(server_addr, "localhost")
            .map_err(|e| SbiError::ConnectionError(format!("QUIC connect: {e}")))?
            .await
            .map_err(|e| SbiError::ConnectionError(format!("QUIC handshake: {e}")))?;

        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .map_err(|e| SbiError::ConnectionError(format!("h3 handshake: {e}")))?;
        // The driver owns connection-level I/O; park it until shutdown.
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        Ok(Self {
            endpoint,
            send_request,
            authority: format!("localhost:{}", server_addr.port()),
        })
    }

    /// Issue a GET and return the raw response: status, lowercased headers,
    /// and the exact body bytes (the byte-parity surface for tests).
    ///
    /// Takes `&self` like the HTTP/2 client: each call clones the h3
    /// `SendRequest` handle and opens its own request stream on the shared
    /// QUIC connection.
    pub async fn get_raw(&self, path: &str) -> SbiResult<(u16, HashMap<String, String>, Bytes)> {
        self.request_raw(http::Method::GET, path, &[], None).await
    }

    /// Issue a POST of `body` (with `content_type`) and return the raw response,
    /// as [`get_raw`](Self::get_raw) does (#2483).
    pub async fn post_raw(
        &self,
        path: &str,
        content_type: &str,
        body: Bytes,
    ) -> SbiResult<(u16, HashMap<String, String>, Bytes)> {
        let headers = [("content-type", content_type)];
        self.request_raw(http::Method::POST, path, &headers, Some(body))
            .await
    }

    async fn request_raw(
        &self,
        method: http::Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Bytes>,
    ) -> SbiResult<(u16, HashMap<String, String>, Bytes)> {
        let uri = format!("https://{}{}", self.authority, path);
        let mut builder = http::Request::builder().method(method).uri(&uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).map_err(|e| {
            // #2576: never the path.
            let origin = crate::log_redact::target_origin(&uri);
            SbiError::InvalidUri(format!("{origin}: {e}"))
        })?;

        // #2385: from here on the request may have reached the server: `send_request`
        // writes the HEADERS frame. A failure is `SentButFailed`, never the
        // `ConnectionError` that tells a resend path the request never left
        // (`SbiError::is_undelivered`).
        let mut stream = self
            .send_request
            .clone()
            .send_request(request)
            .await
            .map_err(|e| SbiError::SentButFailed(format!("h3 send_request: {e}")))?;
        // A server may answer before it has read the whole body (a 413 does) and
        // then stop reading, so a failure to send the rest is kept and returned
        // only if no response arrives.
        let mut send_failure = None;
        if let Some(data) = body {
            if let Err(e) = stream.send_data(data).await {
                send_failure = Some(SbiError::SentButFailed(format!("h3 send_data: {e}")));
            }
        }
        if send_failure.is_none() {
            if let Err(e) = stream.finish().await {
                send_failure = Some(SbiError::SentButFailed(format!("h3 finish: {e}")));
            }
        }

        let response = match stream.recv_response().await {
            Ok(response) => response,
            Err(e) => {
                return Err(send_failure
                    .unwrap_or_else(|| SbiError::SentButFailed(format!("h3 recv_response: {e}"))))
            }
        };
        let status = response.status().as_u16();
        let mut headers = HashMap::new();
        for (name, value) in response.headers() {
            if let Ok(value) = value.to_str() {
                headers.insert(name.as_str().to_lowercase(), value.to_string());
            }
        }

        let mut body = BytesMut::new();
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|e| SbiError::SentButFailed(format!("h3 recv_data: {e}")))?
        {
            let bytes = chunk.copy_to_bytes(chunk.remaining());
            body.extend_from_slice(&bytes);
        }
        Ok((status, headers, body.freeze()))
    }

    /// Issue a GET and return an [`SbiResponse`] with the same conversion
    /// semantics as the HTTP/2 [`crate::client::SbiClient`] (headers into a
    /// lowercased map, body via lossy UTF-8 into `http.content`).
    pub async fn get(&self, path: &str) -> SbiResult<SbiResponse> {
        let (status, headers, body) = self.get_raw(path).await?;
        let mut response = SbiResponse::with_status(status);
        response.http.headers = headers;
        if !body.is_empty() {
            response.http.content = Some(String::from_utf8_lossy(&body).to_string());
        }
        Ok(response)
    }

    /// Close the QUIC endpoint.
    pub async fn close(self) {
        self.endpoint.close(0u32.into(), b"done");
        self.endpoint.wait_idle().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::SbiResponse;
    use crate::SbiClient;

    const BODY: &str = r#"{"transport":"parity","payload":"0123456789abcdef"}"#;

    fn fixed_json_handler(
        request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        Box::pin(async move {
            assert_eq!(request.header.method, "GET");
            // Conversion parity with the HTTP/2 server: query split into
            // params (and stripped from the URI), correlation-ID populated.
            assert_eq!(
                request.http.get_param("target-nf-type").map(String::as_str),
                Some("AMF")
            );
            assert!(!request.header.uri.contains('?'));
            assert!(!request.correlation_id.is_empty());
            SbiResponse::ok()
                .with_body(BODY, "application/json")
                .with_header("x-transport-parity", "1")
        })
    }

    const REQ_PATH: &str = "/nbench/v1/fixed?target-nf-type=AMF";

    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed cert");
        (cert.cert.der().to_vec(), cert.key_pair.serialize_der())
    }

    async fn start_http3(
        handler: fn(
            SbiRequest,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>>,
    ) -> (Http3LoopbackServer, Vec<u8>) {
        let (cert_der, key_der) = self_signed();
        let server = Http3LoopbackServer::start(
            Http3ServerConfig::new(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                cert_der.clone(),
                key_der,
                SbiServerConfig::default(),
            ),
            handler,
        )
        .await
        .expect("http3 server");
        (server, cert_der)
    }

    /// #3500, #2927: the same requests get the same answers from both servers: with no token, with
    /// one for another producer or service, or without the scope of the resource, with a good
    /// one, to a callback, and with a content coding.
    #[tokio::test]
    async fn both_servers_make_the_same_checks_3500() {
        use crate::test_support::oauth2::{es256_access_token, jwks_for};
        let whose = |request: SbiRequest| async move {
            let subject = request.oauth2_subject.unwrap_or_default();
            let scope = request.oauth2_scope.unwrap_or_default();
            SbiResponse::ok().with_body(format!("{subject}|{scope}"), "text/plain")
        };
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).expect("a key");
        let mut checks = SbiServerConfig::default()
            .with_expected_audience("UDM")
            .with_oauth2_resource_scopes(|_, uri| uri.contains("/am-data").then_some("nudm-sdm:am"))
            .with_oauth2_callback_exemption(crate::callback_auth::OAuth2CallbackExemption::new(
                "POST",
                "/nx-callback/v1/dereg-notify/{token}",
                |callback| callback.token == "0123456789abcdef0123456789abcdef",
            ));
        checks.require_oauth2 = true;
        checks.oauth2_jwks = Some(jwks_for(&sk, "k"));

        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let mut config = checks.clone();
        config.addr = addr;
        let h2_server = crate::server::SbiServer::on_listener(config, listener);
        h2_server.start(whose).await.expect("HTTP/2 server");
        let h2 = SbiClient::with_host_port("127.0.0.1", addr.port());
        let (cert_der, key_der) = self_signed();
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let config = Http3ServerConfig::new(any, cert_der.clone(), key_der, checks);
        let h3_server = Http3LoopbackServer::start(config, whose)
            .await
            .expect("HTTP/3 server");
        let h3 = Http3Client::connect(h3_server.local_addr(), &cert_der)
            .await
            .expect("connect");

        let token =
            |aud: &str, scope: &str| format!("Bearer {}", es256_access_token(&sk, "k", aud, scope));
        let good = token("UDM", "nudm-sdm");
        let read = "/nudm-sdm/v1/x";
        let callback = |last: char| {
            format!("/nx-callback/v1/dereg-notify/0123456789abcdef0123456789abcde{last}")
        };
        for (path, token, coding, status) in [
            (read.to_string(), None, None, 401),
            (
                read.to_string(),
                Some("Bearer a.b.c".to_string()),
                None,
                401,
            ),
            (read.to_string(), Some(token("AMF", "nudm-sdm")), None, 403),
            (read.to_string(), Some(token("UDM", "nudm-uecm")), None, 403),
            (format!("{read}/am-data"), Some(good.clone()), None, 403),
            (
                format!("{read}/am-data"),
                Some(token("UDM", "nudm-sdm nudm-sdm:am")),
                None,
                200,
            ),
            (read.to_string(), Some(good.clone()), None, 200),
            (read.to_string(), Some(good.clone()), Some("identity"), 200),
            (read.to_string(), Some(good.clone()), Some("gzip"), 415),
            (callback('f'), None, None, 200),
            (callback('0'), None, None, 401),
        ] {
            let mut headers = vec![("content-type", "application/json")];
            headers.extend(token.as_deref().map(|token| ("authorization", token)));
            headers.extend(coding.map(|coding| ("content-encoding", coding)));
            let mut request = SbiRequest::post(&path).with_body("{}", "application/json");
            for (name, value) in &headers {
                request = request.with_header(*name, *value);
            }
            let of_h2 = h2.send_request(request).await.expect("HTTP/2 answer");
            let (h3_status, h3_headers, h3_body) = h3
                .request_raw(http::Method::POST, &path, &headers, Some(Bytes::from("{}")))
                .await
                .expect("HTTP/3 answer");
            assert_eq!(
                (of_h2.status, h3_status),
                (status, status),
                "{path} {token:?}"
            );
            for name in ["www-authenticate", "accept-encoding", "content-type"] {
                assert_eq!(
                    of_h2.http.get_header(name),
                    h3_headers.get(name),
                    "{path} {name}"
                );
            }
            let body = String::from_utf8_lossy(&h3_body).to_string();
            assert_eq!(of_h2.http.content.unwrap_or_default(), body, "{path}");
            let is_a_callback = path.contains("callback");
            if status == 200 && !is_a_callback {
                assert!(body.starts_with("consumer|nudm-sdm"), "{body}");
            }
            if status == 415 {
                assert_eq!(
                    h3_headers.get("accept-encoding").map(String::as_str),
                    Some("identity")
                );
            }
        }
        h3.close().await;
        h3_server.stop().await;
        h2_server.stop().await.expect("stop");
    }

    /// #3500: it asks for no client certificate, so it does not start where one is needed.
    #[tokio::test]
    async fn it_does_not_start_where_a_client_certificate_is_checked_3500() {
        let (cert_der, key_der) = self_signed();
        let mut checks = SbiServerConfig::default();
        checks.verify_client = true;
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let config = Http3ServerConfig::new(any, cert_der, key_der, checks);
        let started = Http3LoopbackServer::start(config, counting_handler).await;
        assert!(matches!(started, Err(SbiError::TlsError(_))));
    }

    static SEEN_1939: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counting_handler(
        _request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        SEEN_1939.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { SbiResponse::ok() })
    }

    static SEEN_2385: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Notes the request, then never answers.
    fn stalling_handler(
        _request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        SEEN_2385.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            SbiResponse::ok()
        })
    }

    /// #2385: a request that reached the server and was then cut off is
    /// `SentButFailed`, not the `ConnectionError` a resend path takes as "never
    /// sent", so neither the #664 failover nor amfd's SM context fallback resends it.
    #[tokio::test]
    async fn an_h3_failure_after_send_is_not_undelivered_2385() {
        use std::sync::atomic::Ordering::SeqCst;
        use std::time::Duration;
        let (server, cert_der) = start_http3(stalling_handler).await;
        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("connect");
        let before = SEEN_2385.load(SeqCst);
        let pending = tokio::spawn(async move { client.get_raw("/nbench/v1/stall").await });
        tokio::time::timeout(Duration::from_secs(10), async {
            while SEEN_2385.load(SeqCst) == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the request reached the server");
        server.stop().await;
        let err = tokio::time::timeout(Duration::from_secs(10), pending)
            .await
            .expect("the request ends once the server is gone")
            .expect("join")
            .expect_err("cut off before an answer");
        assert!(matches!(err, SbiError::SentButFailed(_)), "{err:?}");
        assert!(!err.is_undelivered());
    }

    /// #2385: a connection that cannot be set up is still undelivered.
    #[tokio::test]
    async fn an_h3_connect_failure_is_undelivered_2385() {
        let (cert_der, _) = self_signed();
        let unreachable = SocketAddr::from(([127, 0, 0, 1], 0));
        let Err(err) = Http3Client::connect(unreachable, &cert_der).await else {
            panic!("port 0 cannot be dialled");
        };
        assert!(matches!(err, SbiError::ConnectionError(_)), "{err:?}");
        assert!(err.is_undelivered());
    }

    static PEER_2321: std::sync::Mutex<Vec<Option<SocketAddr>>> = std::sync::Mutex::new(Vec::new());

    fn peer_recording_handler(
        request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        PEER_2321.lock().unwrap().push(request.peer_addr);
        Box::pin(async move { SbiResponse::ok() })
    }

    /// #2321: an HTTP/3 handler sees the QUIC peer's address.
    #[tokio::test]
    async fn an_h3_handler_sees_the_clients_address_2321() {
        let (server, cert_der) = start_http3(peer_recording_handler).await;
        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("connect");
        let local = client.endpoint.local_addr().expect("client address");
        let (status, _, _) = client.get_raw("/nbench/v1/peer").await.expect("answered");
        // #2576: a path the client refuses is not quoted in its error.
        let err = client.get_raw("/cb/SECRET x").await.expect_err("refused");
        assert!(matches!(err, SbiError::InvalidUri(_)), "{err:?}");
        assert!(!format!("{err} {err:?}").contains("SECRET"), "{err}");
        assert_eq!(status, 200);
        assert_eq!(*PEER_2321.lock().unwrap(), [Some(local)]);
        client.close().await;
        server.stop().await;
    }

    static SERVICES: std::sync::Mutex<Vec<Option<String>>> = std::sync::Mutex::new(Vec::new());

    fn service_recording_handler(
        request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        SERVICES.lock().unwrap().push(request.header.service_name);
        Box::pin(async move { SbiResponse::ok() })
    }

    /// An HTTP/3 handler sees the service that the routers read, like an HTTP/2 one.
    #[tokio::test]
    async fn http3_names_the_service_of_the_first_segment() {
        let (server, cert_der) = start_http3(service_recording_handler).await;
        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("connect");
        for path in ["/nbench/v1/a", "/nbench/a/b/v1"] {
            let (status, _, _) = client.get_raw(path).await.expect("answered");
            assert_eq!(status, 200, "{path}");
        }
        let nbench = Some("nbench".to_string());
        assert_eq!(*SERVICES.lock().unwrap(), [nbench.clone(), nbench]);
        client.close().await;
        server.stop().await;
    }

    /// #1939 item 2: the HTTP/3 transport refuses the malformed paths the HTTP/2
    /// server refuses (#1934), 400 before the handler runs, and serves a
    /// well-formed one.
    #[tokio::test]
    async fn http3_refuses_a_malformed_path_before_the_handler_1939() {
        let (server, cert_der) = start_http3(counting_handler).await;
        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("connect");
        let before = SEEN_1939.load(std::sync::atomic::Ordering::SeqCst);
        for bad in [
            "/nbench/v1//fixed",
            "/nbench/v1/fixed/",
            "/nbench/v1/../fixed",
        ] {
            let (status, _, _) = client.get_raw(bad).await.expect("answered");
            assert_eq!(status, 400, "{bad}");
        }
        assert_eq!(SEEN_1939.load(std::sync::atomic::Ordering::SeqCst), before);
        let (status, _, _) = client.get_raw("/nbench/v1/fixed").await.expect("answered");
        assert_eq!(status, 200);
        client.close().await;
        server.stop().await;
    }

    /// Counts only the #2490 test's requests (the tests run in parallel).
    static SEEN_2490: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counting_handler_2490(
        _request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        SEEN_2490.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { SbiResponse::ok() })
    }

    /// #2490: a malformed HTTP/3 path gets the HTTP/2 server's answer. That is
    /// 400, `application/problem+json`, cause `INVALID_MSG_FORMAT` (TS 29.500
    /// Table 5.2.7.2-1), a detail naming the defect, and the same body byte for
    /// byte. Before, it was a bare 400 with no body. The handler never runs.
    #[tokio::test]
    async fn http3_malformed_path_is_the_http2_problem_details_2490() {
        let (server, cert_der) = start_http3(counting_handler_2490).await;
        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("connect");
        let before = SEEN_2490.load(std::sync::atomic::Ordering::SeqCst);
        for (bad, defect) in [
            ("/nbench/v1//fixed", "an empty segment"),
            ("/nbench/v1/fixed/", "an empty segment"),
            ("/nbench/v1/../fixed", "a dot segment"),
            ("/nbench/v1/%2E%2E/fixed", "a dot segment"),
        ] {
            let (status, headers, body) = client.get_raw(bad).await.expect("answered");
            assert_eq!(status, 400, "{bad}");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/problem+json"),
                "{bad}"
            );
            let problem: serde_json::Value = serde_json::from_slice(&body).expect("ProblemDetails");
            assert_eq!(problem["cause"], "INVALID_MSG_FORMAT", "{bad}: {problem}");
            assert_eq!(problem["status"], 400, "{bad}: {problem}");
            assert_eq!(problem["title"], "Bad Request", "{bad}: {problem}");
            assert_eq!(
                problem["detail"],
                format!("the request path has {defect}"),
                "{bad}: {problem}"
            );
            assert_eq!(
                Some(String::from_utf8_lossy(&body).to_string()),
                crate::server::malformed_path_response(defect).http.content,
                "{bad}: the HTTP/2 server's body"
            );
        }
        assert_eq!(
            SEEN_2490.load(std::sync::atomic::Ordering::SeqCst),
            before,
            "the handler must not run"
        );
        client.close().await;
        server.stop().await;
    }

    static SEEN_2483: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counting_post_handler_2483(
        _request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        SEEN_2483.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { SbiResponse::ok() })
    }

    /// Counts only the 413 test's requests: the tests run in parallel, so a
    /// counter shared with the cap test would move under it.
    static SEEN_2483_413: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counting_post_handler_2483_413(
        _request: SbiRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>> {
        SEEN_2483_413.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { SbiResponse::ok() })
    }

    /// An HTTP/3 server on `max_body` bytes (`None`: that of [`SbiServerConfig::default`]) serving `handler`.
    async fn start_http3_capped(
        max_body: Option<usize>,
        handler: fn(
            SbiRequest,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = SbiResponse> + Send>>,
    ) -> (Http3LoopbackServer, Http3Client) {
        let (cert_der, key_der) = self_signed();
        let mut checks = SbiServerConfig::default();
        if let Some(bytes) = max_body {
            checks = checks.with_max_request_body_size(bytes);
        }
        let config = Http3ServerConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            cert_der.clone(),
            key_der,
            checks,
        );
        let server = Http3LoopbackServer::start(config, handler)
            .await
            .expect("http3 server");
        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("connect");
        (server, client)
    }

    /// #2483: an HTTP/3 body over the cap gets the HTTP/2 server's answer: 413,
    /// `application/problem+json`, cause `MAX_JSON_SIZE_EXCEEDED`, title "Content
    /// Too Large", the same body byte for byte. It was a bare 413 with no body. The
    /// handler never runs.
    #[tokio::test]
    async fn http3_413_is_the_http2_problem_details_2483() {
        let (server, client) = start_http3_capped(Some(64), counting_post_handler_2483_413).await;
        let before = SEEN_2483_413.load(std::sync::atomic::Ordering::SeqCst);
        let json = serde_json::json!({ "pad": "x".repeat(1_000) }).to_string();
        let (status, headers, body) = client
            .post_raw("/nbench/v1/fixed", "application/json", Bytes::from(json))
            .await
            .expect("answered");
        assert_eq!(status, 413);
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/problem+json")
        );
        let problem: serde_json::Value = serde_json::from_slice(&body).expect("ProblemDetails");
        assert_eq!(problem["cause"], "MAX_JSON_SIZE_EXCEEDED", "{problem}");
        assert_eq!(problem["status"], 413, "{problem}");
        assert_eq!(problem["title"], "Content Too Large", "{problem}");
        assert_eq!(
            Some(String::from_utf8_lossy(&body).to_string()),
            crate::server::body_too_large_response(64).http.content,
            "the HTTP/2 server's body"
        );
        assert_eq!(
            SEEN_2483_413.load(std::sync::atomic::Ordering::SeqCst),
            before,
            "the handler must not run"
        );
        client.close().await;
        server.stop().await;
    }

    /// POST `len` bytes over HTTP/3 and return the status.
    async fn post_len_2483(client: &Http3Client, len: usize) -> u16 {
        client
            .post_raw(
                "/nbench/v1/fixed",
                "text/plain",
                Bytes::from("x".repeat(len)),
            )
            .await
            .expect("answered")
            .0
    }

    /// #2483: the HTTP/3 server enforces the cap it is configured with, not the
    /// 1 MiB default: at 64 bytes a 64-byte body is served and a 65-byte one is
    /// refused, while the default config serves both.
    #[tokio::test]
    async fn http3_enforces_the_configured_body_cap_2483() {
        let (server, client) = start_http3_capped(Some(64), counting_post_handler_2483).await;
        assert_eq!(post_len_2483(&client, 64).await, 200, "at the cap");
        assert_eq!(
            post_len_2483(&client, 65).await,
            413,
            "one byte over the cap"
        );
        client.close().await;
        server.stop().await;

        let (server, client) = start_http3_capped(None, counting_post_handler_2483).await;
        assert_eq!(
            post_len_2483(&client, 65).await,
            200,
            "the default cap is 1 MiB"
        );
        assert_eq!(post_len_2483(&client, 10_000).await, 200);
        client.close().await;
        server.stop().await;
    }

    /// A JSON body is served up to 64 levels, and refused as over HTTP/2.
    #[tokio::test]
    async fn http3_refuses_a_deeply_nested_body() {
        let (server, client) = start_http3_capped(None, counting_post_handler_2483).await;
        for (levels, status) in [(64, 200), (65, 400)] {
            let nested = "[".repeat(levels) + &"]".repeat(levels);
            let answer = client
                .post_raw("/nbench/v1/fixed", "application/json", Bytes::from(nested))
                .await
                .expect("answered");
            assert_eq!(answer.0, status);
            if status == 400 {
                assert_eq!(
                    Some(String::from_utf8_lossy(&answer.2).to_string()),
                    crate::server::body_too_deep_response().http.content
                );
            }
        }
        client.close().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn http3_get_roundtrip() {
        let (server, cert_der) = start_http3(fixed_json_handler).await;

        let client = Http3Client::connect(server.local_addr(), &cert_der)
            .await
            .expect("http3 client");
        let response = client.get(REQ_PATH).await.expect("h3 GET");

        assert_eq!(response.status, 200);
        assert_eq!(
            response.http.get_header("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(response.http.content.as_deref(), Some(BODY));

        client.close().await;
        server.stop().await;
    }

    /// Acceptance criterion for issue #15: the same request against the same
    /// handler returns a body byte-identical to the HTTP/2 path.
    #[tokio::test]
    async fn http3_body_is_byte_identical_to_http2() {
        // HTTP/2 (h2c) side. This used to probe-bind-drop for a port and RETRY
        // FIVE TIMES, because the port was unbound between the probe and the
        // server's own bind and a parallel test could take it. #313 removed the
        // window rather than the symptom: the reservation stays bound and the
        // server serves it, so a single attempt is now correct and a failure
        // here means a real failure.
        let (h2_server, h2_addr) =
            crate::test_support::sbi_server_on_free_port(fixed_json_handler).await;
        let h2_client = SbiClient::with_host_port("127.0.0.1", h2_addr.port());
        let h2_response = h2_client.get(REQ_PATH).await.expect("h2 GET");
        assert_eq!(h2_response.status, 200);
        let h2_body = h2_response.http.content.expect("h2 body");

        // HTTP/3 side — same handler, same path.
        let (h3_server, cert_der) = start_http3(fixed_json_handler).await;
        let h3_client = Http3Client::connect(h3_server.local_addr(), &cert_der)
            .await
            .expect("http3 client");
        let (h3_status, h3_headers, h3_body) = h3_client.get_raw(REQ_PATH).await.expect("h3 GET");

        assert_eq!(h3_status, h2_response.status);
        assert_eq!(h3_body.as_ref(), h2_body.as_bytes(), "body bytes differ");
        assert_eq!(
            h3_headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            h3_headers.get("x-transport-parity").map(String::as_str),
            Some("1")
        );

        h3_client.close().await;
        h3_server.stop().await;
        h2_server.stop().await.expect("h2 stop");
    }
}
