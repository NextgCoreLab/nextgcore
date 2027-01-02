//! The `Location` of the 201 to a PUT of a whole NF (TS 29.501 §4.6.1.1.1.3, #4149).

use std::time::Duration;

use super::NfSpawn;
use crate::client::{SbiClient, SbiClientConfig};
use crate::message::SbiRequest;
use crate::security::SBI_PROFILE_ENV;

/// Start the NF `program` on 127.0.0.1 under `dev`, and create the resource `path` with a PUT
/// of `body`. `args` gives its arguments for a port and the host to advertise, `envs` its
/// environment.
///
/// # Panics
///
/// When the 201 does not name the resource by its whole URI at the advertised host.
pub async fn assert_put_location_is_a_uri(
    program: &str,
    args: impl Fn(u16, Option<&str>) -> Vec<String>,
    envs: &[(&str, String)],
    (path, body): (&str, &serde_json::Value),
) {
    for advertised in [None, Some("nf.example.org")] {
        let nf = NfSpawn::new(program, "put-location")
            .ready_when_accepting([127, 0, 0, 1].into())
            .within(Duration::from_secs(40))
            .spawn_async(|cmd, port, _| {
                cmd.args(args(port, advertised))
                    .env(SBI_PROFILE_ENV, "dev")
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                    .env_remove("NEXTGCORE_SBI_ADVERTISE")
                    .envs(envs.iter().map(|(name, value)| (name, value)));
                super::tls_option::any_metrics_port(cmd);
            })
            .await;
        let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", nf.port()));
        let request = SbiRequest::put(path).with_body(body.to_string(), "application/json");
        let answer = client.send_request(request).await.expect("an answer");
        assert_eq!(answer.status, 201, "{:?}", answer.http.content);
        let host = advertised.unwrap_or("127.0.0.1");
        let uri = format!("http://{host}:{}{path}", nf.port());
        assert_eq!(answer.http.get_header("Location"), Some(&uri));
    }
}
