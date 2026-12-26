//! A consumer that reads the type of the notifications it gets (#3445).

use crate::message::{SbiRequest, SbiResponse};
use crate::server::SbiServer;
use tokio::sync::mpsc::UnboundedReceiver;

/// A consumer on loopback that takes every notification.
pub struct CallbackSink {
    callback_uri: String,
    types: UnboundedReceiver<String>,
    _server: SbiServer,
}

impl CallbackSink {
    /// Start one, under the `dev` profile as it has no TLS.
    pub async fn start() -> Self {
        crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
        let (tx, types) = tokio::sync::mpsc::unbounded_channel();
        let handler = move |request: SbiRequest| {
            let _ = tx.send(request.http.callback().cloned().unwrap_or_default());
            async { SbiResponse::with_status(204) }
        };
        let (_server, addr) = super::sbi_server_on_free_port(handler).await;
        let callback_uri = format!("http://127.0.0.1:{}/cb", addr.port());
        Self {
            callback_uri,
            types,
            _server,
        }
    }

    /// The callback URI to give to the NF.
    pub fn uri(&self) -> String {
        self.callback_uri.clone()
    }

    /// The `3gpp-Sbi-Callback` of the next notification, empty when it has none.
    ///
    /// # Panics
    ///
    /// If none comes in five seconds.
    pub async fn next(&mut self) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(5), self.types.recv())
            .await
            .expect("a notification in time")
            .expect("the consumer runs")
    }
}

/// Fail in the handler of a stand-in consumer when `request` has another
/// `3gpp-Sbi-Callback` than `wanted`, or none.
///
/// # Panics
///
/// If it has. The sender then gets no answer.
pub fn assert_callback(request: &SbiRequest, wanted: Option<&str>) {
    let sent = request.http.callback().map(String::as_str);
    assert_eq!(
        sent, wanted,
        "3gpp-Sbi-Callback of the notification to {}",
        request.header.uri
    );
}
