//! The Prometheus exposition of the SMSF: the families that every NF has.

use nextgcore_metrics::nf::{render_common, NfIdentity};

pub fn render_prometheus() -> String {
    render_common(&NfIdentity {
        nf: "smsf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    })
}
