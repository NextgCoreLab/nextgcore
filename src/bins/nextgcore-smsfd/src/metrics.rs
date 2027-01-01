//! The Prometheus exposition of the SMSF: the families that every NF has, then its own.

use nextgcore_metrics::nf::{render_common, write_metric, CounterFamily, NfIdentity};

/// Activate requests that passed their checks.
pub static ACTIVATIONS: CounterFamily = CounterFamily::new(
    "smsf_activations_total",
    "Activations of SMS for a UE, by result: created, updated (the UE had a context), refused \
     (by the subscription), timed_out (the AMF had ended it already), failed (no usable answer \
     of the UDM)",
    &["result"],
);

pub fn render_prometheus(ue_contexts: usize) -> String {
    let mut out = render_common(&NfIdentity {
        nf: "smsf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    });
    ACTIVATIONS.render(&mut out);
    write_metric(
        &mut out,
        "smsf_ue_contexts",
        "gauge",
        "UEs with SMS activated at this SMSF",
        ue_contexts as f64,
    );
    out
}
