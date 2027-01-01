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

/// Messages of UEs.
pub static MESSAGES: CounterFamily = CounterFamily::new(
    "smsf_messages_total",
    "Messages that UEs sent, by result: stored, repeated (it was stored before), refused",
    &["result"],
);

/// Messages to UEs, status reports among them.
pub static DELIVERIES: CounterFamily = CounterFamily::new(
    "smsf_deliveries_total",
    "Messages to UEs, by result: delivered, refused (by the UE), too_old, given_up (one attempt \
     was wanted), failed (an attempt, the message waits for the next one)",
    &["result"],
);

pub fn render_prometheus(ue_contexts: usize, waiting: usize) -> String {
    let mut out = render_common(&NfIdentity {
        nf: "smsf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    });
    ACTIVATIONS.render(&mut out);
    MESSAGES.render(&mut out);
    DELIVERIES.render(&mut out);
    write_metric(
        &mut out,
        "smsf_messages_waiting",
        "gauge",
        "Messages that wait for their receiver",
        waiting as f64,
    );
    write_metric(
        &mut out,
        "smsf_ue_contexts",
        "gauge",
        "UEs with SMS activated at this SMSF",
        ue_contexts as f64,
    );
    out
}
