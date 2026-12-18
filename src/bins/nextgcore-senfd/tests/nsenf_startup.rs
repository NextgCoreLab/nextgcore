//! nextgsim#469 C3b: the real senfd binary and its AF authorisation data
//! (TS 23.137 §5.1.2, `senf.af_authorization`).

mod common;
use common::{start, start_fails, READY};

/// With no authorisation data senfd still starts, and says that no AF is
/// authorised; with an entry it counts it.
#[test]
fn senfd_starts_and_reports_how_many_afs_are_authorised() {
    let none = start("senfd-authz-none", "senf: {}\n");
    let log = none.log();
    assert!(log.contains(READY), "{log}");
    assert!(log.contains("Nsenf: no AF is authorised"), "{log}");
    let one = start(
        "senfd-authz-one",
        "senf:\n  af_authorization:\n    - af_id: af-1\n      allowed_sensing_types: [OBJECT_TRACKING]\n      notification_hosts: [af.local]\n",
    );
    let log = one.log();
    assert!(log.contains("Nsenf: 1 AF(s) authorised"), "{log}");
}

/// A malformed entry fails start-up, naming the entry and the reason, before
/// any listener.
#[test]
fn a_malformed_af_authorization_fails_start_up() {
    let stderr = start_fails(
        "senfd-authz-bad",
        "senf:\n  af_authorization:\n    - af_id: af-1\n      allowed_sensing_types: [RADAR]\n      notification_hosts: [af.local]\n",
    );
    assert!(
        stderr.contains("senf.af_authorization[0]") && stderr.contains("'RADAR'"),
        "{stderr}"
    );
}
