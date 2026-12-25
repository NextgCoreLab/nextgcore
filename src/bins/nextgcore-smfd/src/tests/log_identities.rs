//! #3323: no SUPI, GPSI or PEI in a log line at info or above.

use super::*;
use std::path::{Path, PathBuf};

const DIGITS: &str = "001010000033230";

/// The lines at info and above of the records that have the subscriber's digits.
fn shown(watch: &nextgcore_core::test_log::Watch) -> Vec<String> {
    let mut records = watch.records();
    records.retain(|r| !r.starts_with("DEBUG ") && !r.starts_with("TRACE "));
    records
}

/// A session is set up, notified of, and released, with the UDM and the PCF, and the UDM is
/// lost before the second release. What the log has at info and above names the UE, and
/// not by its SUPI.
#[tokio::test]
async fn the_life_of_a_session_does_not_put_the_supi_in_the_log_3323() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    assert!(nextgcore_core::test_log::init());
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let upf = pfcp_path::stand_in::associated_upf().await;
    let (udm_srv, _seen) = spawn_recording_udm(sm_data_with("100 Mbps", "500 Mbps", 7)).await;
    udm::set_for_test(true);
    smf_context_init(64, 256, 512);
    let (pcf, _) =
        spawn_recording_pcf_with(Ok(serde_json::json!({ "smPolicyId": "pol-3323" }))).await;

    let supi = format!("imsi-{DIGITS}");
    let digits = nextgcore_core::test_log::watch(DIGITS);
    let name = nextgcore_core::test_log::watch(context::log_ue(&supi));
    let create = |psi: u8| {
        create_request(
            &supi,
            psi,
            &n1(
                psi,
                1,
                gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST,
                &[0x91, 0x00],
            ),
        )
    };
    let mut references = Vec::new();
    for psi in [8, 9] {
        let resp = handle_sm_context_create(&create(psi)).await;
        assert_eq!(resp.status, 201);
        let root: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        references.push(root["smContextRef"].as_str().unwrap().to_string());
    }
    let released = handle_sm_context_release(&references[0], None).await;
    assert_eq!(released.status, 204);
    udm_srv.stop().await.expect("stop");
    let released = handle_sm_context_release(&references[1], None).await;
    assert_eq!(released.status, 204);

    udm::set_for_test(false);
    std::env::remove_var("UDM_SBI_ADDR");
    std::env::remove_var("UDM_SBI_PORT");
    std::env::remove_var("PCF_URI");
    pcf.stop().await.expect("stop");
    drop(upf);

    let named = shown(&name);
    for part in [
        "SM Context Create",
        "registered as serving SMF",
        "subscribed to SM data changes",
        "removed",
        "failed",
    ] {
        assert!(named.iter().any(|r| r.contains(part)), "{part}: {named:#?}");
    }
    assert_eq!(shown(&digits), Vec::<String>::new());
    // At debug level one line says which SUPI a name is.
    let both = digits
        .records()
        .into_iter()
        .filter(|r| r.starts_with("DEBUG ") && r.contains(&context::log_ue(&supi)));
    assert!(both.count() >= 1);
}

/// A name is the same for both spellings of a SUPI, differs from UE to UE, and has no part
/// of what it stands for.
#[test]
fn a_ue_has_one_name_in_the_log_3323() {
    let name = context::log_ue(&format!("imsi-{DIGITS}"));
    assert_eq!(name, context::log_ue(DIGITS));
    assert_ne!(name, context::log_ue("imsi-001010000033231"));
    assert_eq!(name.len(), "ue-00000000".len());
    assert!(name.starts_with("ue-"));
}

/// Every source file of the SMF that is not a test, without its test modules.
fn sources(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            let end = text
                .match_indices("\n#[cfg(test)]\n")
                .find_map(|(at, mark)| {
                    let mut item = text[at + mark.len()..].lines();
                    let item = item.find(|l| !l.starts_with("#[") && !l.starts_with("//"))?;
                    (item.contains("mod ") && item.ends_with('{')).then_some(at)
                });
            let text = text[..end.unwrap_or(text.len())].to_string();
            out.push((path, text));
        }
    }
}

/// The arguments of the macro call that begins with `text`: up to its closing parenthesis,
/// as the code without its string literals, and the literals.
fn split_call(text: &str) -> (String, String) {
    let (mut code, mut literals) = (String::new(), String::new());
    let (mut depth, mut quoted, mut escaped) = (1, false, false);
    for ch in text.chars() {
        if quoted {
            literals.push(ch);
            quoted = escaped || ch != '"';
            escaped = !escaped && ch == '\\';
            continue;
        }
        match ch {
            '"' => quoted = true,
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            break;
        }
        code.push(ch);
    }
    (code, literals)
}

/// What of a log call may put an identity in the log: a variable of that name that does not
/// go through the helper, and a callback URI of a consumer, which can have a SUPI.
fn leaks(call: &str) -> Vec<String> {
    const IDENTITIES: [&str; 6] = ["supi", "gpsi", "pei", "imsi", "imsi_bcd", "msisdn"];
    const URIS: [&str; 4] = ["amf_uri", "status_uri", "notif_uri", "notify_uri"];
    let (code, literals) = split_call(call);
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    // `name = helper(..)` covers `{name}` in the text.
    let covered = |name: &str| {
        code.split(',').any(|arg| {
            arg.trim()
                .strip_prefix(name)
                .is_some_and(|rest| rest.trim_start().starts_with('=') && is_safe(rest))
        })
    };
    for placeholder in literals.split('{').skip(1) {
        let name = placeholder
            .split(|c| !is_word(c))
            .next()
            .unwrap_or_default();
        if (IDENTITIES.contains(&name) || URIS.contains(&name)) && !covered(name) {
            found.push(format!("{{{name}}}"));
        }
    }
    for arg in code.split(',').filter(|arg| !is_safe(arg)) {
        let mut words = arg.split(|c| !is_word(c));
        if let Some(name) = words.find(|w| IDENTITIES.contains(w) || URIS.contains(w)) {
            found.push(name.to_string());
        }
    }
    found
}

fn is_safe(arg: &str) -> bool {
    ["log_ue(", "log_redact::redact_callback_uri("]
        .iter()
        .any(|helper| arg.contains(helper))
}

/// The other lines of the SMF, most of which no test makes it write.
#[test]
fn no_log_call_at_info_or_above_has_an_identity_3323() {
    for bad in [
        r#""[{supi}] x")"#,
        r#""[{supi:?}] x: {e}", supi = binding.supi)"#,
        r#""[{}] (x)", binding.supi)"#,
        r#""UE {}", smf_ue.imsi_bcd, x(y))"#,
        r#""to {status_uri}: \"{e}\"")"#,
        r#""{a}, {gpsi}", a = log_ue(&supi))"#,
    ] {
        assert!(!leaks(bad).is_empty(), "{bad}");
    }
    for good in [
        r#""no supi, PSI {psi}")"#,
        r#""[{supi}] x", supi = crate::context::log_ue(&supi))"#,
        r#""[{}] x {e}", crate::context::log_ue(&binding.supi), y) + supi"#,
    ] {
        assert_eq!(leaks(good), Vec::<String>::new(), "{good}");
    }

    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let (mut calls, mut found) = (0, Vec::new());
    for (path, text) in &files {
        for level in ["info!(", "warn!(", "error!("] {
            for (at, _) in text.match_indices(level) {
                calls += 1;
                for leak in leaks(&text[at + level.len()..]) {
                    let line = text[..at].lines().count();
                    found.push(format!("{}:{line}: {leak}", path.display()));
                }
            }
        }
    }
    assert!(
        calls > 500,
        "{calls} log calls found: is this the source tree?"
    );
    assert_eq!(
        found,
        Vec::<String>::new(),
        "name the UE with context::log_ue"
    );
}
