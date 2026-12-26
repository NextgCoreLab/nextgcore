use super::*;

fn resolve(yaml: &str) -> Result<N2Security, String> {
    serde_yaml::from_str::<N2SecurityYaml>(yaml)
        .map_err(|e| e.to_string())
        .and_then(|yaml| yaml.resolve())
}

const FILES: &str = "certificate: /c.pem, private_key: /k.pem, ca: /ca.pem";

fn dtls(rest: &str) -> N2Dtls {
    let security = resolve(&format!("{{{FILES}, {rest}}}")).expect("resolves");
    security.dtls.expect("DTLS")
}

#[test]
fn the_settings_are_read() {
    assert_eq!(resolve("{}").unwrap(), N2Security::default());
    let external = resolve("{external_protection: true}").unwrap();
    assert!(external.external_protection && external.dtls.is_none());

    let allowed = dtls("mode: allowed");
    assert!(!allowed.required && allowed.gnbs.is_none());
    assert_eq!(allowed.certificate, PathBuf::from("/c.pem"));
    assert_eq!(allowed.private_key, PathBuf::from("/k.pem"));
    assert_eq!(allowed.ca, PathBuf::from("/ca.pem"));

    let required = dtls("mode: required, gnbs: [{name: gnb-1.example, gnb_id: 4294967295}]");
    assert!(required.required);
    let gnbs = vec![("gnb-1.example".to_string(), u32::MAX)];
    assert_eq!(required.gnbs, Some(gnbs));
}

#[test]
fn nonsense_is_refused() {
    for (yaml, why) in [
        ("{external_protecton: true}".to_string(), "unknown field"),
        ("{mode: on}".to_string(), "unknown variant"),
        (
            "{mode: required, private_key: /k, ca: /a}".to_string(),
            "`certificate`",
        ),
        (
            "{mode: allowed, certificate: /c, ca: /a}".to_string(),
            "`private_key`",
        ),
        (
            "{mode: allowed, certificate: /c, private_key: /k}".to_string(),
            "`ca`",
        ),
        (format!("{{{FILES}, mode: required, gnbs: []}}"), "gnbs"),
        ("{gnbs: [{name: '', gnb_id: 1}]}".to_string(), "DNS name"),
        (
            "{gnbs: [{name: '*.example', gnb_id: 1}]}".to_string(),
            "DNS name",
        ),
        (
            "{gnbs: [{name: a.example, gnb_id: 4294967296}]}".to_string(),
            "gnbs",
        ),
        ("{gnbs: [{name: a.example}]}".to_string(), "gnb_id"),
    ] {
        let err = resolve(&yaml).expect_err(&yaml);
        assert!(err.contains(why), "{yaml}: {err}");
    }
}

/// The names of what the start warns about.
fn warned(security: &N2Security, addr: &str) -> Vec<&'static str> {
    let kinds = [
        ("not protected", "plain"),
        ("they do nothing", "unused"),
        ("does not protect N2", "allowed"),
        ("gnbs is not set", "any gNB"),
        ("private key", "key"),
    ];
    let warnings = security.warnings(&addr.parse().unwrap());
    warnings
        .iter()
        .map(|text| {
            let kind = kinds.iter().find(|(part, _)| text.contains(part));
            kind.unwrap_or_else(|| panic!("{text}")).1
        })
        .collect()
}

#[test]
fn an_n2_that_nothing_protects_is_warned_about() {
    let (plain, external) = (
        N2Security::default(),
        resolve("{external_protection: true}").unwrap(),
    );
    for reachable in [
        "0.0.0.0:38412",
        "10.0.0.5:38412",
        "[::]:38412",
        "[fd00::5]:38412",
    ] {
        assert_eq!(warned(&plain, reachable), ["plain"], "{reachable}");
        assert!(warned(&external, reachable).is_empty());
        let text = plain.warnings(&reachable.parse().unwrap()).remove(0);
        assert!(text.contains(reachable), "{text}");
    }
    for local in ["127.0.0.1:38412", "[::1]:38412", "[::ffff:127.0.0.1]:38412"] {
        assert!(warned(&plain, local).is_empty(), "{local}");
    }
}

#[test]
fn a_dtls_that_protects_less_than_it_seems_is_warned_about() {
    let any = "0.0.0.0:38412";
    let of = |rest: &str| warned(&resolve(&format!("{{{rest}}}")).unwrap(), any);
    let gnbs = "gnbs: [{name: a.example, gnb_id: 1}]";
    assert!(of(&format!("{FILES}, mode: required, {gnbs}")).is_empty());
    assert_eq!(of(&format!("{FILES}, mode: required")), ["any gNB"]);
    assert_eq!(of(&format!("{FILES}, mode: allowed, {gnbs}")), ["allowed"]);
    assert_eq!(of("external_protection: true, ca: /ca"), ["unused"]);
    assert_eq!(of(gnbs), ["unused", "plain"]);
}

#[test]
fn a_certificate_is_for_its_gnbs_only() {
    let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let one = names(&["other.example", "GNB-1.example"]);
    let list = "gnbs: [{name: gnb-1.example, gnb_id: 1}, {name: gnb-1.example, gnb_id: 11}, \
                {name: gnb-2.example, gnb_id: 2}]";
    for mode in ["allowed", "required"] {
        let listed = dtls(&format!("mode: {mode}, {list}"));
        let ok = |names: &[String], id| listed.check_gnb(Some(names), id).is_ok();
        assert!(ok(&one, Some(1)) && ok(&one, Some(11)));
        assert!(!ok(&one, Some(2)), "the gNB of another certificate");
        assert!(!ok(&one, Some(3)), "a gNB that is not listed");
        assert!(!ok(&one, None), "an ng-eNB");
        assert!(!ok(&names(&["gnb-3.example"]), Some(1)));
        assert!(!ok(&[], Some(1)), "a certificate without a name");

        let any = dtls(&format!("mode: {mode}"));
        assert!(any.check_gnb(Some(&[]), Some(3)).is_ok());
        assert!(any.check_gnb(Some(&one), None).is_ok());
    }

    // Without DTLS: only where it is allowed, and not as a gNB with a certificate.
    let allowed = dtls(&format!("mode: allowed, {list}"));
    assert!(allowed.check_gnb(None, Some(3)).is_ok());
    assert!(allowed.check_gnb(None, None).is_ok());
    assert!(allowed.check_gnb(None, Some(1)).is_err());
    assert!(dtls("mode: allowed").check_gnb(None, Some(1)).is_ok());
    assert!(dtls("mode: required").check_gnb(None, Some(1)).is_err());
}

/// The CA of a test and the files of an AMF that it knows, in a folder of their own.
pub(crate) struct Files {
    dir: PathBuf,
    ca: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca_pem: String,
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Files {
    pub(crate) fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("amfd-n2-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_pem = params.self_signed(&key).unwrap().pem();
        let files = Self {
            dir,
            ca: rcgen::Issuer::new(params, key),
            ca_pem,
        };
        let (certificate, key) = files.issue("amf.example");
        files.write("c.pem", &certificate);
        files.write("k.pem", &key);
        files.write("ca.pem", &files.ca_pem);
        files
    }

    /// A certificate for `name` and its key.
    pub(crate) fn issue(&self, name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let certificate = params.signed_by(&key, &self.ca).unwrap();
        (certificate.pem(), key.serialize_pem())
    }

    #[cfg(feature = "kernel-sctp")]
    pub(crate) fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    pub(crate) fn dtls(&self, rest: &str) -> N2Dtls {
        N2Dtls {
            certificate: self.dir.join("c.pem"),
            private_key: self.dir.join("k.pem"),
            ca: self.dir.join("ca.pem"),
            ..dtls(rest)
        }
    }
}

/// Each error names the setting, and none has a part of the key.
#[test]
fn files_that_cannot_be_used_are_refused() {
    let files = Files::new("files");
    let dtls = files.dtls("mode: required");
    dtls.server_config().expect("usable");

    let (_, other_key) = files.issue("amf.example");
    let own_key = std::fs::read_to_string(files.dir.join("k.pem")).unwrap();
    files.write("k.pem", &other_key);
    let error = |dtls: &N2Dtls| format!("{:#}", dtls.server_config().err().expect("refused"));
    assert!(error(&dtls).contains("does not belong"), "{}", error(&dtls));

    let broken = own_key.replacen("BEGIN PRIVATE", "BEGIN PUBLIC", 1);
    files.write("k.pem", &broken);
    let text = error(&dtls);
    assert!(text.contains("amf.ngap.security: private key"), "{text}");
    let secret = own_key.lines().nth(1).unwrap();
    assert!(!text.contains(&secret[..8]), "{text}");

    files.write("k.pem", &own_key);
    dtls.server_config().expect("usable again");
    for (file, setting) in [
        ("c.pem", "certificate"),
        ("k.pem", "private_key"),
        ("ca.pem", "ca"),
    ] {
        let path = files.dir.join(file);
        let before = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let text = error(&dtls);
        let expected = format!("amf.ngap.security.{setting}: {}", path.display());
        assert!(text.contains(&expected), "{text}");
        std::fs::write(&path, before).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_key_that_every_user_can_read_is_warned_about() {
    use std::os::unix::fs::PermissionsExt;
    let files = Files::new("mode");
    let gnbs = "gnbs: [{name: a.example, gnb_id: 1}]";
    let security = N2Security {
        dtls: Some(files.dtls(&format!("mode: required, {gnbs}"))),
        ..N2Security::default()
    };
    for (mode, expected) in [(0o600, vec![]), (0o640, vec![]), (0o644, vec!["key"])] {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(files.dir.join("k.pem"), mode).unwrap();
        assert_eq!(warned(&security, "10.0.0.5:38412"), expected);
    }
}
