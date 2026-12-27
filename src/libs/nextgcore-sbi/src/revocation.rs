//! Certificate revocation lists for the TLS connections of the SBI and of N32
//! (#2928, TS 33.310 §5.2.2.2, §6.1a and §10.5).
//!
//! The lists are files that something else fetches and renews: a listener looks
//! at them as at its certificate ([`crate::cert_reload`]), a client reads them
//! for each new connection. For N32 this NF can fetch lists too ([`crate::crl_fetch`]).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

use rustls::pki_types::CertificateRevocationListDer;

use crate::crl_fetch::CrlFetcher;
use crate::error::{SbiError, SbiResult};

/// The CRL file, or a directory of them, for the peers on the SBI.
pub const TLS_CRL_ENV: &str = "NEXTGCORE_SBI_TLS_CRL";
/// `strict` (the default) or `lenient`, see [`Revocation::lenient`].
pub const TLS_CRL_POLICY_ENV: &str = "NEXTGCORE_SBI_TLS_CRL_POLICY";

/// Whether and how the certificate of a TLS peer is checked for revocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revocation {
    /// A file with CRLs, PEM (one or more) or DER (one), or a directory of such
    /// files; names that start with a dot are left out. `None`: no check.
    pub path: Option<String>,
    /// What happens when the check cannot be made. By default the connection is
    /// refused when a list cannot be read, is past its `nextUpdate`, or when no
    /// list is from the CA of a certificate in the chain. `true` accepts the peer
    /// then. A certificate that a list names is refused in both cases.
    pub lenient: bool,
    /// Lists that are fetched from the distribution points of the certificates, besides
    /// those in `path` (#3456). Then there is a check also without `path`.
    pub fetcher: Option<CrlFetcher>,
}

impl Revocation {
    /// No check.
    pub fn off() -> Self {
        Self::default()
    }

    /// Whether no certificate is checked.
    pub fn is_off(&self) -> bool {
        self.path.is_none() && self.fetcher.is_none()
    }

    /// The setting for the SBI, from the environment.
    pub fn from_env() -> Self {
        static FROM_ENV: OnceLock<Revocation> = OnceLock::new();
        FROM_ENV
            .get_or_init(|| {
                let var = |name| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
                Self::from_values(var(TLS_CRL_ENV), var(TLS_CRL_POLICY_ENV).as_deref())
            })
            .clone()
    }

    fn from_values(path: Option<String>, policy: Option<&str>) -> Self {
        let lenient = match policy.map(str::trim) {
            None | Some("strict") => false,
            Some("lenient") => true,
            Some(_) => {
                log::warn!("{TLS_CRL_POLICY_ENV} is neither strict nor lenient; strict is used");
                false
            }
        };
        Self {
            path,
            lenient,
            fetcher: None,
        }
    }

    /// The files the lists are in now.
    pub(crate) fn files(&self) -> Vec<PathBuf> {
        let Some(path) = self.path.as_deref().map(Path::new) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(path) else {
            return vec![path.to_path_buf()];
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|file| {
                let hidden = file
                    .file_name()
                    .is_none_or(|name| name.as_encoded_bytes().starts_with(b"."));
                !hidden && file.is_file()
            })
            .collect();
        files.sort();
        files
    }

    /// Read the lists. A problem is an error, or if [`Self::lenient`] a warning.
    pub(crate) fn load(&self) -> SbiResult<Crls> {
        let (crls, problem) = self.read();
        match problem {
            Some(problem) if self.lenient => {
                warn_once(&problem);
                Ok(crls)
            }
            Some(problem) => Err(SbiError::TlsError(problem)),
            None => Ok(crls),
        }
    }

    /// Read the lists, where any problem is an error: a listener that has lists
    /// keeps them rather than go on without.
    pub(crate) fn load_all(&self) -> SbiResult<Crls> {
        match self.read() {
            (_, Some(problem)) => Err(SbiError::TlsError(problem)),
            (crls, None) => Ok(crls),
        }
    }

    /// The lists that can be read, and what is wrong with the others.
    fn read(&self) -> (Crls, Option<String>) {
        let mut crls = Crls {
            lists: Vec::new(),
            lenient: self.lenient,
            fetcher: self.fetcher.clone(),
        };
        let Some(path) = &self.path else {
            return (crls, None);
        };
        let mut problems = Vec::new();
        for file in self.files() {
            match read_file(&file) {
                Ok(lists) => crls.lists.extend(lists),
                Err(e) => problems.push(format!("{}: {e}", file.display())),
            }
        }
        if crls.lists.is_empty() && problems.is_empty() {
            problems.push(format!("{path}: no file"));
        }
        let problem = (!problems.is_empty()).then(|| {
            format!(
                "certificate revocation lists not usable: {}",
                problems.join("; ")
            )
        });
        (crls, problem)
    }
}

/// Log a problem that every new connection finds again, until it is another one.
fn warn_once(problem: &str) {
    static LAST: Mutex<String> = Mutex::new(String::new());
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if *last != problem {
        log::warn!("{problem}; peers are accepted without that check");
        *last = problem.to_string();
    }
}

fn read_file(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let content = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut lists: Vec<CertificateRevocationListDer<'static>> =
        rustls_pemfile::crls(&mut content.as_slice())
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
    if lists.is_empty() {
        // Not PEM, so DER, as a CRL distribution point has it (RFC 5280 §4.2.1.13).
        lists.push(content.into());
    }
    for list in &lists {
        webpki::BorrowedCertRevocationList::from_der(list)
            .map_err(|e| format!("not a CRL that can be used: {e}"))?;
    }
    Ok(lists)
}

/// The lists to check the certificates of a peer with.
#[derive(Debug, Clone, Default)]
pub struct Crls {
    lists: Vec<CertificateRevocationListDer<'static>>,
    lenient: bool,
    fetcher: Option<CrlFetcher>,
}

/// Give `$crls` to a rustls verifier builder; those of clients and of servers
/// have the same methods and no common trait.
macro_rules! check_revocation {
    ($builder:expr, $crls:expr) => {{
        let (builder, crls): (_, &$crate::revocation::Crls) = ($builder, $crls);
        if crls.fetcher().is_some() {
            // `crate::crl_fetch::Checked` makes the check then.
            builder
        } else if crls.lenient() {
            let builder = builder.with_crls(crls.lists().iter().cloned());
            builder.allow_unknown_revocation_status()
        } else {
            let builder = builder.with_crls(crls.lists().iter().cloned());
            builder.enforce_revocation_expiration()
        }
    }};
}
pub(crate) use check_revocation;

impl Crls {
    /// No check.
    pub fn none() -> Self {
        Self::default()
    }

    pub(crate) fn lists(&self) -> &[CertificateRevocationListDer<'static>] {
        &self.lists
    }

    pub(crate) fn lenient(&self) -> bool {
        self.lenient
    }

    pub(crate) fn fetcher(&self) -> Option<&CrlFetcher> {
        self.fetcher.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_is_strict_unless_it_says_lenient() {
        let policy = |value| Revocation::from_values(Some("/crl".into()), value).lenient;
        assert!(policy(Some("lenient")));
        assert!(policy(Some(" lenient ")));
        for strict in [None, Some("strict"), Some("Lenient"), Some("off"), Some("")] {
            assert!(!policy(strict), "{strict:?}");
        }
    }

    #[test]
    fn without_a_path_nothing_is_read_or_checked() {
        for lenient in [false, true] {
            let off = Revocation {
                path: None,
                lenient,
                fetcher: None,
            };
            assert!(off.files().is_empty());
            assert!(off.load().unwrap().lists.is_empty());
        }
    }

    #[test]
    fn a_problem_is_an_error_or_a_missing_check() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, content: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_string()
        };
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        for path in [
            dir.path().join("none").to_str().unwrap().to_string(),
            empty.to_str().unwrap().to_string(),
            file("nothing.crl", b""),
            file("text.crl", b"not a list"),
            file("half.crl", b"-----BEGIN X509 CRL-----\nMIIB"),
            file(
                "bad.crl",
                b"-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n",
            ),
        ] {
            let mut setting = Revocation {
                path: Some(path.clone()),
                lenient: false,
                fetcher: None,
            };
            assert!(setting.load().is_err(), "{path}");
            setting.lenient = true;
            assert!(setting.load().unwrap().lists.is_empty(), "{path}");
            assert!(setting.load_all().is_err(), "{path}");
        }
    }
}
