//! The SEN2 capture (`senf.sen2.capture_path`): every accepted SEN2 request and
//! its answer, one JSON line each, for the demo's scorer (nextgsim#469 plan
//! §5 l.194: "`sen2_capture_path`, in C3, d442a-gated and off by default. It
//! keeps ≤ 2 files and ≤ 100 MB at mode 0600"; §7 l.240: "capture ≤ 100 MB").
//!
//! - **Gated:** `main` opens it only when demo `d442a-senf-tracking` is built
//!   and active; otherwise a configured path is ignored with a WARN
//!   ([`wanted`]).
//! - **Bounded:** at most two files, the path and `<path>.1`, of at most
//!   [`MAX_FILE_BYTES`] each. A line that would take the current file past it
//!   first moves the file to `<path>.1` (replacing the older one).
//! - **Private:** mode 0600 from creation. Only **accepted** requests are
//!   written, and SEN2 refuses any member it does not define (`docs/sen2-v0.md`
//!   §1, §4.4 step 3), so no UE identity (SUPI, RNTI, ...) can reach the file
//!   (plan §7 item 12). The SenE's own identity is there by design: each
//!   `seneId`, NCI and gNB position, as the gNB sent them.
//! - **Never through a link:** the files are opened as nextgsim #756's truth
//!   log is: `O_NOFOLLOW` (a symlink at the path is refused, never followed),
//!   `O_NONBLOCK` (a FIFO there cannot hang the open), and an fd that is not a
//!   regular file is refused. The mode is fixed through that fd. Rotation is a
//!   `rename`, which replaces a link at `<path>.1` rather than following it,
//!   and the new file goes through the same open. (A symlink in a parent
//!   directory is the operator's choice of path and is followed.)
//! - **Never in the way:** a write error is counted
//!   (`senf_sen2_capture_errors_total`), logged at most once per 10 s, and the
//!   request is answered as if nothing happened. The file is reopened at the
//!   next line.
//!
//! A line: `{"arrivalMs": <senfd clock>, "endpoint": "setup"|"reports",
//! "request": <the body>, "response": <the directive>}`.

use crate::notify::Warned;
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Half of the plan's 100 MB, so that the two files stay within it.
pub const MAX_FILE_BYTES: u64 = 50 * 1000 * 1000;

/// The capture path to open: `path` when the demo is active, else `None`,
/// with a WARN when a path was configured for nothing.
pub fn wanted(path: Option<PathBuf>, demo_active: bool) -> Option<PathBuf> {
    match path {
        Some(p) if demo_active => Some(p),
        Some(p) => {
            log::warn!(
                "senf.sen2.capture_path {} ignored: the SEN2 capture belongs to demo \
                 d442a-senf-tracking, which is not built or not active",
                p.display()
            );
            None
        }
        None => None,
    }
}

struct Current {
    file: Option<File>,
    size: u64,
}

pub struct Capture {
    path: PathBuf,
    rotated: PathBuf,
    max_file: u64,
    current: Mutex<Current>,
    lines: AtomicU64,
    errors: AtomicU64,
    warned: Mutex<Warned>,
}

/// Open `path` for appending, as a private regular file: created 0600, never
/// through a symlink, never blocking on a FIFO, refused unless the opened fd
/// is a regular file (module doc).
fn open_private(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        o.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let f = o.open(path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        // An existing file keeps its mode on open: make it private, through
        // the fd (fchmod), which O_NOFOLLOW made the real file.
        if meta.permissions().mode() & 0o777 != 0o600 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(f)
    }
    #[cfg(not(unix))]
    o.open(path)
}

impl Capture {
    /// Open (append to) the capture at `path`; an error here fails start-up.
    pub fn open(path: &Path, max_file: u64) -> std::io::Result<Self> {
        let file = open_private(path)?;
        let size = file.metadata()?.len();
        let mut rotated = path.as_os_str().to_owned();
        rotated.push(".1");
        log::info!(
            "SEN2 capture to {} (at most 2 files of {max_file} bytes)",
            path.display()
        );
        Ok(Self {
            path: path.to_path_buf(),
            rotated: PathBuf::from(rotated),
            max_file,
            current: Mutex::new(Current {
                file: Some(file),
                size,
            }),
            lines: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            warned: Mutex::default(),
        })
    }

    /// Write one accepted request and its answer.
    pub fn record(&self, arrival_ms: i64, endpoint: &str, request: &Value, response: &Value) {
        let mut line = json!({
            "arrivalMs": arrival_ms,
            "endpoint": endpoint,
            "request": request,
            "response": response,
        })
        .to_string();
        line.push('\n');
        let mut cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
        match self.write(&mut cur, line.as_bytes()) {
            Ok(()) => {
                self.lines.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                cur.file = None;
                self.errors.fetch_add(1, Ordering::Relaxed);
                let due = self
                    .warned
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .due(Instant::now());
                if let Some(n) = due {
                    log::warn!(
                        "SEN2 capture to {} failed {n} time(s) since the last warning: {e}",
                        self.path.display()
                    );
                }
            }
        }
    }

    fn write(&self, cur: &mut Current, line: &[u8]) -> std::io::Result<()> {
        let len = line.len() as u64;
        if cur.file.is_none() {
            let f = open_private(&self.path)?;
            cur.size = f.metadata()?.len();
            cur.file = Some(f);
        }
        if cur.size > 0 && cur.size + len > self.max_file {
            cur.file = None;
            std::fs::rename(&self.path, &self.rotated)?;
            cur.file = Some(open_private(&self.path)?);
            cur.size = 0;
        }
        if let Some(f) = cur.file.as_mut() {
            f.write_all(line)?;
            cur.size += len;
        }
        Ok(())
    }

    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        for (name, help, v) in [
            (
                "senf_sen2_captured_total",
                "SEN2 requests written to the demo capture.",
                &self.lines,
            ),
            (
                "senf_sen2_capture_errors_total",
                "SEN2 capture writes that failed.",
                &self.errors,
            ),
        ] {
            let _ = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}",
                v.load(Ordering::Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("senfd-capture-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn lines(p: &Path) -> Vec<Value> {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The gate: a path is opened only for an active demo.
    #[test]
    fn a_path_is_used_only_when_the_demo_is_active() {
        let p = PathBuf::from("/x/sen2.jsonl");
        assert_eq!(wanted(Some(p.clone()), true), Some(p.clone()));
        assert_eq!(wanted(Some(p), false), None);
        assert_eq!(wanted(None, true), None);
    }

    /// One JSON line per record, mode 0600 (also for a file that existed with
    /// a wider mode), appended across reopenings.
    #[test]
    fn each_record_is_one_private_json_line() {
        let d = dir("lines");
        let p = d.join("sen2.jsonl");
        std::fs::write(&p, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let c = Capture::open(&p, MAX_FILE_BYTES).unwrap();
        c.record(
            1,
            "setup",
            &json!({"seneId": "a"}),
            &json!({"state": "IDLE"}),
        );
        c.record(
            2,
            "reports",
            &json!({"seq": 0}),
            &json!({"state": "ACTIVE"}),
        );
        drop(c);
        let c = Capture::open(&p, MAX_FILE_BYTES).unwrap();
        c.record(3, "reports", &json!({"seq": 1}), &json!({}));
        let got = lines(&p);
        assert_eq!(got.len(), 3);
        assert_eq!(
            got[0],
            json!({"arrivalMs": 1, "endpoint": "setup", "request": {"seneId": "a"},
                   "response": {"state": "IDLE"}})
        );
        assert_eq!(got[2]["arrivalMs"], 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let mut m = String::new();
        c.render_metrics(&mut m);
        assert!(m.contains("senf_sen2_captured_total 1"), "{m}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Two files at most, each within the cap: the current one moves to
    /// `.1` (replacing the older) when the next line would not fit.
    #[test]
    fn the_capture_keeps_two_files_within_the_cap() {
        let d = dir("rotate");
        let p = d.join("sen2.jsonl");
        let c = Capture::open(&p, 400).unwrap();
        for i in 0..30 {
            c.record(
                i,
                "reports",
                &json!({"seq": i, "pad": "x".repeat(40)}),
                &json!({}),
            );
        }
        let mut files: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        assert_eq!(files, ["sen2.jsonl", "sen2.jsonl.1"]);
        let rotated = d.join("sen2.jsonl.1");
        for f in [&p, &rotated] {
            let len = std::fs::metadata(f).unwrap().len();
            assert!(len > 0 && len <= 400, "{}: {len}", f.display());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{}", f.display());
            }
        }
        // The newest lines are kept, in order, across the two files.
        let mut all = lines(&rotated);
        all.extend(lines(&p));
        let seqs: Vec<i64> = all
            .iter()
            .map(|l| l["arrivalMs"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs.last(), Some(&29));
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// A victim file a planted link points at, with a mode and contents that
    /// must not change.
    #[cfg(unix)]
    fn victim(d: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let v = d.join("victim");
        std::fs::write(&v, "do not touch\n").unwrap();
        std::fs::set_permissions(&v, std::fs::Permissions::from_mode(0o644)).unwrap();
        v
    }

    #[cfg(unix)]
    fn untouched(v: &Path) {
        assert_eq!(std::fs::read_to_string(v).unwrap(), "do not touch\n");
        assert_eq!(mode(v), 0o644, "the target's mode is unchanged");
    }

    /// A symlink at the capture path is refused at start-up: neither the
    /// target's mode nor its contents change.
    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_path_is_refused() {
        let d = dir("symlink");
        let v = victim(&d);
        let p = d.join("sen2.jsonl");
        std::os::unix::fs::symlink(&v, &p).unwrap();
        assert!(Capture::open(&p, MAX_FILE_BYTES).is_err());
        untouched(&v);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A FIFO at the path is refused at once: with no reader the non-blocking
    /// open fails (it never waits for one); with a reader it opens, and the
    /// fd is refused as not a regular file.
    #[cfg(unix)]
    #[test]
    fn a_fifo_at_the_path_is_refused_without_hanging() {
        use std::os::unix::ffi::OsStrExt as _;
        let d = dir("fifo");
        let p = d.join("sen2.jsonl");
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path; mkfifo has no other effect.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = Instant::now();
        assert!(Capture::open(&p, MAX_FILE_BYTES).is_err());
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        let reader = {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&p)
                .unwrap()
        };
        let Err(err) = Capture::open(&p, MAX_FILE_BYTES) else {
            panic!("a FIFO with a reader was opened");
        };
        assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
        drop(reader);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A directory (any non-regular file) at the path is refused.
    #[test]
    fn a_directory_at_the_path_is_refused() {
        let d = dir("isdir");
        let p = d.join("sen2.jsonl");
        std::fs::create_dir(&p).unwrap();
        assert!(Capture::open(&p, MAX_FILE_BYTES).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Links planted while the capture runs: one at `<path>.1` is replaced by
    /// the rotation's rename, not followed; one at the path while the file
    /// is closed (after an error) is refused at the reopen and counted. The
    /// targets never change.
    #[cfg(unix)]
    #[test]
    fn links_planted_while_running_are_never_followed() {
        let d = dir("planted");
        let v = victim(&d);
        let p = d.join("sen2.jsonl");
        let rotated = d.join("sen2.jsonl.1");
        std::os::unix::fs::symlink(&v, &rotated).unwrap();
        let c = Capture::open(&p, 400).unwrap();
        for i in 0..20 {
            c.record(
                i,
                "reports",
                &json!({"seq": i, "pad": "x".repeat(40)}),
                &json!({}),
            );
        }
        untouched(&v);
        assert_eq!(mode(&p), 0o600, "the file opened after a rotation");
        assert!(std::fs::symlink_metadata(&rotated)
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(mode(&rotated), 0o600);

        // The file is closed (as after an error) and a link takes its place.
        c.current.lock().unwrap().file = None;
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&v, &p).unwrap();
        c.record(99, "reports", &json!({"seq": 99}), &json!({}));
        let mut m = String::new();
        c.render_metrics(&mut m);
        assert!(m.contains("senf_sen2_capture_errors_total 1"), "{m}");
        untouched(&v);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A failed write is counted and does not stop later writes: the file is
    /// reopened at the next line.
    #[test]
    fn a_failed_write_is_counted_and_the_file_reopened() {
        let d = dir("fail");
        let p = d.join("sen2.jsonl");
        let c = Capture::open(&p, MAX_FILE_BYTES).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        c.current.lock().unwrap().file = None;
        c.record(1, "setup", &json!({}), &json!({}));
        let mut m = String::new();
        c.render_metrics(&mut m);
        assert!(m.contains("senf_sen2_capture_errors_total 1"), "{m}");
        std::fs::create_dir_all(&d).unwrap();
        c.record(2, "setup", &json!({}), &json!({}));
        assert_eq!(lines(&p).len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
