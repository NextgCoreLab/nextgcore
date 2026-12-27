//! The containers that a killed test process left behind (#3490).

use std::process::{Command, Stdio};

/// Whether a process has this ID, also one that ended and was not waited for. Linux says so
/// in `/proc`, which macOS does not have.
///
/// # Panics
///
/// Without `/proc`, if `ps` does not run.
pub fn process_exists(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        return std::path::Path::new(&format!("/proc/{pid}")).exists();
    }
    let mut ps = Command::new("ps");
    ps.args(["-p", &pid.to_string()]).stdout(Stdio::null());
    ps.status().expect("ps runs").success()
}

/// Remove the containers whose `label` has the ID of a test process that is gone.
pub fn remove_left_containers(label: &str) {
    let docker = |args: &[&str]| Command::new("docker").args(args).output();
    let format = format!("{{{{.ID}}}} {{{{.Label \"{label}\"}}}}");
    let filter = format!("label={label}");
    let listed = docker(&["ps", "-a", "--filter", &filter, "--format", &format]);
    let listed = listed.expect("docker runs").stdout;
    for id in left(&String::from_utf8_lossy(&listed)) {
        let _ = docker(&["rm", "-f", "-v", id]);
    }
}

/// Of lines with a container and a process ID, the containers whose process is gone.
fn left(listed: &str) -> Vec<&str> {
    let of_line = |line| {
        let (id, pid) = str::split_once(line, ' ')?;
        let pid = pid.trim().parse().ok()?;
        (!process_exists(pid)).then_some(id)
    };
    listed.lines().filter_map(of_line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_is_left_when_its_process_is_gone_3490() {
        let own = std::process::id();
        let mut child = Command::new("sleep").arg("60").spawn().expect("sleep");
        let pid = child.id();
        let listed = format!("a {own}\nb {pid}\nc\nd none\n");
        assert_eq!(left(&listed), [""; 0]);
        child.kill().expect("kill");
        child.wait().expect("wait");
        assert_eq!(left(&listed), ["b"]);
    }
}
