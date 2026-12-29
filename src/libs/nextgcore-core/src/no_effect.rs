//! Settings that are still accepted and have no effect (#3849).
//!
//! A deployment that sets one keeps starting; the NF says at its start that the
//! setting does nothing, and what to use instead.

/// A flag or a configuration key that is accepted and has no effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoEffect {
    setting: &'static str,
    instead: &'static str,
}

/// `--log-file` of the NFs.
pub const LOG_FILE: NoEffect = NoEffect::new(
    "--log-file",
    "the log goes to stderr; let the container runtime or the service manager write it to a file",
);

/// `--daemon` of the NFs.
pub const DAEMON: NoEffect = NoEffect::new(
    "--daemon",
    "the process stays in the foreground; let the container runtime or the service manager run it",
);

impl NoEffect {
    /// `setting` as the user writes it; `instead` says what to use.
    pub const fn new(setting: &'static str, instead: &'static str) -> Self {
        Self { setting, instead }
    }

    /// Log one warning when the setting `is_set`.
    pub fn warn_if(&self, is_set: bool) {
        if is_set {
            log::warn!("{}", self.message());
        }
    }

    fn message(&self) -> String {
        format!(
            "{} is deprecated and has no effect: {}",
            self.setting, self.instead
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_warning_names_the_setting_and_what_to_use_3849() {
        assert_eq!(
            LOG_FILE.message(),
            "--log-file is deprecated and has no effect: the log goes to stderr; let the \
             container runtime or the service manager write it to a file"
        );
        assert_eq!(
            DAEMON.message(),
            "--daemon is deprecated and has no effect: the process stays in the foreground; let \
             the container runtime or the service manager run it"
        );
    }
}
