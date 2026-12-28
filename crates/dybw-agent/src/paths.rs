//! Where a profile keeps its files (profiles §1): the XDG layout under the trusted home. No `XDG_*` variable is
//! read: the agent inherits the environment of whoever started it, and that caller must not choose its config,
//! state or cache.

use std::path::{Path, PathBuf};

use crate::config::Profile;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePaths {
    /// `<home>/.config/dybw/config.toml`, shared by every profile.
    pub config: PathBuf,
    /// `<home>/.local/state/dybw/profiles/<p>`.
    pub state: PathBuf,
    /// `<state>/credentials`.
    pub credentials: PathBuf,
    /// `<state>/policy.json`: the remembered invokers.
    pub policy: PathBuf,
    /// `<state>/devices/dybw`.
    pub device: PathBuf,
    /// `<state>/unlock`: the local unlock protectors kept on disk, one file each, named after it (ADR 0006): device
    /// state, never synced.
    pub unlock: PathBuf,
    /// `<state>/keychain`: the Keychain mirror's device switch (ADR 0026), on while it is a regular file. Device
    /// state, never `config.toml`, never synced.
    pub keychain: PathBuf,
    /// `<state>/keychain-report.json`: what the mirror last did: the copies it made (with a keyed fingerprint of each value,
    /// never the value) and the items it skipped, with why.
    pub keychain_report: PathBuf,
    /// `<home>/.cache/dybw/profiles/<p>`.
    pub cache: PathBuf,
}

impl ProfilePaths {
    /// `home` is the validated one from `trust()`, never the raw `HOME`.
    #[cfg(test)]
    pub fn from_env(profile: &Profile, home: &Path) -> Self {
        Self::with(home, profile)
    }

    /// The locations under `home`.
    pub fn with(home: &Path, profile: &Profile) -> Self {
        let state = home.join(".local/state/dybw/profiles").join(&profile.name);
        ProfilePaths {
            config: config_path(home),
            credentials: state.join("credentials"),
            policy: state.join("policy.json"),
            device: state.join("devices/dybw"),
            unlock: state.join("unlock"),
            keychain: state.join("keychain"),
            // A stem of its own: the pinned dybw-native replaces the extension for its temporary file (`<stem>.tmp<pid>`),
            // which must differ from the switch's. Newer ones keep the whole name (`<name>.tmp<pid>-<n>`).
            keychain_report: state.join("keychain-report.json"),
            cache: home.join(".cache/dybw/profiles").join(&profile.name),
            state,
        }
    }
}

/// Delete the secret file `path` and what writes of it left behind ([`remove_leftovers`]): whether there was such a file.
pub(crate) fn remove_secret(path: &Path) -> bool {
    let removed = std::fs::remove_file(path).is_ok();
    remove_leftovers(path);
    removed
}

/// Delete the temporary files of atomic writes of `path` that a killed process left: `<name>.tmp<pid>` (the pinned
/// dybw-native, for a name without an extension) and `<name>.tmp<pid>-<n>` (newer ones), and no other file. The old
/// name of a file with an extension is not its own (`login` and `login.pending` share `login.tmp<pid>`): it goes with
/// the file without one. No write of `path` may be running.
pub(crate) fn remove_leftovers(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else { return };
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let ours = |file: &str| {
        let rest = file.strip_prefix(name).and_then(|r| r.strip_prefix(".tmp"));
        rest.is_some_and(|r| r.split_once('-').map_or(number(r), |(pid, n)| number(pid) && number(n)))
    };
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_str().is_some_and(ours) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// `<home>/.local/state/dybw/harnesses.toml`: harnesses to add to the built-in table.
pub fn harnesses_path(home: &Path) -> PathBuf {
    home.join(".local/state/dybw/harnesses.toml")
}

/// `<home>/.local/state/dybw/audit.log`: every value request and policy change, for every profile. Under the
/// trusted home only, never `XDG_STATE_HOME`: the agent inherits the environment of whoever started it, and that
/// caller must not choose where the evidence about it is kept.
pub fn audit_path(home: &Path) -> PathBuf {
    home.join(".local/state/dybw/audit.log")
}

/// `<home>/.config/dybw/config.toml`: the one file every profile shares, known before any profile is.
pub fn config_path(home: &Path) -> PathBuf {
    home.join(".config/dybw/config.toml")
}

#[cfg(test)]
pub(crate) fn test_profile(name: &str) -> Profile {
    Profile {
        name: name.into(),
        server_url: "https://v.example.org".into(),
        email: "e@example.org".into(),
        auth: crate::config::Auth::ApiKey,
        lock_timeout: std::time::Duration::ZERO,
        sync_interval: std::time::Duration::ZERO,
        pinentry: "pinentry".into(),
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn everything_is_under_the_trusted_home() {
        // Nothing reads XDG_* or the raw HOME: a caller can set them.
        let p = ProfilePaths::with(Path::new("/h"), &test_profile("w"));
        assert_eq!(p.config, Path::new("/h/.config/dybw/config.toml"));
        assert_eq!(p.state, Path::new("/h/.local/state/dybw/profiles/w"));
        assert_eq!(p.credentials, Path::new("/h/.local/state/dybw/profiles/w/credentials"));
        assert_eq!(p.policy, Path::new("/h/.local/state/dybw/profiles/w/policy.json"));
        assert_eq!(harnesses_path(Path::new("/h")), Path::new("/h/.local/state/dybw/harnesses.toml"));
        assert_eq!(audit_path(Path::new("/h")), Path::new("/h/.local/state/dybw/audit.log"));
        assert_eq!(p.device, Path::new("/h/.local/state/dybw/profiles/w/devices/dybw"));
        assert_eq!(p.unlock, Path::new("/h/.local/state/dybw/profiles/w/unlock"));
        assert_eq!(p.keychain, Path::new("/h/.local/state/dybw/profiles/w/keychain"));
        assert_eq!(p.keychain_report, Path::new("/h/.local/state/dybw/profiles/w/keychain-report.json"));
        // The pinned `write_atomic` writes `path.with_extension("tmp<pid>")` first (a newer one appends `.tmp<pid>-<n>` to
        // the whole name): the two files never share one.
        assert_ne!(p.keychain.with_extension("tmp1"), p.keychain_report.with_extension("tmp1"));
        assert_eq!(p.cache, Path::new("/h/.cache/dybw/profiles/w"));
    }

    #[test]
    fn a_secret_goes_with_its_own_leftovers_and_no_other_file() {
        let dir = tempfile::tempdir().unwrap();
        let own = ["login", "login.tmp12", "login.tmp12-0", "login.tmp7-345"];
        let others = [
            "login.pending",
            "login.pending.tmp12-0",
            "login.tmp",
            "login.tmp-1",
            "login.tmp12-",
            "login.tmp12x",
            "login.tmp12-0-1",
            "login2.tmp12",
            "xlogin.tmp12",
            "biometric.tmp12",
        ];
        own.iter().chain(&others).for_each(|n| std::fs::write(dir.path().join(n), "x").unwrap());
        let left = || {
            let names = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
            names.collect::<std::collections::BTreeSet<_>>()
        };
        assert!(remove_secret(&dir.path().join("login")));
        assert_eq!(left(), others.map(str::to_owned).into());
        assert!(!remove_secret(&dir.path().join("login")), "there is none now");
        // A leftover goes even when the file itself is gone; the shared old name is not the pending file's.
        std::fs::write(dir.path().join("login.tmp12"), "x").unwrap();
        assert!(remove_secret(&dir.path().join("login.pending")));
        assert!(left().contains("login.tmp12") && !left().contains("login.pending.tmp12-0"));
        assert!(!remove_secret(&dir.path().join("login")));
        assert!(!left().contains("login.tmp12"));
        assert!(!remove_secret(Path::new("/")));
        assert!(!remove_secret(&dir.path().join("missing/login")));
    }

    #[test]
    fn from_env_reads_the_process_environment() {
        // Only the shape: the environment of the test run is not ours to set.
        let p = ProfilePaths::from_env(&test_profile("w"), Path::new("/h"));
        assert!(p.credentials.ends_with("dybw/profiles/w/credentials"));
    }
}
