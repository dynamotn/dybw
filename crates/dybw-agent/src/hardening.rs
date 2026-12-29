//! Process hardening at start: no core dump anywhere, no ptrace attach (Linux `PR_SET_DUMPABLE`, macOS
//! `PT_DENY_ATTACH` through `dybw-peer`, a no-op elsewhere). Running the agent under a debugger on macOS kills it.
//! A failure is reported and the agent keeps running. Also the limit on open files, raised for the connections.

use rustix::io::Errno;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// What could not be set, for the caller to report.
pub fn harden() -> Vec<String> {
    harden_with(dybw_peer::deny_attach)
}

/// `harden` with the attach denial injected. It goes first: a debugger gets the least time to attach.
fn harden_with(deny_attach: impl FnOnce() -> Result<(), dybw_peer::Error>) -> Vec<String> {
    let none = Rlimit { current: Some(0), maximum: Some(0) };
    let denied = deny_attach().err().map(|e| format!("PT_DENY_ATTACH: {e}"));
    [denied, failure("RLIMIT_CORE", setrlimit(Resource::Core, none)), dumpable()].into_iter().flatten().collect()
}

/// The open files the agent asks for: macOS' `OPEN_MAX`, over which it refuses a soft limit. launchd gives 256.
const NOFILE: u64 = 10240;

/// Raise the soft limit on open files to [`NOFILE`] or the hard limit, whichever is lower; one already higher stays.
/// The limit in force after it, and what failed. A child (the pinentry) inherits it, but starts with its three
/// standard descriptors only, and the limit is finite: neither `select` nor a loop closing every descriptor suffers.
pub fn raise_nofile() -> (u64, Option<String>) {
    raise_nofile_with(getrlimit(Resource::Nofile), setrlimit)
}

fn raise_nofile_with(now: Rlimit, set: impl FnOnce(Resource, Rlimit) -> Result<(), Errno>) -> (u64, Option<String>) {
    let soft = now.current.unwrap_or(u64::MAX);
    let wanted = now.maximum.unwrap_or(u64::MAX).min(NOFILE);
    if soft >= wanted {
        return (soft, None);
    }
    let failed =
        failure("RLIMIT_NOFILE", set(Resource::Nofile, Rlimit { current: Some(wanted), maximum: now.maximum }));
    (if failed.is_some() { soft } else { wanted }, failed)
}

#[cfg(target_os = "linux")]
fn dumpable() -> Option<String> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};
    failure("PR_SET_DUMPABLE", set_dumpable_behavior(DumpableBehavior::NotDumpable))
}

#[cfg(not(target_os = "linux"))]
fn dumpable() -> Option<String> {
    None
}

/// The text to print for what `harden` could not set: nothing when all went well.
pub fn report(failed: &[String]) -> String {
    failed.iter().map(|f| format!("dybw-agent: hardening: {f}\n")).collect()
}

/// What to report when the call `what` returned `result`; nothing on success.
fn failure(what: &str, result: Result<(), Errno>) -> Option<String> {
    result.err().map(|e| format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_call_is_named_and_a_successful_one_is_silent() {
        assert_eq!(failure("RLIMIT_CORE", Ok(())), None);
        assert_eq!(failure("RLIMIT_CORE", Err(Errno::PERM)), Some(format!("RLIMIT_CORE: {}", Errno::PERM)));
    }

    #[test]
    fn the_report_is_empty_on_success_and_one_line_per_failure() {
        assert_eq!(report(&[]), "");
        assert_eq!(report(&["a".into(), "b".into()]), "dybw-agent: hardening: a\ndybw-agent: hardening: b\n");
    }

    #[test]
    fn the_attach_denial_runs_first_and_a_failure_is_reported_not_fatal() {
        let called = std::cell::Cell::new(0);
        let failed = harden_with(|| {
            called.set(called.get() + 1);
            Err(dybw_peer::Error::Gone)
        });
        assert_eq!(called.get(), 1);
        assert!(failed.first().is_some_and(|f| f.starts_with("PT_DENY_ATTACH: ")), "{failed:?}");
        assert!(harden_with(|| Ok(())).is_empty());
    }

    #[test]
    fn the_file_limit_is_raised_never_lowered_and_a_failure_keeps_the_old_one() {
        let limit = |current, maximum| Rlimit { current, maximum };
        let raise = |now: Rlimit| {
            let asked = std::cell::Cell::new(None);
            let hard = now.maximum;
            let (got, failed) = raise_nofile_with(now, |_, l| {
                asked.set(l.current);
                assert_eq!(l.maximum, hard, "the hard limit stays");
                Ok(())
            });
            assert_eq!(failed, None);
            (got, asked.get())
        };
        assert_eq!(raise(limit(Some(256), None)), (10240, Some(10240)), "launchd's");
        assert_eq!(raise(limit(Some(256), Some(4096))), (4096, Some(4096)));
        assert_eq!(raise(limit(Some(65536), Some(1 << 20))), (65536, None));
        assert_eq!(raise(limit(None, None)), (u64::MAX, None));
        let (got, failed) = raise_nofile_with(limit(Some(256), None), |_, _| Err(Errno::INVAL));
        assert_eq!((got, failed), (256, Some(format!("RLIMIT_NOFILE: {}", Errno::INVAL))));
    }

    #[test]
    fn a_child_started_after_the_raise_gets_none_of_the_open_files() {
        let (limit, failed) = raise_nofile();
        assert_eq!(failed, None);
        assert_eq!(getrlimit(Resource::Nofile).current, Some(limit).filter(|l| *l != u64::MAX));
        // Many files open here, as with hundreds of clients waiting: none reaches the child.
        let open: Vec<_> = (0..300).map_while(|_| std::fs::File::open("/dev/null").ok()).collect();
        assert_eq!(open.len(), 300);
        let out = std::process::Command::new("/bin/ls").arg("/dev/fd").output();
        let listed = out.map(|o| String::from_utf8_lossy(&o.stdout).lines().count()).unwrap_or_default();
        // The three, what `ls` itself opens to list them, and any a CI runner lets this process inherit: far fewer
        // than the files opened here.
        assert!((3..100).contains(&listed), "{listed} descriptors");
    }

    #[test]
    fn hardening_lowers_the_core_limit() {
        // Note: `harden()` calls PT_DENY_ATTACH on macOS, so this test process dies when run under lldb.
        // Lowering the limit of the test process is harmless and idempotent.
        assert!(harden().is_empty());
        let limit = rustix::process::getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    }
}
