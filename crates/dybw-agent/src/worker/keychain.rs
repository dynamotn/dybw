//! The Keychain mirror on the worker ([`crate::keychain`], ADR 0026). A run is planned on the worker's thread under one
//! short borrow of the unlocked vault, then the Keychain calls run on a blocking thread, so a Keychain prompt never
//! holds up a lock or a read. Runs are ordered by a lock of their own, not by `op`: a sync, a write or a login never
//! waits for one (a removal may wait, below, for the Keychain call in flight). Every run and every removal takes the profile's one Keychain lock on that thread, and
//! reads the switch and the report again under it: a removal that started while a run was writing still sees (and
//! removes) what it wrote, and a run that starts after the switch went off writes nothing.

use std::sync::PoisonError;

use dybw_peer::keychain::Keychain;
use dybw_proto::{AgentError, Reply};

use super::pin::the_agent;
use super::{Shared, error, internal, wake_check};
use crate::caller::Caller;
use crate::host::Host;
use crate::keychain::{self, Listing, Report};
use crate::policy::{AuditEvent, Verdict};
use crate::session::Ctx;

/// Run `job` on the Keychain off the worker's thread, under the Keychain lock: it gets the last report and returns
/// the new one, which is saved when it changed (or the last could not be read), and what to audit under `caller`.
/// Whether the job knew every copy, and whether the report on disk is readable now.
async fn run<H: Host>(
    shared: &Shared,
    host: &H,
    ctx: &Ctx,
    caller: Caller,
    job: impl FnOnce(&dyn Keychain, &Report) -> keychain::Done + Send + 'static,
) -> (bool, bool) {
    let (kc, one, file) = (host.keychain(), shared.keychain.clone(), ctx.paths.keychain_report.clone());
    let (audit, profile) = (ctx.audit.clone(), ctx.profile.name.clone());
    // A lock that cancels the task does not stop this thread: what it wrote is still saved and audited.
    let done = tokio::task::spawn_blocking(move || {
        let _one = one.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, unreadable) = keychain::load_checked(&file);
        let (next, events, known) = job(&*kc, &last);
        // An unreadable report is written again only once the Keychain was listed: written before that (as empty, or
        // with only a skip), it would make the next removal skip a Keychain that still holds copies.
        let saved = if unreadable && !known {
            false
        } else {
            (next == last && !unreadable) || {
                let saved = keychain::save(&file, &next);
                if let Err(e) = &saved {
                    tracing::warn!(profile, "the Keychain mirror's report was not saved: {}", e.kind());
                }
                saved.is_ok()
            }
        };
        keychain::record(&*audit, &profile, &caller, events);
        (known, saved)
    })
    .await;
    done.unwrap_or((false, false))
}

/// One mirror run, after an unlock or a sync: nothing at all, not even a scan, while the switch is off.
pub(super) async fn mirror<H: Host>(shared: &Shared, host: &H, ctx: &Ctx) -> Reply {
    let _one = shared.mirror.lock().await;
    let (switch, uid) = (ctx.paths.keychain.clone(), ctx.user.uid);
    match keychain::switch(&switch, uid) {
        Ok(true) => {}
        Ok(false) => return Reply::Done,
        Err(why) => {
            tracing::warn!(profile = %ctx.profile.name, "the Keychain mirror's switch is not trusted, so it is off: {why}");
            return Reply::Done;
        }
    }
    // This run may have waited its turn since before the machine slept.
    wake_check(shared, ctx);
    let plan = shared.state.borrow_mut().slot.as_mut().map(|s| keychain::plan(&mut s.vault, &ctx.profile.name));
    run(shared, host, ctx, the_agent(), keychain::job(plan, switch, uid)).await;
    Reply::Done
}

/// Turn the switch off, then delete every copy this profile made (`disable`, a new login, a purge), audited under
/// `caller` with `why`. The copies go even when the switch file cannot be removed; that, a report that cannot be
/// written again, or a Keychain that cannot be listed (so which copies there are is unknown), is logged and returned.
pub(super) async fn clear<H: Host>(
    shared: &Shared,
    host: &H,
    ctx: &Ctx,
    caller: &Caller,
    why: &'static str,
) -> std::io::Result<()> {
    let was_on = keychain::enabled(&ctx.paths.keychain, ctx.user.uid);
    let off = keychain::set_switch(&ctx.paths.keychain, false).inspect_err(|e| {
        tracing::warn!(profile = %ctx.profile.name, "the Keychain mirror's switch was not removed: {}", e.kind());
    });
    let listed = match keychain::read(&ctx.paths.keychain_report) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    let listed = listed.inspect_err(|e| {
        tracing::warn!(profile = %ctx.profile.name, "the Keychain mirror's report cannot be read: {e}");
    });
    let (profile, quiet) = (ctx.profile.name.clone(), !was_on && listed.is_ok());
    let job = move |kc: &dyn Keychain, last: &Report| keychain::clear(kc, last, why, &profile, quiet);
    // A report that could not be read is written again: once that worked, the next removal starts clean.
    let (known, saved) = run(shared, host, ctx, caller.clone(), job).await;
    let fail = |why: &str| Err(std::io::Error::other(why.to_owned()));
    let known = if known { Ok(()) } else { fail("the Keychain cannot be read") };
    let saved = if saved { Ok(()) } else { fail("the report cannot be written") };
    off.and(known).and(saved)
}

/// [`clear`] for a new login or a purge, which go on whatever it says: a failure is audited (`keychain-clear`).
pub(super) async fn clear_for<H: Host>(shared: &Shared, host: &H, ctx: &Ctx, caller: &Caller, why: &'static str) {
    if clear(shared, host, ctx, caller, why).await.is_err() {
        audit(ctx, caller, "keychain-clear", Verdict::Failed);
    }
}

fn audit(ctx: &Ctx, caller: &Caller, op: &'static str, verdict: Verdict) {
    tracing::info!(profile = %ctx.profile.name, op, ?verdict, "keychain mirror");
    ctx.audit.record(AuditEvent {
        time: std::time::SystemTime::now(),
        profile: ctx.profile.name.clone(),
        caller: caller.clone(),
        op,
        kind: None,
        item: None,
        verdict,
        ssh: None,
        channel: None,
        keychain: None,
    });
}

/// Refused, and audited, unless a named invoker that is not detached asks ([`keychain::may_switch`]).
fn refused(ctx: &Ctx, caller: &Caller, op: &'static str) -> bool {
    let allowed = keychain::may_switch(caller);
    if !allowed {
        audit(ctx, caller, op, Verdict::Denied);
    }
    !allowed
}

/// `dybw keychain enable`: the switch on, for an attached named invoker only; an unlocked profile is mirrored right after.
pub(super) fn enable(shared: &Shared, ctx: &Ctx, caller: &Caller) -> Reply {
    let op = "keychain-enable";
    if refused(ctx, caller, op) {
        return error(AgentError::Denied);
    }
    if let Err(e) = keychain::set_switch(&ctx.paths.keychain, true) {
        tracing::warn!(profile = %ctx.profile.name, "the Keychain mirror was not turned on: {}", e.kind());
        audit(ctx, caller, op, Verdict::Failed);
        return internal();
    }
    audit(ctx, caller, op, Verdict::Confirmed);
    shared.state.borrow_mut().mirror_due = true;
    Reply::Done
}

/// `dybw keychain disable`: the switch off and every copy deleted, for an attached named invoker only.
pub(super) async fn disable<H: Host>(shared: &Shared, host: &H, ctx: &Ctx, caller: &Caller) -> Reply {
    let op = "keychain-disable";
    if refused(ctx, caller, op) {
        return error(AgentError::Denied);
    }
    let _op = shared.op.lock().await;
    let off = clear(shared, host, ctx, caller, "the mirror was turned off").await;
    audit(ctx, caller, op, if off.is_ok() { Verdict::Confirmed } else { Verdict::Failed });
    if off.is_ok() { Reply::Done } else { internal() }
}

/// `dybw keychain list`: the switch and what was mirrored; `names_only` for an AI-class caller.
pub(super) fn list(ctx: &Ctx, names_only: bool) -> Listing {
    keychain::listing(&ctx.paths.keychain, &ctx.paths.keychain_report, names_only, ctx.user.uid)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::host::fake::FakeHost;

    /// A run planned while the profile is locked (the lock came between its trigger and its turn) writes nothing: not
    /// even over a report that cannot be read, which only a run that listed the Keychain may replace.
    #[tokio::test]
    async fn a_run_on_a_locked_profile_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let profile = crate::paths::test_profile("p");
        let paths = crate::paths::ProfilePaths::with(dir.path(), &profile);
        let user = dybw_native::fsutil::User { uid: rustix::process::geteuid().as_raw(), groups: None };
        let (audit, clock) =
            (std::sync::Arc::new(crate::policy::NoAudit), std::sync::Arc::new(crate::agent::SystemClock));
        let lock_after_sleep = crate::config::DEFAULT_LOCK_AFTER_SLEEP;
        let ctx = Ctx { profile, paths, user, audit, clock, lock_after_sleep };
        keychain::set_switch(&ctx.paths.keychain, true).unwrap();
        let host = FakeHost::new();
        let fake = host.world().keychain.clone();
        // Armed: any Keychain call would take it.
        fake.fail_next(dybw_peer::keychain::Error::Denied);
        assert_eq!(mirror(&Shared::default(), &host, &ctx).await, Reply::Done);
        assert_eq!(fake.list_ours(), Err(dybw_peer::keychain::Error::Denied), "no Keychain call was made");
        assert!(!ctx.paths.keychain_report.exists());
        std::fs::write(&ctx.paths.keychain_report, "not a report").unwrap();
        assert_eq!(mirror(&Shared::default(), &host, &ctx).await, Reply::Done);
        assert_eq!(std::fs::read(&ctx.paths.keychain_report).unwrap(), b"not a report");
    }
}
