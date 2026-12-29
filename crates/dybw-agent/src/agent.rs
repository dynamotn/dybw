//! The agent's shared state: the config, the per-profile workers, the clocks and the lock rules.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use dybw_native::fsutil::User;
use dybw_proto::{
    AgentError, Field, KeychainCopy, KeychainSkip, Op, Part, PolicyAction, Reply, Sealed, Select, Target,
};
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::JoinSet;

use crate::caller::{Caller, Resolved, Resolver};
use crate::config::{Config, DEFAULT_LOCK_AFTER_SLEEP, Profile};
use crate::paths::ProfilePaths;
use crate::policy::{Audit, AuditEvent, Verdict};
use crate::read::Lookup;
use crate::session::Ctx;
use crate::worker::{Cmd, Now, Read, Recheck, Worker, Write, op_of};

/// How often the idle and sleep checks run.
pub const TICK: Duration = Duration::from_secs(30);
/// How long a client has to send its request once it is identified. `dybw` has it ready before it connects; until it
/// comes, the connection may be one of the few spare ones a `lock` needs ([`SPARE_CONNECTIONS`]).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a client has to take its reply, and an SSH client to finish a message it began.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a shutdown lets connections in flight finish before it cancels them: a request may be waiting on a
/// pinentry or the network.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Most requests served at once on the main socket, `lock`, `status` and `agent stop` aside. Each may wait minutes for the user,
/// with its connection open.
pub const MAX_REQUESTS: usize = 512;
/// Connections accepted beyond [`MAX_REQUESTS`]: room to read what a client wants when that many requests wait.
pub const SPARE_CONNECTIONS: usize = 32;

/// Starts the worker of a profile: the real host in the agent, a fake in tests.
pub type Spawn = Box<dyn Fn(Ctx) -> Worker + Send + Sync>;

/// The clocks; tests drive them by hand so nothing sleeps.
pub trait Clock: Send + Sync {
    /// For TOTP codes only: anyone may set it, so it decides nothing about locking.
    fn wall(&self) -> SystemTime;
    /// Does not advance while the machine sleeps (macOS and Linux).
    fn mono(&self) -> Instant;
    /// How long the machine has slept, in nanoseconds from an unknown start; `None` when it cannot be told
    /// ([`dybw_peer::asleep`]).
    fn asleep(&self) -> Option<i128>;
}

/// Whether the machine slept longer than `limit` ([`Config::lock_after_sleep`]) between two readings of
/// [`Clock::asleep`]. It fails towards locking: a reading that is
/// missing, or that moved the wrong way, is a sleep. So nothing can be unlocked while the clocks cannot be read.
pub(crate) fn slept(last: Option<i128>, now: Option<i128>, limit: Duration) -> bool {
    let (Some(last), Some(now)) = (last, now) else { return true };
    now.abs_diff(last) > limit.as_nanos()
}

/// The kind of an op for the log: never its contents.
fn kind(op: &Op) -> &'static str {
    match op {
        Op::Status { .. } => "status",
        Op::Login { .. } => "login",
        Op::Unlock { .. } => "unlock",
        Op::Lock { .. } => "lock",
        Op::Sync { .. } => "sync",
        Op::List { .. } => "list",
        Op::Search { .. } => "search",
        Op::Get { .. } => "get",
        Op::History { .. } => "history",
        Op::Code { .. } => "code",
        Op::Add { .. } => "add",
        Op::Edit { .. } => "edit",
        Op::Generate { .. } => "generate",
        Op::Remove { .. } => "remove",
        Op::Purge { .. } => "purge",
        Op::Policy { .. } => "policy",
        Op::SshList => "ssh_list",
        Op::UnlockAdd { .. } => "unlock-add",
        Op::UnlockRemove { .. } => "unlock-remove",
        Op::UnlockList { .. } => "unlock-list",
        Op::KeychainEnable { .. } => "keychain-enable",
        Op::KeychainDisable { .. } => "keychain-disable",
        Op::KeychainList { .. } => "keychain-list",
        Op::StopAgent => "stop_agent",
        _ => "other",
    }
}

/// The values a write request carries, by part.
fn given(password: Option<Sealed>, notes: Option<Sealed>) -> Vec<(Part, Sealed)> {
    [(Part::Password, password), (Part::Notes, notes)].into_iter().filter_map(|(p, v)| Some((p, v?))).collect()
}

/// The proto form of the Keychain mirror's listing.
fn keychain_reply(crate::keychain::Listing { enabled, report }: crate::keychain::Listing) -> Reply {
    let copies = report
        .copies
        .into_iter()
        .map(|(item, c)| KeychainCopy {
            item,
            service: c.service,
            account: c.account,
            apps: c.apps,
            dropped: c.dropped,
            refused: c.refused,
        })
        .collect();
    let skipped = report
        .skipped
        .into_iter()
        .map(|s| KeychainSkip { item: s.item, service: s.service, reason: s.reason })
        .collect();
    Reply::Keychain { enabled, copies, skipped }
}

/// The audit name of a `dybw policy` request.
fn policy_op(action: &PolicyAction) -> &'static str {
    match action {
        PolicyAction::Show => "policy-show",
        PolicyAction::Allow { .. } => "policy-allow",
        PolicyAction::Deny { .. } => "policy-deny",
        PolicyAction::Forget { .. } => "policy-forget",
    }
}

/// May a master-password question (an unlock or a login) be raised on behalf of `caller`? Never for an AI-class
/// caller (ADR 0012); an unknown one may. The main socket and the SSH agent's unlock-on-sign share this rule.
pub(crate) fn may_unlock(caller: &Caller) -> bool {
    !matches!(caller, Caller::Ai { .. })
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn wall(&self) -> SystemTime {
        SystemTime::now()
    }
    fn mono(&self) -> Instant {
        Instant::now()
    }
    fn asleep(&self) -> Option<i128> {
        dybw_peer::asleep()
    }
}

pub struct Agent {
    pub(crate) config: Config,
    pub(crate) home: PathBuf,
    pub(crate) user: User,
    /// The uid every peer must have.
    pub(crate) uid: u32,
    pub(crate) clock: Arc<dyn Clock>,
    /// `[agent] lock_after_sleep_seconds`.
    pub(crate) lock_after_sleep: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) read_timeout: Duration,
    pub(crate) drain_timeout: Duration,
    /// One permit per connection of the main socket, taken before it is accepted: past them, clients wait in the
    /// socket's queue and hold no descriptor here.
    pub(crate) slots: Arc<Semaphore>,
    /// One permit per request served; `lock`, `status` and `agent stop` need none. Fewer than `slots`, and a request that gets
    /// none is refused at once, not kept waiting: so there is always a connection for a `lock` to come in on.
    pub(crate) requests: Semaphore,
    spawn: Spawn,
    /// Who is asking: the peer's invoker, an AI class or nobody we can name.
    pub(crate) resolver: Arc<Resolver>,
    pub(crate) audit: Arc<dyn Audit>,
    /// The SSH agent served next to this one, for `dybw ssh list` and `dybw doctor`.
    pub(crate) ssh: OnceLock<Weak<crate::ssh_agent::SshAgent>>,
    /// Whether this system has the macOS Keychain, which `dybw keychain` needs (ADR 0026); tests set it either way.
    pub(crate) keychain: bool,
    /// Test hook: the guard announces on `.0` that it reached the post-suspend lock, and waits for `.1` first.
    #[cfg(test)]
    pub(crate) lock_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    workers: Mutex<HashMap<String, Arc<Worker>>>,
    /// Held while a suspend is being handled, so a request that arrives meanwhile waits for every lock.
    last_tick: tokio::sync::Mutex<Option<i128>>,
    /// The clocks could not be read at the last look: said in the log when it changes, not at every look.
    blind: AtomicBool,
    pub(crate) stop: Notify,
    /// Set by `shutdown`: no worker starts after it.
    closed: AtomicBool,
}

impl Agent {
    pub fn new(
        config: Config,
        home: PathBuf,
        user: User,
        spawn: Spawn,
        resolver: Arc<Resolver>,
        audit: Arc<dyn Audit>,
    ) -> Agent {
        let clock = Arc::new(SystemClock);
        let last_tick = tokio::sync::Mutex::new(clock.asleep());
        // `Config::load` has checked it.
        let lock_after_sleep = config.lock_after_sleep().unwrap_or(DEFAULT_LOCK_AFTER_SLEEP);
        Agent {
            config,
            home,
            uid: user.uid,
            user,
            clock,
            lock_after_sleep,
            request_timeout: REQUEST_TIMEOUT,
            read_timeout: READ_TIMEOUT,
            drain_timeout: DRAIN_TIMEOUT,
            slots: Arc::new(Semaphore::new(MAX_REQUESTS + SPARE_CONNECTIONS)),
            requests: Semaphore::new(MAX_REQUESTS),
            spawn,
            resolver,
            audit,
            ssh: OnceLock::new(),
            keychain: cfg!(target_os = "macos"),
            #[cfg(test)]
            lock_gate: None,
            workers: Mutex::default(),
            last_tick,
            blind: AtomicBool::new(false),
            stop: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    /// Serve at most `requests` requests at once ([`MAX_REQUESTS`] by default).
    pub fn with_requests(mut self, requests: usize) -> Agent {
        self.slots = Arc::new(Semaphore::new(requests + SPARE_CONNECTIONS));
        self.requests = Semaphore::new(requests);
        self
    }

    /// The live workers; a poisoned lock means a panic elsewhere, and the map is still sound.
    fn live(&self) -> Vec<Arc<Worker>> {
        let workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        workers.values().cloned().collect()
    }

    /// The worker of a profile, started on first use and again after it died (its keys died with it).
    /// `None` once `shutdown` has begun.
    pub(crate) fn worker(&self, profile: &Profile) -> Option<Arc<Worker>> {
        let mut workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        if let Some(w) = workers.get(&profile.name).filter(|w| w.is_alive()) {
            return Some(w.clone());
        }
        let paths = ProfilePaths::with(&self.home, profile);
        let w = Arc::new((self.spawn)(Ctx {
            profile: profile.clone(),
            paths,
            user: self.user.clone(),
            audit: self.audit.clone(),
            clock: self.clock.clone(),
            lock_after_sleep: self.lock_after_sleep,
        }));
        workers.insert(profile.name.clone(), w.clone());
        Some(w)
    }

    /// The live worker of profile `name`, never started for the asking: a profile without one is locked.
    pub(crate) fn running(&self, name: &str) -> Option<Arc<Worker>> {
        let workers = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        workers.get(name).filter(|w| w.is_alive()).cloned()
    }

    #[cfg(test)]
    pub(crate) fn worker_count(&self) -> usize {
        self.workers.lock().map(|w| w.len()).unwrap_or_default()
    }

    /// Answer one request from `who`. Anything not yet served answers `Internal`. `StopAgent` only answers `Done`: the
    /// connection handler notifies the stop once that reply is written.
    ///
    /// A request that reads a value or touches the policy is checked twice against the peer's identity taken at
    /// connect time: here before anything is asked, and in the worker once the user has answered, before anything is
    /// opened or written (a pid reused while the user was being asked must not receive what was granted).
    pub async fn dispatch_for(&self, op: Op, who: &Resolved) -> Reply {
        // Do not wait for the tick: a request right after a wake finds every profile locked. (Past the idle timeout, the
        // worker locks before it looks at the command.)
        self.guard().await;
        tracing::info!(op = kind(&op), "request");
        let sensitive = match &op {
            Op::Get { profile, select, .. } => Some((kind(&op), op_of(&Read::Get(select.clone())).1, profile.clone())),
            Op::History { profile, .. }
            | Op::Code { profile, .. }
            | Op::Add { profile, .. }
            | Op::Edit { profile, .. }
            | Op::Generate { profile, .. }
            | Op::Remove { profile, .. }
            | Op::Purge { profile }
            | Op::Policy { profile, .. } => Some((kind(&op), None, profile.clone())),
            _ => None,
        };
        let logged = sensitive.clone().filter(|_| !matches!(op, Op::Policy { .. })).or_else(|| match &op {
            Op::List { profile, .. } | Op::Search { profile, .. } => Some((kind(&op), None, profile.clone())),
            Op::SshList => Some(("ssh-list", None, None)),
            Op::KeychainList { profile } => Some((kind(&op), None, profile.clone())),
            _ => None,
        });
        // Enrolling or dropping a protector changes how the profile unlocks: a write of the device's state.
        let write = matches!(
            op,
            Op::Add { .. }
                | Op::Edit { .. }
                | Op::Generate { .. }
                | Op::Remove { .. }
                | Op::Purge { .. }
                | Op::UnlockAdd { .. }
                | Op::UnlockRemove { .. }
                | Op::KeychainEnable { .. }
                | Op::KeychainDisable { .. }
        );
        // An AI-class caller reads names and status only: no value, no write, no unlock or login (no prompt is raised
        // on its behalf), no policy, no stop (it could restart the agent under its own environment). An unknown caller
        // writes nothing either. Refused before anything.
        let refused = match &op {
            // Field names are names (ADR 0012); the worker still refuses an AI caller a reprompt item's.
            Op::Get { select: Select::ListFields, .. } => None,
            Op::Get { .. }
            | Op::History { .. }
            | Op::Code { .. }
            | Op::Add { .. }
            | Op::Edit { .. }
            | Op::Generate { .. }
            | Op::Remove { .. }
            | Op::Purge { .. } => sensitive.clone(),
            Op::StopAgent => Some((kind(&op), None, None)),
            Op::Unlock { profile } | Op::Login { profile } => Some((kind(&op), None, profile.clone())),
            Op::UnlockAdd { profile, protector, .. } | Op::UnlockRemove { profile, protector } => {
                let named = crate::worker::offered(protector).map(dybw_core::profile::protector::Protector::name);
                Some((kind(&op), named, profile.clone()))
            }
            Op::Policy { profile, action } => Some((policy_op(action), None, profile.clone())),
            // Turning the Keychain mirror on or off is for a named invoker that is not detached only (ADR 0026).
            Op::KeychainEnable { profile } | Op::KeychainDisable { profile } => {
                Some((kind(&op), None, profile.clone()))
            }
            _ => None,
        };
        let barred = if matches!(op, Op::KeychainEnable { .. } | Op::KeychainDisable { .. }) {
            !crate::keychain::may_switch(&who.caller)
        } else {
            !may_unlock(&who.caller) || (matches!(who.caller, Caller::Unknown { .. }) && write)
        };
        if let Some(s) = refused
            && barred
        {
            return self.deny(who, s, "an AI-class caller asked for a value, a write, a prompt, the policy or a stop, an unknown caller for a write, or other than an attached named invoker to switch the Keychain mirror: denied");
        }
        if let Some(s) = sensitive.clone()
            && !self.resolver.recheck(who)
        {
            return self.deny(who, s, "the caller changed while it was being served: denied");
        }
        // The worker checks the peer again once the user has answered, right before it opens anything; and once more
        // here, right before a value is handed back to be written.
        let reply = self.serve(op, who).await;
        let holds_value = matches!(
            reply,
            Reply::Value { .. }
                | Reply::Code { .. }
                | Reply::Full { .. }
                | Reply::Raw { .. }
                | Reply::RbwItem { .. }
                | Reply::FieldNames { .. }
                | Reply::History { .. }
        );
        if let Some(s) = sensitive
            && holds_value
            && !self.resolver.recheck(who)
        {
            return self.deny(who, s, "the caller changed while it was being served: denied");
        }
        self.log_unvetted(who, logged, &reply);
        reply
    }

    /// Audit and answer `Denied` for a sensitive request.
    fn deny(
        &self,
        who: &Resolved,
        (op, what, profile): (&'static str, Option<&'static str>, Option<String>),
        why: &str,
    ) -> Reply {
        tracing::warn!(op, "{why}");
        let profile = self.config.profile(profile.as_deref()).map(|p| p.name).unwrap_or_default();
        self.audit.record(AuditEvent {
            time: SystemTime::now(),
            profile,
            caller: who.caller.clone(),
            op,
            kind: what,
            item: None,
            verdict: Verdict::Denied,
            ssh: None,
            channel: None,
            keychain: None,
        });
        Reply::Error { error: AgentError::Denied }
    }

    /// Every read request of an AI-class or unknown caller leaves a line, also the ones that never reach a decision
    /// (a lookup that failed, a list): `listed`, or `failed` with no needle and no candidates. Decisions on a value
    /// are already recorded by the worker; invoker-class requests are recorded only as decisions.
    fn log_unvetted(
        &self,
        who: &Resolved,
        request: Option<(&'static str, Option<&'static str>, Option<String>)>,
        reply: &Reply,
    ) {
        let Some((op, kind, profile)) = request else { return };
        if !matches!(who.caller, Caller::Ai { .. } | Caller::Unknown { .. }) {
            return;
        }
        let verdict = match reply {
            Reply::Items { .. } | Reply::SshKeys { .. } | Reply::Keychain { .. } => Verdict::Listed,
            Reply::Error { error } if !matches!(error, AgentError::Denied | AgentError::Prompt) => Verdict::Failed,
            _ => return,
        };
        let profile = self.config.profile(profile.as_deref()).map(|p| p.name).unwrap_or_default();
        self.audit.record(AuditEvent {
            time: SystemTime::now(),
            profile,
            caller: who.caller.clone(),
            op,
            kind,
            item: None,
            verdict,
            ssh: None,
            channel: None,
            keychain: None,
        });
    }

    async fn serve(&self, op: Op, who: &Resolved) -> Reply {
        let caller = || who.caller.clone();
        let ai = !may_unlock(&who.caller);
        let (resolver, resolved) = (self.resolver.clone(), who.clone());
        let still = || {
            Recheck::new({
                let (resolver, resolved) = (resolver.clone(), resolved.clone());
                move || resolver.recheck(&resolved)
            })
        };
        match op {
            Op::StopAgent => Reply::Done,
            Op::Status { profile } => self.on_profile(profile.as_deref(), Cmd::Status).await,
            Op::Login { profile } => self.on_profile(profile.as_deref(), Cmd::Login { caller: caller() }).await,
            Op::Unlock { profile } => self.on_profile(profile.as_deref(), Cmd::Unlock { caller: caller() }).await,
            Op::UnlockAdd { profile, protector, any, watch } => {
                let cmd = Cmd::UnlockAdd { protector, any, watch, caller: caller(), still: still() };
                self.on_profile(profile.as_deref(), cmd).await
            }
            Op::UnlockRemove { profile, protector } => {
                self.on_profile(profile.as_deref(), Cmd::UnlockRemove { protector, caller: caller() }).await
            }
            // Names and counts only, as `status` (ADR 0012): open to every class.
            // An AI-class caller gets the names only, not how many tries are left.
            Op::UnlockList { profile } => self.on_profile(profile.as_deref(), Cmd::Protectors { names_only: ai }).await,
            Op::KeychainEnable { .. } | Op::KeychainDisable { .. } | Op::KeychainList { .. } if !self.keychain => {
                Reply::Error { error: AgentError::MacOsOnly }
            }
            Op::KeychainEnable { profile } => {
                self.on_profile(profile.as_deref(), Cmd::KeychainEnable { caller: caller() }).await
            }
            Op::KeychainDisable { profile } => {
                self.on_profile(profile.as_deref(), Cmd::KeychainDisable { caller: caller() }).await
            }
            // Open to every class, as `status` (ADR 0012); an AI-class or unknown caller (which may be an AI agent)
            // gets the services and ids only.
            Op::KeychainList { profile } => {
                let unknown = matches!(who.caller, Caller::Unknown { .. });
                let (out, listing) = oneshot::channel();
                match (
                    self.on_profile(profile.as_deref(), Cmd::KeychainList { names_only: ai || unknown, out }).await,
                    listing.await,
                ) {
                    (Reply::Done, Ok(listing)) => keychain_reply(listing),
                    (other, _) => other,
                }
            }
            Op::Sync { target: Target::Profile(name) } => self.on_unlocked(Some(&name), Cmd::Sync, &who.caller).await,
            Op::Sync { target: Target::All } => self.sync_all().await,
            Op::Lock { target: Target::Profile(name) } => self.on_profile(Some(&name), Cmd::Lock).await,
            Op::Lock { target: Target::All } => {
                self.each(|| Cmd::Lock).await;
                Reply::Done
            }
            // An AI-class caller sees names and ids only (ADR 0012): never a login's URIs.
            Op::List { profile, mut fields, folder } => {
                fields.retain(|f| !ai || *f != Field::Uri);
                self.on_unlocked(profile.as_deref(), Cmd::List { fields, folder }, &who.caller).await
            }
            Op::Search { profile, term, folder, mut fields } => {
                fields.retain(|f| !ai || *f != Field::Uri);
                self.on_unlocked(profile.as_deref(), Cmd::Search { term, folder, fields }, &who.caller).await
            }
            Op::Get { profile, needle, user, folder, ignorecase, select, rbw } => {
                let find = Lookup { needle, user, folder, ignorecase };
                let rbw = rbw.then(|| Now(self.clock.clone()));
                let cmd = Cmd::Get { find, select, rbw, caller: caller(), still: still() };
                self.on_unlocked(profile.as_deref(), cmd, &who.caller).await
            }
            Op::History { profile, needle, user, folder, ignorecase } => {
                let find = Lookup { needle, user, folder, ignorecase };
                self.on_unlocked(
                    profile.as_deref(),
                    Cmd::History { find, caller: caller(), still: still() },
                    &who.caller,
                )
                .await
            }
            Op::Code { profile, needle, user, folder, ignorecase, next } => {
                let find = Lookup { needle, user, folder, ignorecase };
                let cmd = Cmd::Code { find, next, now: Now(self.clock.clone()), caller: caller(), still: still() };
                self.on_unlocked(profile.as_deref(), cmd, &who.caller).await
            }
            Op::Add { profile, name, user, uris, folder, ask, password, notes } => {
                let given = given(password, notes);
                let write = Write::Add { name, user, uris, folder, ask, generate: None, given };
                self.on_unlocked(
                    profile.as_deref(),
                    Cmd::Write { write, caller: caller(), still: still() },
                    &who.caller,
                )
                .await
            }
            Op::Generate { profile, name, user, uris, folder, length, charset } => {
                let generate = Some((charset, length));
                let write = Write::Add { name, user, uris, folder, ask: vec![], generate, given: vec![] };
                self.on_unlocked(
                    profile.as_deref(),
                    Cmd::Write { write, caller: caller(), still: still() },
                    &who.caller,
                )
                .await
            }
            Op::Edit { profile, needle, user, folder, ask, ignorecase, password, notes, text } => {
                let find = Lookup { needle, user, folder, ignorecase };
                let write = Write::Edit { find, ask, given: given(password, notes), text };
                self.on_unlocked(
                    profile.as_deref(),
                    Cmd::Write { write, caller: caller(), still: still() },
                    &who.caller,
                )
                .await
            }
            Op::Remove { profile, needle, user, folder, ignorecase } => {
                let write = Write::Remove { find: Lookup { needle, user, folder, ignorecase } };
                self.on_unlocked(
                    profile.as_deref(),
                    Cmd::Write { write, caller: caller(), still: still() },
                    &who.caller,
                )
                .await
            }
            // No unlock: the copy is deleted whether or not the profile is unlocked.
            Op::Purge { profile } => {
                self.on_profile(profile.as_deref(), Cmd::Purge { caller: caller(), still: still() }).await
            }
            // The policy needs no unlocked vault.
            Op::Policy { profile, action } => {
                self.on_profile(profile.as_deref(), Cmd::Policy { action, caller: caller(), still: still() }).await
            }
            // Names and fingerprints only, as `list` (ADR 0012): open to every class, and no unlock.
            Op::SshList => match self.ssh.get().and_then(Weak::upgrade) {
                Some(ssh) => ssh.listing().await,
                None => Reply::Error { error: AgentError::Internal },
            },
            _ => Reply::Error { error: AgentError::Internal },
        }
    }

    /// Test only: a request from the stock invoker ([`testing::invoker`]).
    #[cfg(test)]
    pub(crate) async fn dispatch(&self, op: Op) -> Reply {
        self.dispatch_as(op, testing::invoker()).await
    }

    /// Test only: a request from `caller`, whose peer is the fake tree's.
    #[cfg(test)]
    pub(crate) async fn dispatch_as(&self, op: Op, caller: crate::caller::Caller) -> Reply {
        self.dispatch_for(op, &Resolved::fixed(caller, testing::peer())).await
    }

    /// Test only: how many items the profile's worker has opened.
    #[cfg(test)]
    pub(crate) async fn opens(&self, profile: &str) -> usize {
        self.count(profile, Cmd::Opens).await
    }

    /// Test only: what the counter `cmd` of the profile's worker says.
    #[cfg(test)]
    pub(crate) async fn count(&self, profile: &str, cmd: Cmd) -> usize {
        let Reply::Value { value } = self.on_profile(Some(profile), cmd).await else { return usize::MAX };
        value.expose().parse().unwrap_or(usize::MAX)
    }

    pub(crate) async fn on_profile(&self, name: Option<&str>, cmd: Cmd) -> Reply {
        match self.config.profile(name) {
            Ok(profile) => match self.worker(&profile) {
                Some(worker) => worker.call(cmd, self.clock.mono()).await,
                None => Reply::Error { error: AgentError::Internal },
            },
            Err(e) => {
                // The text names the file and the key, never a value.
                tracing::warn!("{e:#}");
                Reply::Error { error: AgentError::Config }
            }
        }
    }

    /// Unlock profile `name` for an SSH signature asked by `caller` (profiles §8): the worker starts if it must, and
    /// its question names the client (`why`). Whether it is unlocked now.
    pub(crate) async fn ssh_unlock(&self, name: &str, caller: Caller, why: String) -> bool {
        self.on_profile(Some(name), Cmd::SshUnlock { caller, why }).await == Reply::Done
    }

    /// Unlock on first need (profiles.md section 4): the same flow as `dybw unlock`, then `cmd`. A failed or cancelled
    /// unlock is the answer, so nothing after it (lookup, confirmation, opening) runs. Never for an AI-class caller
    /// (`ai`): no master-password prompt is raised on its behalf, a locked profile answers `Locked`.
    async fn on_unlocked(&self, name: Option<&str>, cmd: Cmd, caller: &Caller) -> Reply {
        if !may_unlock(caller) {
            return self.on_profile(name, cmd).await;
        }
        match self.on_profile(name, Cmd::Unlock { caller: caller.clone() }).await {
            Reply::Done => self.on_profile(name, cmd).await,
            failed => failed,
        }
    }

    /// Sync every profile that is unlocked; a locked one has nothing to sync. The first real failure is the answer.
    async fn sync_all(&self) -> Reply {
        let mut first = Reply::Done;
        for w in self.live() {
            match w.call(Cmd::Sync, self.clock.mono()).await {
                Reply::Error { error: AgentError::Locked } | Reply::Done => {}
                failed if first == Reply::Done => first = failed,
                _ => {}
            }
        }
        first
    }

    /// Queue `cmd` on every live worker at once: a busy one delays no other.
    fn post_each(&self, cmd: impl Fn() -> Cmd) -> Vec<oneshot::Receiver<Reply>> {
        self.live().iter().map(|w| w.post(cmd(), self.clock.mono())).collect()
    }

    /// [`Agent::post_each`], and wait for them all.
    pub(crate) async fn each(&self, cmd: impl Fn() -> Cmd) {
        for done in self.post_each(cmd) {
            let _ = done.await;
        }
    }

    /// The 30 s tick: [`Agent::guard`], then lock the profiles idle past their timeout. Not waited for: a worker busy
    /// now must not hold up the next tick of the others.
    pub async fn tick(&self) {
        self.guard().await;
        drop(self.post_each(|| Cmd::IdleCheck));
    }

    /// Lock everything after a suspend ([`slept`] since the last check). Runs on every tick
    /// and before every request. The idle timeout is the worker's own check, before each command.
    pub(crate) async fn guard(&self) {
        let mut last = self.last_tick.lock().await;
        let now = self.clock.asleep();
        let blind = now.is_none();
        if self.blind.swap(blind, Ordering::SeqCst) != blind {
            let state = if blind { "cannot be read: every profile stays locked" } else { "can be read again" };
            tracing::warn!("the clocks that tell a sleep {state}");
        }
        let before = std::mem::replace(&mut *last, now);
        if slept(before, now, self.lock_after_sleep) {
            if before != now {
                tracing::info!("suspend detected, locking every profile");
            }
            #[cfg(test)]
            if let Some((reached, release)) = &self.lock_gate {
                reached.notify_one();
                release.notified().await;
            }
            self.each(|| Cmd::Lock).await;
        }
    }

    /// Lock every profile and end its thread, so the keys are gone when this returns.
    pub async fn shutdown(&self) {
        let workers = {
            let mut map = self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            self.closed.store(true, Ordering::SeqCst);
            std::mem::take(&mut *map)
        };
        // Together, so the bound on each stop is the bound on all of them.
        let mut stops = JoinSet::new();
        for w in workers.into_values() {
            let now = self.clock.mono();
            stops.spawn(async move { w.stop(now).await });
        }
        while stops.join_next().await.is_some() {}
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
pub(crate) mod testing {
    use super::*;
    use crate::credentials::Credentials;
    use crate::host::fake::{Answer, FakeHost, PASSWORD};
    use crate::policy::Audit;
    use crate::worker::Worker;
    use zeroize::Zeroizing;

    /// The clocks start at the real now and move only when told to: wall, monotonic, time slept.
    pub struct FakeClock(Mutex<(SystemTime, Instant, Option<i128>)>);

    impl FakeClock {
        /// `real` time goes by, of which the machine is awake for `mono`.
        pub fn advance(&self, real: Duration, mono: Duration) {
            let mut t = self.0.lock().unwrap();
            let slept = (real - mono).as_nanos() as i128;
            *t = (t.0 + real, t.1 + mono, t.2.map(|a| a + slept));
        }

        pub fn set_asleep(&self, asleep: Option<i128>) {
            self.0.lock().unwrap().2 = asleep;
        }

        /// Someone sets the time: no time goes by.
        pub fn set_wall(&self, wall: SystemTime) {
            self.0.lock().unwrap().0 = wall;
        }
    }

    impl Clock for FakeClock {
        fn wall(&self) -> SystemTime {
            self.0.lock().unwrap().0
        }
        fn mono(&self) -> Instant {
            self.0.lock().unwrap().1
        }
        fn asleep(&self) -> Option<i128> {
            self.0.lock().unwrap().2
        }
    }

    /// What this thread logs from now on goes to `<dir>/log`, until the guard is dropped.
    pub fn log_to(dir: &std::path::Path) -> tracing::subscriber::DefaultGuard {
        // With only one subscriber alive, tracing asks the current thread whether a new log line is wanted: another test's
        // thread that gets there first would switch it off for this one too.
        static SECOND: std::sync::LazyLock<tracing::Dispatch> =
            std::sync::LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        std::sync::LazyLock::force(&SECOND);
        let file = Arc::new(std::fs::File::create(dir.join("log")).unwrap());
        tracing::subscriber::set_default(tracing_subscriber::fmt().with_ansi(false).with_writer(file).finish())
    }

    /// Every profile has the vector's email, since it is the salt of the vector's master key.
    pub const CONFIG: &str = "default = \"work\"\n\
        [profiles.work]\nserver_url = \"https://w.example.org\"\nemail = \"pbkdf2@vectors.invalid\"\nlock_timeout_minutes = 5\n\
        [profiles.home]\nserver_url = \"https://h.example.org\"\nemail = \"pbkdf2@vectors.invalid\"\nlock_timeout_minutes = 0\n\
        [profiles.fast]\nserver_url = \"https://f.example.org\"\nemail = \"pbkdf2@vectors.invalid\"\nlock_timeout_minutes = 0\nsync_interval_seconds = 1\n\
        [profiles.org]\nserver_url = \"https://o.example.org\"\nemail = \"org@vectors.invalid\"\n\
        [profiles.pw]\nserver_url = \"https://p.example.org\"\nemail = \"pbkdf2@vectors.invalid\"\nauth = \"password\"\n\
        [profiles.plain]\nserver_url = \"http://plain.example.org\"\nemail = \"pbkdf2@vectors.invalid\"\n";

    pub fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// The stock caller: a named script run by a named program, so it can be remembered.
    pub fn invoker() -> crate::caller::Caller {
        crate::caller::Caller::Invoker {
            exe: "/usr/local/bin/mytool".into(),
            script: Some("/opt/scripts/backup.sh".into()),
            hash: "h1".into(),
            relative: false,
            at: crate::caller::At::default(),
        }
    }

    /// The `dybw` process every fake connection comes from.
    pub fn peer() -> dybw_peer::Peer {
        dybw_peer::Peer { pid: 100, uid: me(), token: dybw_peer::Token::plain(0, 100) }
    }

    /// Records every decision.
    #[derive(Default)]
    pub struct Recorder(Mutex<Vec<AuditEvent>>);

    impl Recorder {
        pub fn events(&self) -> Vec<AuditEvent> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Audit for Recorder {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    pub struct Rig {
        pub agent: Arc<Agent>,
        pub clock: Arc<FakeClock>,
        pub host: FakeHost,
        /// The process table the resolver reads: `peer()` is in it.
        pub tree: Arc<dybw_peer::Fake>,
        pub audit: Arc<Recorder>,
    }

    /// An agent over [`CONFIG`], with the fake clock, the scripted host, a fake process table and every path under
    /// `dir`.
    pub fn rig(dir: &std::path::Path) -> Rig {
        rig_with(dir, |tree| tree)
    }

    /// `rig` with the resolver reading the process table through `wrap`.
    pub fn rig_with(
        dir: &std::path::Path,
        wrap: impl FnOnce(Arc<dybw_peer::Fake>) -> Arc<dyn dybw_peer::ProcessSource>,
    ) -> Rig {
        rig_on(dir, CONFIG, wrap)
    }

    /// `rig_with` over another config.
    pub fn rig_on(
        dir: &std::path::Path,
        config: &str,
        wrap: impl FnOnce(Arc<dybw_peer::Fake>) -> Arc<dyn dybw_peer::ProcessSource>,
    ) -> Rig {
        let file = dir.join("config.toml");
        std::fs::write(&file, config).unwrap();
        let host = FakeHost::new();
        let spawn: Spawn = Box::new({
            let host = host.clone();
            move |ctx| Worker::spawn(host.clone(), ctx)
        });
        let tree = Arc::new(dybw_peer::Fake::default());
        tree.set_peer(peer());
        tree.add(100, process(100));
        let resolver = Arc::new(Resolver::new(wrap(tree.clone()), crate::caller::Harnesses::default()));
        let audit = Arc::new(Recorder::default());
        let user = User { uid: me(), groups: None };
        let config = Config::load(&file).unwrap();
        let mut agent = Agent::new(config, dir.to_owned(), user, spawn, resolver, audit.clone());
        let clock = Arc::new(FakeClock(Mutex::new((SystemTime::now(), Instant::now(), SystemClock.asleep()))));
        agent.clock = clock.clone();
        agent.keychain = true;
        Rig { agent: Arc::new(agent), clock, host, tree, audit }
    }

    /// The process `peer()` names, started as `start`.
    pub fn process(start: u64) -> dybw_peer::Process {
        dybw_peer::Process {
            exe: "/usr/local/bin/dybw".into(),
            ppid: 1,
            start,
            image: Vec::new(),
            argv: None,
            env: None,
            cwd: None,
            started: None,
            exe_uuid: None,
            args: dybw_peer::Args::Visible,
        }
    }

    pub fn agent_world(dir: &std::path::Path) -> (Arc<Agent>, Arc<FakeClock>, FakeHost) {
        let Rig { agent, clock, host, .. } = rig(dir);
        (agent, clock, host)
    }

    pub fn agent(dir: &std::path::Path) -> (Arc<Agent>, Arc<FakeClock>) {
        let (agent, clock, _) = agent_world(dir);
        (agent, clock)
    }

    /// The stored API key of a profile, as `dybw login` leaves it.
    pub fn seed_credentials(agent: &Agent, profile: &str) {
        let p = agent.config.profile(Some(profile)).unwrap();
        let paths = ProfilePaths::with(&agent.home, &p);
        let creds = Credentials {
            identity_origin: dybw_core::api::origin_of(&p.server_url).unwrap(),
            client_id: "user.0000".into(),
            client_secret: Zeroizing::new("secret".into()),
        };
        creds.store(&paths.credentials).unwrap();
    }

    /// Log in (the key file), then unlock with the vector's master password.
    pub async fn unlock(agent: &Agent, host: &FakeHost, profile: &str) {
        seed_credentials(agent, profile);
        host.answer(Answer::Text(PASSWORD));
        let reply = agent.dispatch(Op::Unlock { profile: Some(profile.into()) }).await;
        assert_eq!(reply, Reply::Done);
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::host::fake::FakeHost;
    use dybw_proto::ProfileStatus;
    use tokio::sync::Notify;
    use zeroize::Zeroizing;

    const MIN: Duration = Duration::from_secs(60);

    async fn unlocked(agent: &Agent, profile: &str) -> bool {
        let status = agent.dispatch(Op::Status { profile: Some(profile.into()) }).await;
        format!("{status:?}").contains("unlocked: true")
    }

    async fn install(agent: &Agent, host: &FakeHost, profile: &str) {
        unlock(agent, host, profile).await;
        assert!(unlocked(agent, profile).await);
    }

    #[tokio::test]
    async fn status_names_the_profile_and_sees_the_credentials_file() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _) = agent(dir.path());
        assert_eq!(agent.worker_count(), 0, "workers start on first use");
        let status = agent.dispatch(Op::Status { profile: None }).await;
        assert_eq!(
            status,
            Reply::Status {
                agent_version: env!("CARGO_PKG_VERSION").into(),
                profiles: vec![ProfileStatus {
                    profile: "work".into(),
                    logged_in: false,
                    unlocked: false,
                    last_sync: None,
                    protectors: vec![],
                    login_handover: None,
                }],
            }
        );
        assert_eq!(agent.worker_count(), 1);
        seed_credentials(&agent, "work");
        let status = agent.dispatch(Op::Status { profile: Some("work".into()) }).await;
        assert!(format!("{status:?}").contains("logged_in: true"));
    }

    #[tokio::test]
    async fn config_errors_unserved_ops_and_stop_are_answered() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _) = agent(dir.path());
        let nope = Op::Status { profile: Some("nope".into()) };
        assert_eq!(agent.dispatch(nope).await, Reply::Error { error: AgentError::Config });
        assert_eq!(agent.dispatch(Op::Unknown).await, Reply::Error { error: AgentError::Internal });
        assert_eq!(agent.dispatch(Op::StopAgent).await, Reply::Done);
        // Only the connection handler stops the agent, after the reply is written.
        let stopped = tokio::time::timeout(Duration::from_millis(50), agent.stop.notified()).await;
        assert!(stopped.is_err(), "dispatch must not notify the stop itself");
    }

    #[test]
    fn the_log_names_the_kind_of_an_op_and_never_its_contents() {
        let ops = [
            Op::Status { profile: None },
            Op::Login { profile: None },
            Op::Unlock { profile: None },
            Op::Lock { target: Target::All },
            Op::Sync { target: Target::All },
            Op::List { profile: None, fields: vec![], folder: None },
            Op::Search { profile: None, term: "t".into(), folder: None, fields: vec![] },
            Op::Get {
                profile: None,
                needle: "n".into(),
                user: None,
                folder: None,
                ignorecase: false,
                select: dybw_proto::Select::Password,
                rbw: false,
            },
            Op::History { profile: None, needle: "n".into(), user: None, folder: None, ignorecase: false },
            Op::Code { profile: None, needle: "n".into(), user: None, folder: None, ignorecase: false, next: false },
            Op::Add {
                profile: None,
                name: "n".into(),
                user: None,
                uris: vec![],
                folder: None,
                ask: vec![],
                password: None,
                notes: None,
            },
            Op::Edit {
                profile: None,
                needle: "n".into(),
                user: None,
                folder: None,
                ask: vec![],
                ignorecase: false,
                password: None,
                notes: None,
                text: None,
            },
            Op::Generate {
                profile: None,
                name: "n".into(),
                user: None,
                uris: vec![],
                folder: None,
                length: 8,
                charset: dybw_proto::Charset::All,
            },
            Op::Remove { profile: None, needle: "n".into(), user: None, folder: None, ignorecase: false },
            Op::Purge { profile: None },
            Op::SshList,
            Op::UnlockAdd { profile: None, protector: "pin".into(), any: false, watch: false },
            Op::UnlockRemove { profile: None, protector: "pin".into() },
            Op::UnlockList { profile: None },
            Op::KeychainEnable { profile: None },
            Op::KeychainDisable { profile: None },
            Op::KeychainList { profile: None },
            Op::StopAgent,
            Op::Unknown,
        ];
        let kinds: Vec<_> = ops.iter().map(kind).collect();
        assert_eq!(
            kinds,
            [
                "status",
                "login",
                "unlock",
                "lock",
                "sync",
                "list",
                "search",
                "get",
                "history",
                "code",
                "add",
                "edit",
                "generate",
                "remove",
                "purge",
                "ssh_list",
                "unlock-add",
                "unlock-remove",
                "unlock-list",
                "keychain-enable",
                "keychain-disable",
                "keychain-list",
                "stop_agent",
                "other"
            ]
        );
    }

    #[tokio::test]
    async fn lock_wipes_one_profile_or_all() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        assert_eq!(agent.dispatch(Op::Lock { target: Target::Profile("work".into()) }).await, Reply::Done);
        assert!(!unlocked(&agent, "work").await && unlocked(&agent, "home").await);
        install(&agent, &host, "work").await;
        assert_eq!(agent.dispatch(Op::Lock { target: Target::All }).await, Reply::Done);
        assert!(!unlocked(&agent, "work").await && !unlocked(&agent, "home").await);
    }

    #[tokio::test]
    async fn a_profile_idle_past_its_timeout_locks_and_a_never_profile_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await; // 5 minutes
        install(&agent, &host, "home").await; // never
        clock.advance(4 * MIN, 4 * MIN);
        agent.tick().await;
        assert!(unlocked(&agent, "work").await, "not idle long enough");
        clock.advance(2 * MIN, 2 * MIN);
        agent.tick().await;
        assert!(!unlocked(&agent, "work").await, "idle for 6 minutes");
        assert!(unlocked(&agent, "home").await, "timeout 0 never locks");
    }

    #[tokio::test]
    async fn a_request_restarts_the_idle_clock_but_status_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        clock.advance(4 * MIN, 4 * MIN);
        // An unlock of an unlocked profile asks nothing and is a use of it, at minute 4.
        assert_eq!(agent.dispatch(Op::Unlock { profile: Some("work".into()) }).await, Reply::Done);
        clock.advance(2 * MIN, 2 * MIN);
        assert!(unlocked(&agent, "work").await, "used 2 minutes ago");
        // Nor is a Keychain listing.
        let list = agent.dispatch(Op::KeychainList { profile: Some("work".into()) }).await;
        assert!(matches!(list, Reply::Keychain { .. }), "{list:?}");
        clock.advance(4 * MIN, 4 * MIN);
        assert!(
            !unlocked(&agent, "work").await,
            "10 minutes in, 6 since the use: the status and listing at minute 6 were no use"
        );
    }

    #[tokio::test]
    async fn a_request_past_the_idle_timeout_finds_the_profile_locked_without_a_tick() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        clock.advance(6 * MIN, 6 * MIN);
        // No tick ran: the request itself triggers the check, before the worker command.
        assert!(!unlocked(&agent, "work").await);
    }

    /// Whether the worker holds an open vault, asked at the time `then`, before any timeout: the question itself locks
    /// nothing.
    async fn open(agent: &Agent, profile: &str, then: Instant) -> bool {
        let status = agent.running(profile).unwrap().call(Cmd::Status, then).await;
        format!("{status:?}").contains("unlocked: true")
    }

    #[tokio::test]
    async fn an_expired_profile_locks_before_any_command_is_looked_at() {
        use crate::worker::Token;
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        let (caller, still) = (invoker, || Recheck::new(|| true));
        let find = || Lookup { needle: "x".into(), user: None, folder: None, ignorecase: false };
        let key = || crate::ssh::Key { id: "k".into(), name: "n".into(), fingerprint: "f".into(), blob: vec![] };
        let sign = || crate::ssh_agent::SignContext {
            profile: "work".into(),
            data: crate::ssh_agent::Data::Other,
            bound: None,
            bind_refused: false,
            client: crate::caller::Programs::default(),
        };
        let cmds = [
            Cmd::Status,
            Cmd::IdleCheck,
            Cmd::Protectors { names_only: true },
            Cmd::List { fields: vec![], folder: None },
            Cmd::Search { term: "x".into(), folder: None, fields: vec![] },
            Cmd::Get { find: find(), select: Select::Password, rbw: None, caller: caller(), still: still() },
            Cmd::History { find: find(), caller: caller(), still: still() },
            Cmd::Code { find: find(), next: false, now: Now(clock.clone()), caller: caller(), still: still() },
            Cmd::Write { write: Write::Remove { find: find() }, caller: caller(), still: still() },
            Cmd::Sync,
            Cmd::Unlock { caller: caller() },
            Cmd::SshUnlock { caller: caller(), why: "w".into() },
            Cmd::SshConfirm { caller: caller(), key: key(), ctx: sign() },
            Cmd::SshKeys(oneshot::channel().0),
            Cmd::SshSign { id: "k".into(), blob: vec![], data: vec![], flags: 0, out: oneshot::channel().0 },
            Cmd::LoginToken { token: Token(Zeroizing::new(vec![])), old: None },
            Cmd::KeychainEnable { caller: caller() },
            Cmd::KeychainList { names_only: false, out: oneshot::channel().0 },
        ];
        for cmd in cmds {
            let name = format!("{cmd:?}");
            install(&agent, &host, "work").await;
            let opened = clock.mono();
            clock.advance(6 * MIN, 6 * MIN);
            let needs_vault = matches!(
                cmd,
                Cmd::List { .. }
                    | Cmd::Search { .. }
                    | Cmd::Get { .. }
                    | Cmd::History { .. }
                    | Cmd::Code { .. }
                    | Cmd::Write { .. }
                    | Cmd::Sync
                    | Cmd::SshConfirm { .. }
            );
            let reply = agent.running("work").unwrap().call(cmd, clock.mono()).await;
            assert!(!open(&agent, "work", opened).await, "{name}");
            assert_eq!(needs_vault, reply == Reply::Error { error: AgentError::Locked }, "{name}: {reply:?}");
        }
        assert!(host.world().confirmed.is_empty(), "nothing was asked about an item");
    }

    #[tokio::test]
    async fn an_expired_profile_is_locked_not_synced_when_its_periodic_sync_is_due() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        seed_credentials(&agent, "fast");
        let mut profile = agent.config.profile(Some("fast")).unwrap(); // synced every second
        profile.lock_timeout = Duration::from_millis(1);
        let paths = ProfilePaths::with(&agent.home, &profile);
        let (user, audit) = (agent.user.clone(), agent.audit.clone());
        let lock_after_sleep = agent.lock_after_sleep;
        let ctx = Ctx { profile, paths, user, audit, clock: clock.clone(), lock_after_sleep };
        let worker = Worker::spawn(host.clone(), ctx);
        host.answer(crate::host::fake::Answer::Text(crate::host::fake::PASSWORD));
        // Expired from the start, so whenever the first periodic sync is due.
        let then = clock.mono();
        clock.advance(Duration::from_millis(5), Duration::from_millis(5));
        assert_eq!(worker.call(Cmd::Unlock { caller: invoker() }, then).await, Reply::Done);
        let syncs = || host.world().count("excludeDomains=true");
        let synced = syncs();
        assert!(synced > 0);
        // Asked at the time of the unlock, a status locks nothing itself.
        let open = async || {
            tokio::time::sleep(Duration::from_millis(20)).await;
            format!("{:?}", worker.call(Cmd::Status, then).await).contains("unlocked: true")
        };
        let locked = async { while open().await {} };
        tokio::time::timeout(Duration::from_secs(20), locked).await.unwrap();
        assert_eq!(syncs(), synced);
        worker.stop(then).await;
    }

    #[tokio::test]
    async fn a_profile_the_machine_slept_with_is_locked_not_synced_when_its_periodic_sync_is_due() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "fast").await; // synced every second, never idle
        let syncs = || host.world().count("excludeDomains=true");
        // From here on no message comes, and so no other check: only the periodic sync's.
        clock.advance(60 * MIN, Duration::from_secs(1));
        // One that began before may still end.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let synced = syncs();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(syncs(), synced);
    }

    #[tokio::test]
    async fn an_unlock_answered_after_the_machine_slept_is_not_said_to_be_open() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        seed_credentials(&agent, "work");
        host.answer(crate::host::fake::Answer::HeldText(crate::host::fake::PASSWORD));
        let pending = tokio::spawn({
            let agent = agent.clone();
            async move { agent.dispatch(Op::Unlock { profile: Some("work".into()) }).await }
        });
        crate::read_tests::until(|| host.world().asked.len() == 1).await;
        clock.advance(60 * MIN, Duration::from_secs(1));
        host.world().release.notify_one();
        assert_eq!(pending.await.unwrap(), Reply::Error { error: AgentError::Locked });
        assert!(!unlocked(&agent, "work").await);
        // Asked again, it opens and stays open.
        install(&agent, &host, "work").await;
        assert!(unlocked(&agent, "work").await);
    }

    #[tokio::test]
    async fn the_tick_locks_an_idle_profile_nobody_asks_about() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        let opened = clock.mono();
        clock.advance(6 * MIN, 6 * MIN);
        assert!(open(&agent, "work", opened).await, "no message came since");
        agent.tick().await;
        assert!(!open(&agent, "work", opened).await);
    }

    #[tokio::test]
    async fn a_busy_worker_delays_no_other_profile() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        let opened = clock.mono();
        let (free, busy) = std::sync::mpsc::channel();
        let _busy = agent.running("home").unwrap().post(Cmd::Block(busy), opened);
        let soon = Duration::from_secs(5);
        assert!(tokio::time::timeout(soon, unlocked(&agent, "work")).await.unwrap());
        // Nor does a tick, or the one after it, wait for the busy worker.
        clock.advance(6 * MIN, 6 * MIN);
        tokio::time::timeout(soon, async { (agent.tick().await, agent.tick().await) }).await.unwrap();
        assert!(!tokio::time::timeout(soon, open(&agent, "work", opened)).await.unwrap(), "locked by the tick");
        // After a wake a request is served only once every worker has locked; the free one has at once.
        install(&agent, &host, "work").await;
        let opened = clock.mono();
        clock.advance(60 * MIN, Duration::from_secs(30));
        let asked = tokio::spawn({
            let agent = agent.clone();
            async move { unlocked(&agent, "work").await }
        });
        // The lock does not queue behind the busy worker.
        tokio::time::timeout(soon, async { while open(&agent, "work", opened).await {} }).await.unwrap();
        assert!(!asked.is_finished(), "the request waits for the busy worker's lock");
        free.send(()).unwrap();
        assert!(!asked.await.unwrap());
        assert!(!unlocked(&agent, "home").await);
    }

    #[tokio::test]
    async fn a_request_right_after_a_wake_finds_every_profile_locked_without_a_tick() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        clock.advance(60 * MIN, Duration::from_secs(30));
        assert!(!unlocked(&agent, "work").await);
        assert!(!unlocked(&agent, "home").await, "a profile that never idles locks on a suspend too");
    }

    #[tokio::test]
    async fn a_request_arriving_while_a_wake_is_being_locked_waits_for_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (mut agent, clock, host) = agent_world(dir.path());
        let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        Arc::get_mut(&mut agent).unwrap().lock_gate = Some((reached.clone(), release.clone()));
        install(&agent, &host, "home").await;
        clock.advance(60 * MIN, Duration::from_secs(30));
        // A finds the jump and stops at the gate, before the lock is done; B comes in meanwhile.
        let a = tokio::spawn({
            let agent = agent.clone();
            async move { unlocked(&agent, "home").await }
        });
        reached.notified().await;
        let b = tokio::spawn({
            let agent = agent.clone();
            async move { unlocked(&agent, "home").await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!b.is_finished(), "B must wait for A's lock, not slip past and see the open vault");
        release.notify_one();
        assert!(!a.await.unwrap() && !b.await.unwrap());
    }

    #[tokio::test]
    async fn a_sleep_locks_every_profile_whatever_the_time_is_set_to() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        // The longest nap let pass changes nothing, nor does setting the time, forward or back.
        clock.advance(agent.lock_after_sleep + Duration::from_secs(30), Duration::from_secs(30));
        agent.tick().await;
        clock.set_wall(clock.wall() + 600 * MIN);
        agent.tick().await;
        assert!(unlocked(&agent, "work").await && unlocked(&agent, "home").await);
        clock.set_wall(SystemTime::UNIX_EPOCH);
        agent.tick().await;
        assert!(unlocked(&agent, "work").await && unlocked(&agent, "home").await);
        // The machine sleeps for an hour, and the time is set back meanwhile.
        clock.advance(60 * MIN, Duration::from_secs(30));
        clock.set_wall(SystemTime::UNIX_EPOCH);
        agent.tick().await;
        assert!(!unlocked(&agent, "work").await && !unlocked(&agent, "home").await);
    }

    /// The agent's guard and the worker's own look, each alone, by default and as set.
    #[tokio::test]
    async fn a_sleep_locks_past_the_configured_time_and_short_ones_do_not_add_up() {
        const SECOND: Duration = Duration::from_secs(1);
        let set = format!("{CONFIG}[agent]\nlock_after_sleep_seconds = 5\n");
        for (config, short, long) in [(CONFIG, 60, 61), (set.as_str(), 4, 6)] {
            let dir = tempfile::tempdir().unwrap();
            let Rig { agent, clock, host, .. } = testing::rig_on(dir.path(), config, |tree| tree);
            let nap = |secs: u32| clock.advance(secs * SECOND + SECOND, SECOND);
            let list = || Cmd::List { fields: vec![], folder: None };
            install(&agent, &host, "home").await;
            let worker = agent.running("home").unwrap();
            for _ in 0..3 {
                nap(short);
                agent.tick().await;
                assert!(matches!(worker.call(list(), clock.mono()).await, Reply::Items { .. }), "{short} s");
            }
            // The worker, with no guard before it.
            nap(long);
            assert_eq!(worker.call(list(), clock.mono()).await, Reply::Error { error: AgentError::Locked }, "{long} s");
            // The guard, seen in what it says: the worker would hide it.
            let _log = testing::log_to(dir.path());
            let suspends =
                || std::fs::read_to_string(dir.path().join("log")).unwrap().matches("suspend detected").count();
            agent.tick().await;
            assert_eq!(suspends(), 1, "{long} s");
            nap(short);
            agent.tick().await;
            assert_eq!(suspends(), 1, "{short} s");
        }
    }

    /// The worker's own looks at the clock, with no guard of the agent before them.
    #[tokio::test]
    async fn a_worker_sees_a_sleep_whatever_the_time_is_set_to() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "home").await;
        let worker = agent.running("home").unwrap();
        clock.set_wall(clock.wall() + 600 * MIN);
        assert!(open(&agent, "home", clock.mono()).await, "no sleep");
        clock.advance(60 * MIN, Duration::from_secs(1));
        clock.set_wall(SystemTime::UNIX_EPOCH);
        let list = Cmd::List { fields: vec![], folder: None };
        assert_eq!(worker.call(list, clock.mono()).await, Reply::Error { error: AgentError::Locked });
    }

    #[tokio::test]
    async fn clocks_that_cannot_be_read_lock_and_let_nothing_open() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "home").await;
        let read = clock.asleep();
        clock.set_asleep(None);
        // The worker alone, then the agent's guard before it.
        assert!(!open(&agent, "home", clock.mono()).await);
        host.answer(crate::host::fake::Answer::Text(crate::host::fake::PASSWORD));
        let unlock = Op::Unlock { profile: Some("home".into()) };
        assert_eq!(agent.dispatch(unlock).await, Reply::Error { error: AgentError::Locked });
        // Once they can be read again, an unlock stays.
        clock.set_asleep(read);
        assert!(!unlocked(&agent, "home").await);
        install(&agent, &host, "home").await;
        assert!(unlocked(&agent, "home").await);
        // A reading that went back is a sleep too.
        clock.set_asleep(read.map(|r| r - (60 * MIN).as_nanos() as i128));
        assert!(!unlocked(&agent, "home").await);
    }

    #[tokio::test]
    async fn clocks_that_cannot_be_read_are_logged_once_and_lock_at_every_look() {
        let dir = tempfile::tempdir().unwrap();
        let (mut agent, clock) = testing::agent(dir.path());
        let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        Arc::get_mut(&mut agent).unwrap().lock_gate = Some((reached.clone(), release.clone()));
        let _log = testing::log_to(dir.path());
        let logged = || {
            let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
            ["cannot be read", "can be read again", "suspend detected"].map(|what| log.matches(what).count())
        };
        let read = clock.asleep();
        clock.set_asleep(None);
        for _ in 0..3 {
            release.notify_one();
            agent.tick().await;
            tokio::time::timeout(Duration::from_secs(5), reached.notified()).await.unwrap();
        }
        assert_eq!(logged(), [1, 0, 1]);
        clock.set_asleep(read);
        release.notify_one();
        for _ in 0..3 {
            agent.tick().await;
        }
        assert_eq!(logged(), [1, 1, 2]);
    }

    #[test]
    fn the_real_clocks_see_no_sleep_while_the_machine_is_awake() {
        let (last, begun) = (SystemClock.asleep(), SystemClock.mono());
        std::thread::sleep(Duration::from_millis(20));
        // The strictest setting.
        assert!(!slept(last, SystemClock.asleep(), Duration::from_secs(2)));
        assert!(SystemClock.mono() - begun >= Duration::from_millis(20));
        assert!(SystemClock.wall() > SystemTime::UNIX_EPOCH);
    }

    #[tokio::test]
    async fn a_panicking_command_answers_internal_wipes_that_profile_and_spares_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        let work = agent.config.profile(Some("work")).unwrap();
        let reply = agent.worker(&work).unwrap().call(Cmd::Panic, clock.mono()).await;
        assert_eq!(reply, Reply::Error { error: AgentError::Internal });
        assert!(!unlocked(&agent, "work").await, "half-dropped state is wiped");
        assert!(unlocked(&agent, "home").await, "other profiles keep working");
    }

    #[tokio::test]
    async fn a_dead_worker_answers_internal_then_is_replaced_locked() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, clock, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        let work = agent.config.profile(Some("work")).unwrap();
        let worker = agent.worker(&work).unwrap();
        assert_eq!(worker.call(Cmd::Crash, clock.mono()).await, Reply::Error { error: AgentError::Internal });
        // Every call after the crash fails fast.
        // Joining the crashed thread is what "gone" means; a stop on it is harmless.
        worker.stop(clock.mono()).await;
        assert!(!worker.is_alive());
        assert_eq!(worker.call(Cmd::Status, clock.mono()).await, Reply::Error { error: AgentError::Internal });
        assert!(unlocked(&agent, "home").await);
        assert!(!unlocked(&agent, "work").await, "a fresh worker starts locked");
    }

    #[tokio::test]
    async fn shutdown_stops_every_worker() {
        let dir = tempfile::tempdir().unwrap();
        let (agent, _, host) = agent_world(dir.path());
        install(&agent, &host, "work").await;
        install(&agent, &host, "home").await;
        agent.shutdown().await;
        assert_eq!(agent.worker_count(), 0);
        // A request that arrives after shutdown must not start a new worker.
        let status = agent.dispatch(Op::Status { profile: Some("work".into()) }).await;
        assert_eq!(status, Reply::Error { error: AgentError::Internal });
        assert_eq!(agent.worker_count(), 0);
    }
}
