//! What one profile does against the server and the user: API-key login, unlock (online, else from the offline
//! copy), and fetching a fresh `/sync`. The worker calls these and owns the result; nothing here keeps state.
//!
//! The master password and the API key secret live in `Zeroizing` buffers and are dropped right after use. Errors
//! reach the client as the closed [`AgentError`]; the log gets the reason, never a secret.

use std::path::PathBuf;

use dybw_core::api::{ApiError, ApiKey, Client, DeviceInfo, ServerUrls, origin_of, resolve_server_urls};
use dybw_core::crypto::{AwsLcRsa, KdfParams, SymmetricKey};
use dybw_core::ports::{PortError, Storage};
use dybw_core::profile::{self, CachedSync, ProfileError, UnlockedVault};
use dybw_core::vault::Organizations;
use dybw_native::fsutil::{User, write_private};
use dybw_native::ports::{clock::SystemClock, kdf::BlockingArgon2};
use dybw_native::prompter::{Confirm, PromptError, one_line};
use dybw_peer::enclave::Confirm as TouchId;
use dybw_proto::AgentError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::agent::Clock;
use crate::config::{Auth, Profile};
use crate::credentials::Credentials;
use crate::device::device_id_for;
use crate::host::Host;
use crate::paths::ProfilePaths;
use crate::policy::Audit;

/// The server's `DeviceType`: macOS desktop, else Linux desktop.
#[cfg(target_os = "macos")]
const DEVICE_TYPE: u8 = 7;
#[cfg(not(target_os = "macos"))]
const DEVICE_TYPE: u8 = 8;

/// Master password questions per unlock: a wrong one is asked again this many times in all.
const ATTEMPTS: usize = 3;

/// A profile's fixed facts: its settings, where its files are, and who runs the agent.
pub struct Ctx {
    pub profile: Profile,
    pub paths: ProfilePaths,
    pub user: User,
    /// Where policy decisions are recorded.
    pub audit: std::sync::Arc<dyn Audit>,
    /// The agent's clocks, by which the worker tells that the machine slept.
    pub clock: std::sync::Arc<dyn Clock>,
    /// A sleep longer than this locks (`[agent] lock_after_sleep_seconds`).
    pub lock_after_sleep: std::time::Duration,
}

impl Ctx {
    /// The ciphertext of the last `/sync`, also the base an offline unlock starts from.
    pub fn cache(&self) -> PathBuf {
        self.paths.cache.join("sync.json")
    }

    /// Unix seconds of the last time the cache was written, which is the last sync.
    pub fn last_sync(&self) -> Option<u64> {
        let modified = std::fs::metadata(self.cache()).and_then(|m| m.modified()).ok()?;
        Some(modified.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs())
    }

    fn storage(&self) -> DirStorage {
        DirStorage(self.paths.state.join("core"))
    }
}

/// The unlocked profile the worker holds: the core's keys and decrypted `/sync`, wiped when it is dropped, and
/// where the server is (no secret), so a sync needs no second look at the configuration.
pub struct Session {
    pub vault: UnlockedVault,
    pub origin: String,
    pub urls: ServerUrls,
}

/// The core's device blobs (KDF pin, security version) as 0600 files in `<state>/core/`.
struct DirStorage(PathBuf);

impl DirStorage {
    fn path(&self, key: &str) -> Result<PathBuf, PortError> {
        let ok = !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
        if ok { Ok(self.0.join(key)) } else { Err(PortError("invalid storage key".into())) }
    }
}

fn io(e: std::io::Error) -> PortError {
    PortError(format!("storage: {}", e.kind()))
}

impl Storage for DirStorage {
    async fn load(&self, key: &str) -> Result<Option<Vec<u8>>, PortError> {
        match std::fs::read(self.path(key)?) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }

    async fn save(&self, key: &str, data: &[u8]) -> Result<(), PortError> {
        write_private(&self.path(key)?, data).map_err(io)
    }

    async fn remove(&self, key: &str) -> Result<(), PortError> {
        match std::fs::remove_file(self.path(key)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
            _ => Ok(()),
        }
    }
}

/// KDF parameters as `sync.json` has always stored them (the same file format bwss writes).
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum StoredKdf {
    Pbkdf2 { iterations: u32 },
    Argon2id { iterations: u32, memory_mib: u32, parallelism: u32 },
}

impl From<StoredKdf> for KdfParams {
    fn from(k: StoredKdf) -> Self {
        match k {
            StoredKdf::Pbkdf2 { iterations } => Self::Pbkdf2 { iterations },
            StoredKdf::Argon2id { iterations, memory_mib, parallelism } => {
                Self::Argon2id { iterations, memory_mib, parallelism }
            }
        }
    }
}

/// The KDF the last successful unlock ran: the core's pin (`kdf-pin`) holds exactly it then. The offline unlock of
/// an account without `masterPasswordUnlock` needs it.
// shortcut: reads the core's pin format; use the KDF from `UnlockedVault` once the core reports it.
async fn ran_kdf(storage: &DirStorage) -> Option<StoredKdf> {
    #[derive(Deserialize)]
    struct Pin {
        kdf: u32,
        iterations: u32,
        memory: u32,
        parallelism: u32,
    }
    let pin: Pin = serde_json::from_slice(&storage.load("kdf-pin").await.ok()??).ok()?;
    match pin.kdf {
        0 => Some(StoredKdf::Pbkdf2 { iterations: pin.iterations }),
        1 => Some(StoredKdf::Argon2id {
            iterations: pin.iterations,
            memory_mib: pin.memory,
            parallelism: pin.parallelism,
        }),
        _ => None,
    }
}

/// `sync.json` as read: the ciphertext of the last `/sync`, the KDF of the unlock that wrote it, the account.
#[derive(Deserialize)]
struct Cache {
    #[serde(default)]
    kdf: Option<StoredKdf>,
    email: String,
    sync: Value,
}

/// What `save_cache` writes: `Cache` by reference, so a write never copies the vault.
#[derive(Serialize)]
struct CacheRef<'a> {
    format: u64,
    kdf: Option<StoredKdf>,
    email: &'a str,
    sync: &'a Value,
}

/// The cache of this account; `None` when there is none, it is unreadable, or it is another account's.
fn load_cache(ctx: &Ctx) -> Option<Cache> {
    let raw = match std::fs::read(ctx.cache()) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(profile = %ctx.profile.name, "cannot read the offline copy: {e}");
            return None;
        }
    };
    let cache: Cache = serde_json::from_slice(&raw).ok()?;
    (cache.email == ctx.profile.email).then_some(cache)
}

/// Keeps `sync` for the next offline unlock. A failure is logged: the vault in memory is current either way.
pub(crate) async fn save_cache(ctx: &Ctx, sync: &Value) {
    let kdf = ran_kdf(&ctx.storage()).await;
    let cache = CacheRef { format: 1, kdf, email: &ctx.profile.email, sync };
    let saved = serde_json::to_vec(&cache).map_err(std::io::Error::other).and_then(|b| write_private(&ctx.cache(), &b));
    if let Err(e) = saved {
        tracing::warn!(profile = %ctx.profile.name, "could not write the offline copy: {e}");
    }
}

/// The longest piece of server text that reaches the log.
const LOG_SERVER_TEXT: usize = 200;

/// An API error for the log: the server's own words are cut and have no control characters, so a hostile server
/// cannot fill or forge log lines.
fn describe(e: &ApiError) -> String {
    match e {
        ApiError::Http { status, message } => format!("HTTP {status} (server says: {})", short(message)),
        other => short(&other.to_string()),
    }
}

/// Text that came from the server (or a failed connection to it) on one line, cut for the log.
fn short(text: &str) -> String {
    one_line(text).chars().take(LOG_SERVER_TEXT).collect()
}

pub(crate) fn map_api(e: &ApiError) -> AgentError {
    tracing::warn!("server: {}", describe(e));
    match e {
        ApiError::Network(_) => AgentError::Network,
        ApiError::Invalid(_) => AgentError::Config,
        _ => AgentError::Server,
    }
}

/// Ask for a secret. A cancel, an empty answer and a timeout are the user's no; anything else is a failed prompt.
pub(crate) async fn ask<H: Host>(
    host: &H,
    prompt: &str,
    description: &str,
    error: Option<&str>,
) -> Result<Zeroizing<String>, AgentError> {
    match host.password(prompt, description, error).await {
        Ok(Some(secret)) if !secret.is_empty() => Ok(secret),
        Ok(_) | Err(PromptError::Timeout) => Err(AgentError::Denied),
        Err(e) => {
            tracing::warn!("prompt: {e}");
            Err(AgentError::Prompt)
        }
    }
}

/// Ask the user to allow one read of a value. Only an explicit yes passes (`true`: and "always"); a no, a cancel
/// and a timeout are `Denied`, a prompt that could not be put is `Prompt`.
///
/// With a `touch` reason (it names the item and the caller, ADR 0006), Touch ID asks first. Touch ID is a yes or a no:
/// a match is "yes once", even where "always" is offered. A finger that does not match is a no; a cancelled,
/// unavailable or switched-off Touch ID puts the same question in the pinentry, which offers "always" where it may
/// (ruling, Task 4). Also answers where the user answered ([`TOUCH_ID`] or [`PINENTRY`]), for the audit.
pub async fn confirm<H: Host>(
    host: &H,
    text: &str,
    touch: Option<String>,
    offer_always: bool,
) -> (Result<bool, AgentError>, &'static str) {
    if let Some(reason) = touch {
        match host.touch_id(reason).await {
            TouchId::Allowed => return (Ok(false), TOUCH_ID),
            TouchId::Denied => return (Err(AgentError::Denied), TOUCH_ID),
            other => tracing::info!("Touch ID {other:?}: asking in the pinentry"),
        }
    }
    let answer = match host.confirm(text, offer_always).await {
        Ok(Confirm::Once) => Ok(false),
        Ok(Confirm::Always) => Ok(true),
        Ok(Confirm::Deny) | Err(PromptError::Timeout) => Err(AgentError::Denied),
        Err(e) => {
            tracing::warn!("prompt: {e}");
            Err(AgentError::Prompt)
        }
    };
    (answer, PINENTRY)
}

/// The audit's names of where a confirmation was answered.
pub const TOUCH_ID: &str = "touch-id";
pub const PINENTRY: &str = "pinentry";

fn key_of(c: &Credentials) -> ApiKey {
    ApiKey {
        origin: c.identity_origin.clone(),
        client_id: c.client_id.clone(),
        client_secret: Zeroizing::new(c.client_secret.as_str().to_owned()),
    }
}

fn api_auth(ctx: &Ctx) -> Result<(), AgentError> {
    // P4.1 has the API-key flow only; `auth = "password"` (2FA, new-device check) comes later.
    if matches!(ctx.profile.auth, Auth::ApiKey) { Ok(()) } else { Err(AgentError::Config) }
}

fn urls_of(ctx: &Ctx) -> Result<(String, ServerUrls), AgentError> {
    let url = &ctx.profile.server_url;
    let both = origin_of(url).and_then(|origin| Ok((origin, resolve_server_urls(url)?)));
    both.map_err(|e| map_api(&e))
}

/// The stored API key, or `NotLoggedIn` when `dybw login` has not run.
fn stored_key(ctx: &Ctx, origin: &str) -> Result<ApiKey, AgentError> {
    let path = &ctx.paths.credentials;
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Err(AgentError::NotLoggedIn);
    }
    // The error names the file and the rule, never the content.
    let creds = Credentials::load(path, &ctx.user, origin).map_err(|e| {
        tracing::warn!(profile = %ctx.profile.name, "credentials: {e:#}");
        AgentError::Config
    })?;
    Ok(key_of(&creds))
}

/// Servers hide SSH key items (type 5) from clients older than 2024.12, so the agent announces a newer fixed version.
// Bump it when the core supports newer server formats.
const CLIENT_VERSION: &str = "2025.1.0";

fn client<H: Host>(host: &H, ctx: &Ctx, urls: &ServerUrls) -> Result<Client<H::Http, SystemClock>, AgentError> {
    let internal = |what: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(profile = %ctx.profile.name, "{what}: {e}");
        AgentError::Internal
    };
    let http = host.http().map_err(|e| internal("http client", &e))?;
    let identifier = device_id_for(&ctx.paths, ctx.user.uid).map_err(|e| internal("device id", &format!("{e:#}")))?;
    let device = DeviceInfo {
        identifier,
        name: format!("dybw on {}", host.hostname()),
        device_type: DEVICE_TYPE,
        client_name: "dybw".into(),
        client_version: CLIENT_VERSION.into(),
    };
    Client::new(http, SystemClock, urls.clone(), device).map_err(|e| internal("device info", &e))
}

/// `user.<uuid>`: what Bitwarden gives as the client_id of a personal API key.
fn is_client_id(s: &str) -> bool {
    let id = s.strip_prefix("user.").unwrap_or_default();
    id.len() == 36 && uuid::Uuid::parse_str(id).is_ok()
}

/// 20 to 64 ASCII letters and digits: a master password with a symbol or a space is not one.
fn is_client_secret(s: &str) -> bool {
    (20..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Ask for the API key, check it against the server, and store it. Nothing is stored for a key the server refuses
/// or when the server cannot be reached.
pub async fn login<H: Host>(host: &H, ctx: &Ctx) -> Result<(), AgentError> {
    api_auth(ctx)?;
    let (origin, urls) = urls_of(ctx)?;
    let who = format!("dybw profile {} ({})", ctx.profile.name, one_line(&ctx.profile.server_url));
    // The pinentry says "Master password:" whatever is asked, so the description must say what this is.
    let notice = "This is the API key, NOT your master password.";
    let desc = format!("{notice} Log in to {who}: API key client_id (user.<uuid>)");
    let client_id = ask(host, "API key client_id:", &desc, None).await?;
    if !is_client_id(&client_id) {
        return Err(AgentError::NotAnApiKey);
    }
    let desc = format!("{notice} Log in to {who}: API key client_secret (20 to 64 letters and digits)");
    let client_secret = ask(host, "API key client_secret:", &desc, None).await?;
    if !is_client_secret(&client_secret) {
        return Err(AgentError::NotAnApiKey);
    }
    let creds = Credentials { identity_origin: origin, client_id: client_id.as_str().to_owned(), client_secret };
    drop(client_id);
    client(host, ctx, &urls)?.login(&key_of(&creds)).await.map_err(|e| map_api(&e))?;
    creds.store(&ctx.paths.credentials).map_err(|e| {
        tracing::warn!(profile = %ctx.profile.name, "credentials: {e:#}");
        AgentError::Internal
    })
}

/// Why one unlock attempt failed.
enum Refused {
    WrongPassword,
    Failed(AgentError),
}

fn refused_by(check: &str, e: &ProfileError) -> Refused {
    tracing::warn!("unlock refused by the {check} check: {e}");
    Refused::Failed(AgentError::Refused(check.into()))
}

fn refused(e: ProfileError) -> Refused {
    match e {
        ProfileError::WrongPassword => Refused::WrongPassword,
        ProfileError::Api(e) => Refused::Failed(map_api(&e)),
        ProfileError::Port(e) => {
            tracing::warn!("unlock: {e}");
            Refused::Failed(AgentError::Internal)
        }
        // The downgrade checks: what the server offers is not accepted. Named, so the user knows which one.
        ProfileError::KdfWeakened { .. } => refused_by("kdf-downgrade", &e),
        ProfileError::SecurityDowngrade { .. } => refused_by("security-downgrade", &e),
        ProfileError::KdfPinUnreadable => refused_by("kdf-pin-unreadable", &e),
        // Unusable unlock data and the like. The text names the problem, never a key.
        e => {
            tracing::warn!("unlock refused: {e}");
            Refused::Failed(AgentError::Refused("unlock-data".into()))
        }
    }
}

/// Unlock with the master password from the pinentry: online (login, `/sync`, then the core's checks), and from the
/// offline copy only when the server cannot be reached. A refusal by the server is not "offline". `why`: what asks
/// for the unlock, when it is not the user's own command (an SSH signature names its client).
pub async fn unlock<H: Host>(host: &H, ctx: &Ctx, why: Option<&str>) -> Result<Session, AgentError> {
    api_auth(ctx)?;
    let (origin, urls) = urls_of(ctx)?;
    let key = stored_key(ctx, &origin)?;
    let why = why.map(|w| format!(": {w}")).unwrap_or_default();
    let description = format!("Unlock dybw profile {} ({}){why}", ctx.profile.name, one_line(&ctx.profile.email));
    let mut wrong = None;
    for _ in 0..ATTEMPTS {
        let password = ask(host, "Master password:", &description, wrong).await?;
        match open(host, ctx, &urls, &key, password).await {
            Ok(vault) => return Ok(Session { vault, origin, urls }),
            Err(Refused::WrongPassword) => wrong = Some("Wrong master password."),
            Err(Refused::Failed(e)) => return Err(e),
        }
    }
    Err(AgentError::Denied)
}

async fn open<H: Host>(
    host: &H,
    ctx: &Ctx,
    urls: &ServerUrls,
    key: &ApiKey,
    password: Zeroizing<String>,
) -> Result<UnlockedVault, Refused> {
    let storage = ctx.storage();
    let mut client = client(host, ctx, urls).map_err(Refused::Failed)?;
    let (kdf, rsa, orgs) = (&BlockingArgon2, &AwsLcRsa, &Organizations::All);
    match profile::unlock_vault(&mut client, &storage, key, &ctx.profile.email, password.clone(), kdf, rsa, orgs).await
    {
        Ok(vault) => {
            save_cache(ctx, &vault.sync).await;
            Ok(vault)
        }
        // Only a network that is down: a 4xx or 5xx answer is the server speaking.
        Err(ProfileError::Api(ApiError::Network(why))) => {
            tracing::info!(profile = %ctx.profile.name, "server unreachable ({}); trying the offline copy", short(&why));
            let cache = load_cache(ctx).ok_or(Refused::Failed(AgentError::Network))?;
            let cached = CachedSync { sync: cache.sync, prelogin_kdf: cache.kdf.map(Into::into), email: cache.email };
            profile::unlock_vault_cached(cached, &storage, &key.origin, password, kdf, rsa, orgs).await.map_err(refused)
        }
        Err(e) => Err(refused(e)),
    }
}

/// The account a protector's key is checked against (ADR 0006), and the server it is on: a fresh `/sync` when the
/// server answers (`true`), the offline copy when it cannot be reached (`false`). `None` when there is neither, or the
/// server refused: the master password path then asks, and reports why.
pub(crate) async fn account<H: Host>(host: &H, ctx: &Ctx) -> Option<(Value, bool, String, ServerUrls)> {
    api_auth(ctx).ok()?;
    let (origin, urls) = urls_of(ctx).ok()?;
    let (sync, fresh) = match fetch(host, ctx, &origin, &urls).await {
        Ok(sync) => (sync, true),
        Err(AgentError::Network) => (load_cache(ctx)?.sync, false),
        Err(_) => return None,
    };
    Some((sync, fresh, origin, urls))
}

/// Unlock with a user key a protector gave, on the `sync` [`account`] read: the core checks it as it checks a master
/// password (the private key, the security state); no KDF, so the KDF pin is untouched. A fresh `sync` is kept as the
/// offline copy, as a master password unlock keeps it.
pub(crate) async fn unlock_with_key(
    ctx: &Ctx,
    user: SymmetricKey,
    (sync, fresh, origin, urls): (Value, bool, String, ServerUrls),
) -> Result<Session, AgentError> {
    let vault = profile::unlock_vault_with_key_cached(sync, &ctx.storage(), user, &AwsLcRsa, &Organizations::All)
        .await
        // `WrongPassword` cannot come here: the protector's unwrap checked the same private key.
        .map_err(|e| if let Refused::Failed(e) = refused(e) { e } else { AgentError::Denied })?;
    if fresh {
        save_cache(ctx, &vault.sync).await;
    }
    Ok(Session { vault, origin, urls })
}

/// Whether the user key still opens the account in `sync` (ADR 0006): a rotation, seen at a sync, makes it fail.
/// Local only; nothing is saved but a higher security version, as any unlock saves it. The core reads only `profile`
/// here (the wrapped private key, the security state): the rest of `sync`, the whole vault, is not copied.
pub(crate) async fn key_still_opens(ctx: &Ctx, user: &SymmetricKey, sync: &Value) -> bool {
    let Ok(user) = SymmetricKey::from_bytes(&user.to_bytes()) else { return false };
    let storage = ctx.storage();
    let account = serde_json::json!({ "profile": sync.get("profile") });
    #[cfg(test)]
    tests::COPIED.set(account.to_string().len());
    profile::unlock_vault_with_key_cached(account, &storage, user, &AwsLcRsa, &Organizations::None).await.is_ok()
}

/// A fresh `/sync` with the stored API key, for the server an unlock opened. The caller installs it, and keeps it
/// with `save_cache`.
pub async fn fetch<H: Host>(host: &H, ctx: &Ctx, origin: &str, urls: &ServerUrls) -> Result<Value, AgentError> {
    connect(host, ctx, origin, urls).await.map(|(_, sync)| sync)
}

/// A logged-in client and a fresh `/sync` from it: what a write needs (the server wants the account id `/sync`
/// gives).
pub async fn connect<H: Host>(
    host: &H,
    ctx: &Ctx,
    origin: &str,
    urls: &ServerUrls,
) -> Result<(Client<H::Http, SystemClock>, Value), AgentError> {
    let key = stored_key(ctx, origin)?;
    let mut client = client(host, ctx, urls)?;
    client.login(&key).await.map_err(|e| map_api(&e))?;
    let sync = client.sync().await.map_err(|e| map_api(&e))?;
    Ok((client, sync))
}

/// The id ([`UnlockedVault::user_key_id`]) of the user key `password` opens, re-derived as an unlock does (the
/// profile's KDF, its pin and checks) from `account`, the unlocked `/sync`'s `profile` and `userDecryption`; `None`
/// for a wrong password. Local only: nothing is sent anywhere (the reprompt of ADR 0025).
pub async fn key_id_of(
    ctx: &Ctx,
    origin: &str,
    account: Value,
    password: Zeroizing<String>,
) -> Result<Option<String>, AgentError> {
    // The pin is bound to the identity origin the stored key names, as at unlock.
    let key = stored_key(ctx, origin)?;
    let storage = ctx.storage();
    let prelogin_kdf = ran_kdf(&storage).await.map(Into::into);
    let cached = CachedSync { sync: account, prelogin_kdf, email: ctx.profile.email.clone() };
    let (kdf, rsa) = (&BlockingArgon2, &AwsLcRsa);
    match profile::unlock_vault_cached(cached, &storage, &key.origin, password, kdf, rsa, &Organizations::None).await {
        Ok(vault) => Ok(Some(vault.user_key_id())),
        Err(ProfileError::WrongPassword) => Ok(None),
        Err(e) => {
            tracing::warn!(profile = %ctx.profile.name, "reprompt: {e}");
            Err(AgentError::Internal)
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;

    fn ctx(dir: &std::path::Path) -> Ctx {
        let profile = Profile {
            name: "work".into(),
            server_url: "https://w.example.org".into(),
            email: "me@example.org".into(),
            auth: Auth::ApiKey,
            lock_timeout: std::time::Duration::ZERO,
            sync_interval: std::time::Duration::ZERO,
            pinentry: "pinentry".into(),
        };
        let paths = ProfilePaths {
            config: dir.join("config.toml"),
            state: dir.join("state"),
            credentials: dir.join("state/credentials"),
            policy: dir.join("state/policy.json"),
            device: dir.join("state/devices/dybw"),
            unlock: dir.join("state/unlock"),
            keychain: dir.join("state/keychain"),
            keychain_report: dir.join("state/keychain-report.json"),
            cache: dir.join("cache"),
        };
        Ctx {
            profile,
            paths,
            user: User { uid: rustix::process::geteuid().as_raw(), groups: None },
            audit: std::sync::Arc::new(crate::policy::NoAudit),
            clock: std::sync::Arc::new(crate::agent::SystemClock),
            lock_after_sleep: crate::config::DEFAULT_LOCK_AFTER_SLEEP,
        }
    }

    thread_local! {
        /// The JSON bytes of the document [`key_still_opens`] last copied for the core.
        pub(super) static COPIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[tokio::test]
    async fn the_key_check_after_a_sync_copies_the_account_and_not_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = ctx(dir.path());
        let mut sync: Value = serde_json::from_str(include_str!("../tests/fixtures/org-vault.json")).unwrap();
        let user = SymmetricKey::from_bytes(&[7; 64]).unwrap();
        assert!(!key_still_opens(&ctx, &user, &sync).await, "not this account's key");
        let copied = COPIED.get();
        assert!(copied > 500 && copied < sync["profile"].to_string().len() + 20, "the account: {copied}");
        sync["ciphers"] = Value::Array(vec![sync["ciphers"][0].clone(); 1000]);
        assert!(!key_still_opens(&ctx, &user, &sync).await);
        assert_eq!(COPIED.get(), copied, "a bigger vault copies no more");
    }

    #[tokio::test]
    async fn the_core_storage_is_private_files_under_valid_keys_only() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ctx(dir.path()).storage();
        assert_eq!(storage.load("k").await.unwrap(), None);
        storage.save("k", b"v").await.unwrap();
        assert_eq!(storage.load("k").await.unwrap(), Some(b"v".to_vec()));
        storage.remove("k").await.unwrap();
        storage.remove("k").await.unwrap();
        for bad in ["", "../x", "a/b", ".hidden"] {
            assert!(storage.save(bad, b"x").await.is_err(), "{bad}");
        }
        // A directory where a blob should be: read and remove fail, and say only what kind of error.
        std::fs::create_dir_all(dir.path().join("state/core/d")).unwrap();
        assert!(storage.load("d").await.unwrap_err().to_string().starts_with("storage: "));
        assert!(storage.remove("d").await.is_err());
    }

    #[tokio::test]
    async fn the_kdf_of_the_last_unlock_is_read_from_the_cores_pin() {
        let dir = tempfile::tempdir().unwrap();
        let storage = ctx(dir.path()).storage();
        assert!(ran_kdf(&storage).await.is_none(), "no pin yet");
        let pin = |kdf: u32| format!(r#"{{"kdf":{kdf},"iterations":3,"memory":64,"parallelism":4,"origin":"o"}}"#);
        storage.save("kdf-pin", pin(1).as_bytes()).await.unwrap();
        let argon = ran_kdf(&storage).await.unwrap();
        assert_eq!(KdfParams::from(argon), KdfParams::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 });
        storage.save("kdf-pin", pin(0).as_bytes()).await.unwrap();
        assert_eq!(KdfParams::from(ran_kdf(&storage).await.unwrap()), KdfParams::Pbkdf2 { iterations: 3 });
        storage.save("kdf-pin", pin(9).as_bytes()).await.unwrap();
        assert!(ran_kdf(&storage).await.is_none(), "a KDF type this build does not know");
        storage.save("kdf-pin", b"not json").await.unwrap();
        assert!(ran_kdf(&storage).await.is_none(), "an unreadable pin");
    }

    #[tokio::test]
    async fn a_cache_that_cannot_be_written_is_logged_and_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = ctx(dir.path());
        std::fs::write(&ctx.paths.cache, "a file where the directory should be").unwrap();
        save_cache(&ctx, &serde_json::json!({"ciphers": []})).await;
        assert!(load_cache(&ctx).is_none());
        assert_eq!(ctx.last_sync(), None);
    }

    #[test]
    fn server_text_is_cut_and_has_no_control_characters_in_the_log() {
        let long = format!("{}\n\u{1b}[31mforged line", "x".repeat(500));
        let shown = describe(&ApiError::Http { status: 400, message: long });
        assert!(shown.starts_with("HTTP 400 (server says: xxx") && shown.chars().all(|c| !c.is_control()), "{shown:?}");
        assert!(shown.chars().count() < 260 && !shown.contains("forged"));
        let net = describe(&ApiError::Network(format!("a\nb{}", "y".repeat(500))));
        assert!(net.chars().count() <= 200 && !net.contains('\n'));
    }

    #[test]
    fn api_key_shapes() {
        assert!(is_client_id("user.0b3b6d1e-6f3a-4a52-9f54-2f1c8f0c9a11"));
        assert!(
            !is_client_id("user.0b3b6d1e6f3a4a529f542f1c8f0c9a11")
                && !is_client_id("0b3b6d1e-6f3a-4a52-9f54-2f1c8f0c9a11")
        );
        assert!(
            is_client_secret(&"a1".repeat(10))
                && !is_client_secret(&"a".repeat(19))
                && !is_client_secret(&"a".repeat(65))
        );
        assert!(!is_client_secret("aaaaaaaaaaaaaaaaaaa!"));
    }
}
