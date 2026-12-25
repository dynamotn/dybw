//! The Keychain mirror (ADR 0026, macOS): while this device's switch is on, the agent copies the vault items marked
//! `keychain:id` into the login Keychain after each unlock and each sync, one way, through the `dybw-peer` port.
//!
//! - **Which items.** The `keychain` namespace's marked items only, found by the core's namespace scan (data model
//!   §4), whose value source is §5's: a `keychain:password` field, else the login password. Never copied, whatever
//!   the fields say, and each reported with why: an item of another type (SSH keys among them, `wrong-type`), one
//!   that asks for the master password again (`reprompt`), a value from the notes (`note-value`), a value that is a
//!   TOTP seed (`totp-seed`: an `otpauth://` URI, or the item's own TOTP key), and the scan's own skips. The trash
//!   is never scanned past its flag, so a trashed item's copy goes. Organization items are copied like any other.
//! - **The copy.** Service `keychain:id`, account `keychain:account` (else the login username), apps
//!   `keychain:app`, one path per line; a path that is not an `.app` bundle is left out and reported, and the copy
//!   is made without it.
//! - **Ownership.** The port touches only copies it labelled `dybw:…`; this profile's are `dybw:<profile>/<cipher
//!   id>`, and it touches no other, so two profiles on one Mac never share or remove each other's copies. A
//!   service and account another item holds is skipped and reported, and so is a copy that a foreign item came to
//!   share. The label can be planted by any program, so a copy is updated in place only when it is the item the
//!   last write made (its persistent reference, kept in the report); otherwise it is replaced.
//! - **Hold, not delete.** A copy whose item cannot be read now (§4) or needs a newer dybw (§4.1) is kept.
//! - **Change detection.** The report keeps each copy's service, account, apps and the core's keyed mark of its
//!   value (§10: a fingerprint, never the value), so an unchanged item is not written again. A change made in the
//!   Keychain itself is therefore overwritten only when the vault item changes.
//!
//! Two files under the profile's state directory: the switch (`keychain`), which only `enable`, `disable`, a new
//! login and a purge write, and the report (`keychain-report.json`), which only the mirror and the removals write. The
//! value never reaches a file, a log line or the audit.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use dybw_core::crypto::MarkScheme;
use dybw_core::profile::UnlockedVault;
use dybw_core::vault::item::Data;
use dybw_core::vault::{
    Encodings, IdProblem, Keys, MarkedItem, Namespace, Organizations, SkipReason, ValueSource, item_meta, scan_vault,
};
use dybw_native::fsutil::write_private;
use dybw_peer::keychain::{AppPath, Entry, Error, Item, Keychain, Written};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::caller::Caller;
use crate::policy::{Audit, AuditEvent, KeychainAudit, Verdict};

/// The `keychain` namespace: `keychain:id` is the Keychain service. Its marks are only compared with themselves.
pub const NAMESPACE: Namespace = Namespace {
    name: "keychain",
    encodings: Encodings::Base64,
    id_rule: service,
    marks: MarkScheme::Bwss,
    features: &[],
};

/// Any non-blank service the Keychain can hold (the core trims it and refuses a blank one first).
fn service(id: &str) -> Result<(), IdProblem> {
    if id.contains('\0') { Err(IdProblem::Invalid) } else { Ok(()) }
}

/// The device switch: on while its file is a regular file of `uid` that others cannot touch (as `policy.json` is
/// trusted), off when there is none, and an error saying why for anything else, which counts as off.
pub fn switch(path: &Path, uid: u32) -> Result<bool, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() {
        return Err("it is not a regular file".into());
    }
    if meta.uid() != uid {
        return Err("it is owned by another user".into());
    }
    if meta.mode() & 0o077 != 0 {
        return Err("it must not be accessible to others (chmod 600)".into());
    }
    Ok(true)
}

/// Whether the device switch is on ([`switch`]).
pub fn enabled(path: &Path, uid: u32) -> bool {
    switch(path, uid) == Ok(true)
}

/// Who may turn the mirror on or off: a named invoker that is not detached. A detached one (nothing that ran it is
/// left) could be an AI agent's leftover; an AI-class or unknown caller never may.
pub(crate) fn may_switch(caller: &Caller) -> bool {
    matches!(caller, Caller::Invoker { .. }) && !caller.detached()
}

/// Turn the device switch on (a 0600 file) or off (no file).
pub(crate) fn set_switch(switch: &Path, on: bool) -> std::io::Result<()> {
    if on {
        return write_private(switch, b"on\n");
    }
    match std::fs::remove_file(switch) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// What the mirror last did.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The copies this profile made, by cipher id (the label is `dybw:<profile>/<cipher id>`).
    #[serde(default)]
    pub copies: BTreeMap<String, Mirrored>,
    /// The marked items not copied, or whose copy is kept as it was, with why.
    #[serde(default)]
    pub skipped: Vec<Skip>,
}

/// One copy: what it was written with, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mirrored {
    pub service: String,
    pub account: String,
    /// The apps it trusts without a prompt, as resolved and sorted.
    pub apps: Vec<String>,
    /// The `keychain:app` paths left out, with why.
    #[serde(default)]
    pub dropped: Vec<String>,
    /// Apps the Keychain would not trust, left out of `apps`: asked for again only when the app list changes.
    #[serde(default)]
    pub refused: Vec<String>,
    /// The core's keyed mark of the value (data model §10): tells a changed value without keeping it.
    pub(crate) mark: [u8; 32],
    /// The Keychain's persistent reference of the item this copy was written to, base64: only that item is updated in
    /// place (an item planted with the copy's label is replaced). Empty when none is known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) persistent_ref: String,
}

/// A marked item not copied (or whose copy is kept), with why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skip {
    /// The cipher id.
    pub item: String,
    /// The service, when it was read.
    pub service: Option<String>,
    pub reason: String,
}

impl Skip {
    fn new(item: &str, service: Option<&str>, reason: &str) -> Self {
        Skip { item: item.to_owned(), service: service.map(str::to_owned), reason: reason.to_owned() }
    }
}

/// The report, or why it cannot be read; a missing one is `NotFound`.
pub fn read(file: &Path) -> std::io::Result<Report> {
    let text = std::fs::read(file)?;
    serde_json::from_slice(&text).map_err(std::io::Error::other)
}

/// The report; an empty one when there is none, or it cannot be read (logged).
pub(crate) fn load(file: &Path) -> Report {
    load_checked(file).0
}

/// [`load`], and whether the report exists but could not be read (so it should be written again).
pub(crate) fn load_checked(file: &Path) -> (Report, bool) {
    match read(file) {
        Ok(report) => (report, false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Report::default(), false),
        Err(e) => {
            tracing::warn!(file = %file.display(), "the Keychain mirror's report is not read: {e}");
            (Report::default(), true)
        }
    }
}

pub(crate) fn save(file: &Path, report: &Report) -> std::io::Result<()> {
    // Strings, lists and byte arrays: serializing cannot fail.
    write_private(file, &serde_json::to_vec_pretty(report).unwrap_or_default())
}

/// What `dybw keychain list` shows: the switch, and the report. With `names_only` (an AI-class caller), no account
/// and no app of any copy, and no reason of any skip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub enabled: bool,
    pub report: Report,
}

pub(crate) fn listing(switch: &Path, report_file: &Path, names_only: bool, uid: u32) -> Listing {
    let mut report = load(report_file);
    if names_only {
        for copy in report.copies.values_mut() {
            copy.account.clear();
            copy.apps.clear();
            copy.dropped.clear();
            copy.refused.clear();
        }
        // As `dybw doctor` shows it: a reason may quote a port error, more than a name.
        for skip in &mut report.skipped {
            skip.reason.clear();
        }
    }
    Listing { enabled: enabled(switch, uid), report }
}

/// One copy to write, made from a marked item: `item.id` is the port's id, `<profile>/<cipher id>`.
pub(crate) struct Wanted {
    cipher: String,
    item: Item,
    copy: Mirrored,
}

/// The port's id prefix of a profile's copies (label `dybw:<profile>/<cipher id>`): profile names are `[A-Za-z0-9_-]`,
/// so the id is ASCII-graphic as the port requires, and no profile's prefix starts another's.
pub(crate) fn prefix(profile: &str) -> String {
    format!("{profile}/")
}

/// This profile's copies as the Keychain lists them, by cipher id. Another profile's are foreign to it.
fn ours(listed: Vec<Entry>, prefix: &str) -> Copies {
    let copy = |e: Entry| Mirrored {
        service: e.service,
        account: e.account,
        apps: vec![],
        dropped: vec![],
        refused: vec![],
        mark: [0; 32],
        persistent_ref: String::new(),
    };
    listed.into_iter().filter_map(|e| Some((e.id.strip_prefix(prefix)?.to_owned(), copy(e)))).collect()
}

/// A Keychain that cannot be listed, as a skip of no item: kept in the report, so a repeat is not audited again.
fn unreadable(e: Error) -> Skip {
    Skip { item: String::new(), service: None, reason: format!("the Keychain cannot be read: {e}") }
}

/// What one run has to do, read from the unlocked vault before any Keychain call.
pub(crate) struct Plan {
    wanted: Vec<Wanted>,
    skipped: Vec<Skip>,
    /// Ciphers whose copy is kept as it is, with why: unreadable now (§4), or for a newer dybw (§4.1).
    held: BTreeMap<String, String>,
    /// Every cipher of the vault, and whether it is in the trash.
    ciphers: BTreeMap<String, bool>,
    /// [`prefix`] of the profile.
    prefix: String,
}

/// Scan the vault for the namespace's marked items and decrypt only those (data model §4).
pub(crate) fn plan(vault: &mut UnlockedVault, profile: &str) -> Plan {
    let prefix = prefix(profile);
    let UnlockedVault { keys, sync, .. } = vault;
    let keys = keys.for_namespace(&NAMESPACE);
    let scanned = scan_vault(sync, &NAMESPACE, keys, &Organizations::All);
    let mut skipped: Vec<Skip> = scanned.skipped.iter().map(|(id, why)| Skip::new(id, None, why.code())).collect();
    let mut held: BTreeMap<String, String> =
        scanned.uninspectable.iter().map(|(id, why)| (id.clone(), format!("cannot be read ({why:?})"))).collect();
    let newer = scanned.skipped.iter().filter(|(_, why)| *why == SkipReason::NewerFormat);
    held.extend(newer.map(|(id, why)| (id.clone(), why.code().to_owned())));
    for d in &scanned.duplicates {
        skipped.extend(d.left.iter().map(|id| Skip::new(id, Some(&d.id), &format!("duplicate of {}", d.kept))));
    }
    let mut wanted = Vec::new();
    for item in scanned.items {
        match want(item, keys, &prefix) {
            Ok(w) => wanted.push(w),
            Err(skip) => skipped.push(skip),
        }
    }
    let all = sync.get("ciphers").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
    let id = |c: &Value| c.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let ciphers = all.iter().map(|c| (id(c), c.get("deletedDate").is_some_and(|d| !d.is_null()))).collect();
    Plan { wanted, skipped, held, ciphers, prefix }
}

/// The copy of a marked item, or why it is not made. The value moves into the copy, never cloned.
fn want(m: MarkedItem, keys: &Keys, prefix: &str) -> Result<Wanted, Skip> {
    let skip = |why: &str| Skip::new(&m.cipher_id, Some(&m.id), why);
    if m.cipher.get("reprompt").and_then(Value::as_u64).is_some_and(|n| n != 0) {
        return Err(skip("reprompt"));
    }
    if matches!(m.source, ValueSource::Notes | ValueSource::NoteBody) {
        return Err(skip("note-value"));
    }
    if totp_seed(&m, keys) {
        return Err(skip("totp-seed"));
    }
    let field = |name: &str| m.tool_fields.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
    let account = match field("keychain:account") {
        Some(account) => account.to_owned(),
        None => item_meta(&m, keys).username.map(|u| u.as_str().to_owned()).unwrap_or_default(),
    };
    let (mut apps, mut dropped) = (Vec::new(), Vec::new());
    for line in field("keychain:app").unwrap_or_default().lines().map(str::trim).filter(|l| !l.is_empty()) {
        match AppPath::new(Path::new(line)) {
            Ok(app) => apps.push(app),
            Err(why) => dropped.push(format!("{line} ({why})")),
        }
    }
    apps.sort();
    apps.dedup();
    let shown = apps.iter().map(|a| a.as_path().to_string_lossy().into_owned()).collect();
    let copy = Mirrored {
        service: m.id.clone(),
        account: account.clone(),
        apps: shown,
        dropped,
        refused: vec![],
        mark: m.mark,
        persistent_ref: String::new(),
    };
    let MarkedItem { cipher_id, id, value, .. } = m;
    let item = Item { id: format!("{prefix}{cipher_id}"), service: id, account, value, apps, persistent_ref: vec![] };
    Ok(Wanted { cipher: cipher_id, item, copy })
}

/// Whether the value is a TOTP seed: an `otpauth://` or `steam://` URI, or the item's own TOTP key however it is
/// written ([`seed`]).
fn totp_seed(m: &MarkedItem, keys: &Keys) -> bool {
    // On the bytes: a URI followed by bytes that are not text is still one.
    let scheme = |p: &[u8]| m.value.trim_ascii().get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    if scheme(b"otpauth://") || scheme(b"steam://") {
        return true;
    }
    let Ok(text) = std::str::from_utf8(&m.value) else { return false };
    let mine = seed(text);
    let own = |data: &Data| matches!(data, Data::Login(l) if l.totp.as_deref().is_some_and(|t| seed(t) == mine));
    !mine.is_empty() && crate::read::open_with(&m.cipher, &keys.user, &keys.orgs).is_ok_and(|item| own(&item.data))
}

/// A TOTP secret however it is written: the `secret=` of an `otpauth://` URI, what follows `steam://`, or the text
/// itself; then without spaces or `=` padding, in upper case (base32 is case-blind).
fn seed(text: &str) -> Zeroizing<String> {
    let text = text.trim();
    let scheme = |p: &str| text.get(..p.len()).filter(|h| h.eq_ignore_ascii_case(p)).map(|_| p.len());
    let body = if let Some(n) = scheme("otpauth://") {
        let query = text.get(n..).unwrap_or_default().split_once('?').map_or("", |(_, q)| q);
        let mut pairs = query.split('&').filter_map(|kv| kv.split_once('='));
        percent_decoded(pairs.find(|(k, _)| k.eq_ignore_ascii_case("secret")).map_or("", |(_, v)| v))
    } else if let Some(n) = scheme("steam://") {
        Zeroizing::new(text.get(n..).unwrap_or_default().to_owned())
    } else {
        Zeroizing::new(text.to_owned())
    };
    let mut seed: String = body.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    seed.make_ascii_uppercase();
    Zeroizing::new(seed)
}

/// `%XX` escapes decoded, as a URI's query writes them; anything else as it is.
fn percent_decoded(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut rest = text.as_bytes();
    while let Some((&c, tail)) = rest.split_first() {
        let hex = tail.get(..2).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match (c, hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                rest = tail.get(2..).unwrap_or_default();
            }
            _ => {
                out.push(c);
                rest = tail;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

/// One line of the audit and the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    pub(crate) op: &'static str,
    pub(crate) item: Option<String>,
    pub(crate) verdict: Verdict,
    pub(crate) detail: KeychainAudit,
}

impl Event {
    fn on(op: &'static str, item: &str, copy: &Mirrored, verdict: Verdict, reason: Option<String>) -> Self {
        let detail = KeychainAudit {
            service: Some(copy.service.clone()),
            account: Some(copy.account.clone()),
            apps: copy.apps.clone(),
            dropped: copy.dropped.clone(),
            reason,
        };
        Event { op, item: Some(item.to_owned()), verdict, detail }
    }

    /// A skip; one of no item (the Keychain itself) has no item id.
    fn skip(skip: &Skip) -> Self {
        let detail = KeychainAudit {
            service: skip.service.clone(),
            reason: Some(skip.reason.clone()),
            ..KeychainAudit::default()
        };
        let item = Some(skip.item.clone()).filter(|i| !i.is_empty());
        Event { op: "keychain-skip", item, verdict: Verdict::Denied, detail }
    }
}

/// Delete this profile's copy of cipher `id`, made as `copy`: kept in `copies` when the Keychain refuses (a later run
/// tries again).
fn remove(kc: &dyn Keychain, prefix: &str, (id, copy): (&String, &Mirrored), reason: String, out: Out<'_>) {
    let (copies, events) = out;
    match kc.delete(&format!("{prefix}{id}")) {
        Ok(()) | Err(Error::NotFound) => {
            events.push(Event::on("keychain-remove", id, copy, Verdict::Confirmed, Some(reason)))
        }
        Err(e) => {
            let reason = Some(format!("{reason}; not removed: {e}"));
            events.push(Event::on("keychain-remove", id, copy, Verdict::Failed, reason));
            copies.insert(id.clone(), copy.clone());
        }
    }
}

type Copies = BTreeMap<String, Mirrored>;
type Out<'a> = (&'a mut Copies, &'a mut Vec<Event>);

/// The copies of this profile a removal considers: those in the report, and any other the Keychain lists under its
/// prefix (left by a run that was killed before it saved the report).
fn known(last: &Report, listed: &Copies) -> Copies {
    let mut known = last.copies.clone();
    for (id, copy) in listed {
        known.entry(id.clone()).or_insert_with(|| copy.clone());
    }
    known
}

/// Why a copy whose item is no longer wanted goes.
fn gone(ciphers: &BTreeMap<String, bool>, id: &str) -> &'static str {
    match ciphers.get(id) {
        Some(true) => "trashed",
        Some(false) => "unmarked",
        None => "deleted",
    }
}

/// Bring the Keychain in line with `plan`: remove this profile's copies whose item is gone, unmarked or excluded
/// (first, so a service they free is not refused below), write the new and changed ones, and leave what another item
/// holds alone. The new report, what to audit (every write and removal, and each skip not reported last time), and
/// whether the Keychain was listed.
pub(crate) fn reconcile(kc: &dyn Keychain, plan: Plan, last: &Report) -> Done {
    let Plan { wanted, mut skipped, held, ciphers, prefix } = plan;
    let listed = match kc.list_ours() {
        Ok(listed) => ours(listed, &prefix),
        Err(e) => {
            let skip = unreadable(e);
            let events = (!last.skipped.contains(&skip)).then(|| Event::skip(&skip)).into_iter().collect();
            let mut report = last.clone();
            report.skipped.retain(|s| !s.item.is_empty());
            report.skipped.push(skip);
            return (report, events, false);
        }
    };
    let (mut copies, mut events) = (Copies::new(), Vec::new());
    let ids: BTreeSet<&str> = wanted.iter().map(|w| w.cipher.as_str()).collect();
    for (id, copy) in known(last, &listed).iter().filter(|(id, _)| !ids.contains(id.as_str())) {
        if let Some(why) = held.get(id) {
            if !skipped.iter().any(|s| s.item == *id) {
                skipped.push(Skip::new(id, Some(&copy.service), &format!("{why}; its copy is kept")));
            }
            copies.insert(id.clone(), copy.clone());
            continue;
        }
        let reason =
            skipped.iter().find(|s| s.item == *id).map_or_else(|| gone(&ciphers, id).to_owned(), |s| s.reason.clone());
        remove(kc, &prefix, (id, copy), reason, (&mut copies, &mut events));
    }
    for Wanted { cipher, mut item, mut copy } in wanted {
        // The item the last write made: the one to update in place, if it is still there.
        copy.persistent_ref = last.copies.get(&cipher).map(|old| old.persistent_ref.clone()).unwrap_or_default();
        let there = listed.get(&cipher).is_some_and(|l| l.service == copy.service && l.account == copy.account);
        if there && last.copies.get(&cipher).is_some_and(|last| same(last, &copy)) {
            if kc.count(&copy.service, &copy.account).is_ok_and(|n| n > 1) {
                let why = "another Keychain item came to share its service and account; its copy is kept";
                skipped.push(Skip::new(&cipher, Some(&copy.service), why));
            }
            copies.insert(cipher, copy);
            continue;
        }
        // One that does not decode is none: the copy is replaced.
        item.persistent_ref = BASE64.decode(&copy.persistent_ref).unwrap_or_default();
        match kc.upsert(&item) {
            Ok(done) => {
                let op = match done.written {
                    Written::Added => "keychain-add",
                    Written::Updated => "keychain-update",
                    Written::Replaced => "keychain-replace",
                };
                let mut event = Event::on(op, &cipher, &copy, Verdict::Confirmed, None);
                let refused: Vec<String> = done.dropped.iter().map(|a| a.as_path().display().to_string()).collect();
                event.detail.dropped.extend(refused.iter().map(|a| format!("{a} (the Keychain refused it)")));
                events.push(event);
                copy.apps.retain(|a| !refused.contains(a));
                copy.refused = refused;
                copy.persistent_ref = BASE64.encode(&done.persistent_ref);
                copies.insert(cipher, copy);
            }
            Err(lost @ Error::LostCopy(_)) => {
                events.push(Event::on("keychain-lost", &cipher, &copy, Verdict::Failed, Some(lost.to_string())));
            }
            Err(e) => {
                skipped.push(Skip::new(&cipher, Some(&copy.service), &e.to_string()));
                // Nothing was touched: an older copy is still there.
                copies.extend(last.copies.get(&cipher).map(|old| (cipher.clone(), old.clone())));
            }
        }
    }
    events.extend(skipped.iter().filter(|s| !last.skipped.contains(s)).map(Event::skip));
    (Report { copies, skipped }, events, true)
}

/// Whether the copy `last` made is what `want` asks for: the apps the Keychain refused count as asked for, so they do
/// not force a replace at every run.
fn same(last: &Mirrored, want: &Mirrored) -> bool {
    if last.refused.is_empty() {
        return last == want;
    }
    // In the order `want` has: `AppPath`'s, by path component (`/A/Foo/…` before `/A/Foo-Bar/…`), not by text.
    let mut apps = [last.apps.as_slice(), last.refused.as_slice()].concat();
    apps.sort_by(|a, b| Path::new(a).cmp(Path::new(b)));
    Mirrored { apps, refused: Vec::new(), ..last.clone() } == *want
}

/// A mirror run of `plan` (`None`: the profile was locked), for the Keychain lock's thread. The switch is read again
/// there: a removal may have turned it off, and queued its own job, while this one waited for the lock. A run that
/// did nothing (locked, or off) did not list the Keychain either.
pub(crate) fn job(plan: Option<Plan>, switch: PathBuf, uid: u32) -> impl FnOnce(&dyn Keychain, &Report) -> Done {
    move |kc, last| match plan {
        Some(plan) if enabled(&switch, uid) => reconcile(kc, plan, last),
        _ => (last.clone(), Vec::new(), false),
    }
}

/// What a job on the Keychain leaves: the new report, what to audit, and whether it listed the Keychain (so it knew
/// every copy).
pub(crate) type Done = (Report, Vec<Event>, bool);

/// Delete every copy of `profile` (`disable`, a new login, a purge): those in the report and any other the Keychain
/// lists under its prefix. A copy the Keychain will not delete stays in the report, so the next removal tries again.
/// Nothing is asked of the Keychain when `quiet` (the switch was off and the report could be read, or there is none)
/// and the report lists no copy: no run made one since. The last value is false when the Keychain could not be listed
/// (which copies there are is unknown).
pub(crate) fn clear(
    kc: &dyn Keychain,
    last: &Report,
    why: &str,
    profile: &str,
    quiet: bool,
) -> (Report, Vec<Event>, bool) {
    if quiet && last.copies.is_empty() {
        return (last.clone(), Vec::new(), true);
    }
    let prefix = prefix(profile);
    let listed = match kc.list_ours() {
        Ok(listed) => ours(listed, &prefix),
        Err(e) => return (last.clone(), vec![Event::skip(&unreadable(e))], false),
    };
    let (mut copies, mut events) = (Copies::new(), Vec::new());
    for copy in &known(last, &listed) {
        remove(kc, &prefix, copy, why.to_owned(), (&mut copies, &mut events));
    }
    (Report { copies, skipped: Vec::new() }, events, true)
}

/// Log and audit `events` for `profile`, under `caller` (the agent itself for a mirror run).
pub(crate) fn record(audit: &dyn Audit, profile: &str, caller: &Caller, events: Vec<Event>) {
    for Event { op, item, verdict, detail } in events {
        let service = detail.service.as_deref();
        tracing::info!(profile, op, item, service, reason = detail.reason.as_deref(), ?verdict, "keychain mirror");
        audit.record(AuditEvent {
            time: std::time::SystemTime::now(),
            profile: profile.to_owned(),
            caller: caller.clone(),
            op,
            kind: None,
            item,
            verdict,
            ssh: None,
            channel: None,
            keychain: Some(detail),
        });
    }
}

#[cfg(test)]
mod tests;
