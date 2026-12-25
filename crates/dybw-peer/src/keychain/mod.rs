//! The Keychain port for the one-way mirror (ADR 0026, macOS).
//!
//! [`System`] writes generic passwords into the login Keychain through the Swift shim (`keychain.swift`); other
//! systems answer [`Error::Unavailable`]. [`Fake`] (tests and the `fake` feature) keeps them in memory.
//!
//! Every copy carries the label `dybw:<id>` (made here from the id the agent passes, `<profile>/<item id>`) and the
//! generic attribute `dybw`. The port only updates, replaces or deletes items carrying both; an item with the same
//! service and account that is not that item's copy is refused with [`Error::Duplicate`]. No call ever reads a value
//! back.
//!
//! Anyone who can write the login Keychain can plant an item with that label, generic attribute and comment. So a copy
//! is updated in place only when the item found is the one the last write made: the same persistent reference
//! (`kSecValuePersistentRef`), which [`Upserted`] hands back and the caller passes in [`Item::persistent_ref`].
//! Anything else is replaced: every item with the label is deleted, and the copy added again with its own access
//! list.

use std::fmt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

#[cfg(any(test, feature = "fake"))]
mod fake;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "macos")]
use mac as sys;

#[cfg(any(test, feature = "fake"))]
pub use fake::{Fake, Stored};

/// What every copy's label starts with; the vault item id follows.
pub const LABEL_PREFIX: &str = "dybw:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not macOS, no default keychain, or a locked keychain that cannot ask to be unlocked.
    #[error("the Keychain is not available")]
    Unavailable,
    /// The Keychain refused the change (an access list that does not name this program).
    #[error("the Keychain refused access")]
    Denied,
    /// The user dismissed the Keychain's prompt.
    #[error("the Keychain prompt was cancelled")]
    Canceled,
    /// An item with this service and account exists and is not this vault item's copy: left alone.
    #[error("another Keychain item has this service and account")]
    Duplicate,
    /// No copy of this vault item.
    #[error("no such Keychain item")]
    NotFound,
    /// The old copy was deleted to change its access list, then adding the new one failed with this `OSStatus`:
    /// the vault item has no copy now (audit it).
    #[error("the old Keychain copy was removed and the new one could not be added (OSStatus {0})")]
    LostCopy(i32),
    /// Any other `OSStatus` (-50, errSecParam, also for an id, service or account refused before any call).
    #[error("the Keychain call failed (OSStatus {0})")]
    Other(i32),
}

/// Refused before any call: see [`writable`].
const INVALID: Error = Error::Other(-50);

/// Why a `keychain:app` path is refused (the item is then mirrored without that app, ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidApp {
    #[error("not an absolute path")]
    Relative,
    #[error("no such file")]
    Missing,
    #[error("not an .app bundle")]
    NotBundle,
}

/// An app allowed to read a copy without a prompt: an existing `.app` bundle, by its resolved path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppPath(PathBuf);

impl AppPath {
    /// Accepts an absolute path to an existing directory named `*.app` holding `Contents/Info.plist`, after resolving
    /// symlinks.
    pub fn new(path: &Path) -> Result<Self, InvalidApp> {
        if !path.is_absolute() {
            return Err(InvalidApp::Relative);
        }
        let real = path.canonicalize().map_err(|_| InvalidApp::Missing)?;
        let named = real.extension().is_some_and(|e| e == "app");
        if named && real.join("Contents/Info.plist").is_file() { Ok(Self(real)) } else { Err(InvalidApp::NotBundle) }
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// One copy to write.
pub struct Item {
    /// The vault item id: the label is `dybw:<id>`.
    pub id: String,
    pub service: String,
    pub account: String,
    pub value: Zeroizing<Vec<u8>>,
    /// Read without a prompt, besides this program (which must update the copy).
    pub apps: Vec<AppPath>,
    /// The persistent reference of the copy the last write made ([`Upserted::persistent_ref`]); empty when none is
    /// known. Only that item is updated in place.
    pub persistent_ref: Vec<u8>,
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("account", &self.account)
            .field("value", &"<redacted>")
            .field("apps", &self.apps)
            .field("persistent_ref", &self.persistent_ref.len())
            .finish()
    }
}

/// How [`Keychain::upsert`] wrote the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// There was no copy.
    Added,
    /// The copy the last write made, trusting the same apps: its service, account and value were changed in place.
    Updated,
    /// The app list changed, or the item found is not the one the last write made: it was deleted and a new one
    /// added.
    Replaced,
}

/// What [`Keychain::upsert`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upserted {
    pub written: Written,
    /// Apps the Keychain would not trust: the copy was written without them (ADR 0026), to be reported.
    pub dropped: Vec<AppPath>,
    /// The copy's persistent reference, for the next write ([`Item::persistent_ref`]); opaque bytes, empty when the
    /// Keychain gave none (the next write then replaces).
    pub persistent_ref: Vec<u8>,
}

/// A copy the mirror made, as the Keychain lists it (never its value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub service: String,
    pub account: String,
}

/// Who holds a service and account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Absent,
    /// The copy of this vault item, and nothing else.
    Ours(String),
    /// Only items the mirror did not make.
    Foreign,
    /// Copies of ours (these vault items) sharing it with another item: a foreign twin, or another copy.
    Mixed(Vec<String>),
}

/// The Keychain as the mirror sees it.
pub trait Keychain: Send + Sync {
    /// Writes `item`'s copy, wherever its old service and account were: in place when it is the item the last write
    /// made ([`Item::persistent_ref`]) and trusts the same apps, otherwise replaced (an access list cannot be changed
    /// in place). [`Error::Duplicate`] when another item holds
    /// the service and account (nothing is touched); [`Error::LostCopy`] when the replace deleted the old copy and
    /// could not add the new one.
    fn upsert(&self, item: &Item) -> Result<Upserted, Error>;

    /// Deletes the copy of vault item `id`; [`Error::NotFound`] when there is none.
    fn delete(&self, id: &str) -> Result<(), Error>;

    /// Every copy the mirror made.
    fn list_ours(&self) -> Result<Vec<Entry>, Error>;

    /// How many items, ours or not, have this service and account.
    fn count(&self, service: &str, account: &str) -> Result<usize, Error>;

    fn owner(&self, service: &str, account: &str) -> Result<Owner, Error> {
        let ours = self.list_ours()?.into_iter().filter(|e| e.service == service && e.account == account);
        let ours: Vec<String> = ours.map(|e| e.id).collect();
        self.count(service, account).map(|holders| owner_of(ours, holders))
    }
}

fn owner_of(mut ours: Vec<String>, holders: usize) -> Owner {
    match (ours.len(), holders) {
        (0, 0) => Owner::Absent,
        (0, _) => Owner::Foreign,
        // At most one holder: a copy that vanished between the two calls still reads as ours.
        (1, 0 | 1) => ours.pop().map_or(Owner::Absent, Owner::Ours),
        _ => Owner::Mixed(ours),
    }
}

/// The login Keychain (macOS); [`Error::Unavailable`] elsewhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Keychain for System {
    fn upsert(&self, item: &Item) -> Result<Upserted, Error> {
        writable(item)?;
        sys::upsert(&label(&item.id), item, &sorted(&item.apps))
    }

    fn delete(&self, id: &str) -> Result<(), Error> {
        valid_id(id)?;
        sys::delete(&label(id))
    }

    fn list_ours(&self) -> Result<Vec<Entry>, Error> {
        sys::list()
    }

    fn count(&self, service: &str, account: &str) -> Result<usize, Error> {
        sys::count(service, account)
    }
}

/// Refused before any call: an invalid id ([`valid_id`]) or an empty service, and a NUL in the service or account.
/// The shim lists copies NUL-separated: such a copy would be one `list_ours` cannot see (nor `disable` remove).
fn writable(item: &Item) -> Result<(), Error> {
    valid_id(&item.id)?;
    let nul = item.service.contains('\0') || item.account.contains('\0');
    if item.service.is_empty() || nul { Err(INVALID) } else { Ok(()) }
}

/// A vault item id is non-empty printable ASCII (no space): the label stays one plain token.
fn valid_id(id: &str) -> Result<(), Error> {
    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_graphic()) { Ok(()) } else { Err(INVALID) }
}

fn label(id: &str) -> String {
    format!("{LABEL_PREFIX}{id}")
}

/// The apps in a fixed order, once each: the shim tags a copy with a hash of them, in this order.
fn sorted(apps: &[AppPath]) -> Vec<AppPath> {
    let mut apps = apps.to_vec();
    apps.sort();
    apps.dedup();
    apps
}

/// The app paths for the shim: each one's bytes followed by a NUL (a resolved path holds none).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn apps_buffer(apps: &[AppPath]) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    apps.iter().flat_map(|a| a.0.as_os_str().as_bytes().iter().copied().chain([0])).collect()
}

/// The shim's `outcome` codes; anything else (0) is an add.
const UPDATED: i32 = 1;
const REPLACED: i32 = 2;
const LOST: i32 = 3;

/// The shim's answer to an upsert: its status, its `outcome`, one `dropped` flag per app of `apps` (in order), and the
/// copy's persistent reference.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn upserted(status: i32, outcome: i32, dropped: &[u8], apps: &[AppPath], reference: &[u8]) -> Result<Upserted, Error> {
    if status != 0 && outcome == LOST {
        return Err(Error::LostCopy(status));
    }
    check(status)?;
    let written = match outcome {
        UPDATED => Written::Updated,
        REPLACED => Written::Replaced,
        _ => Written::Added,
    };
    let dropped = apps.iter().zip(dropped).filter(|&(_, &flag)| flag != 0).map(|(app, _)| app.clone()).collect();
    Ok(Upserted { written, dropped, persistent_ref: reference.to_vec() })
}

/// The shim's list: `label NUL service NUL account NUL` per copy. Anything else is dropped, and so is a copy whose
/// id [`valid_id`] refuses (it could not be deleted either).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_list(raw: &[u8]) -> Vec<Entry> {
    let fields: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    fields.as_chunks::<3>().0.iter().filter_map(entry).collect()
}

fn entry([label, service, account]: &[&[u8]; 3]) -> Option<Entry> {
    let text = |f: &[u8]| std::str::from_utf8(f).ok().map(str::to_owned);
    let id = std::str::from_utf8(label).ok()?.strip_prefix(LABEL_PREFIX)?;
    valid_id(id).ok()?;
    Some(Entry { id: id.to_owned(), service: text(service)?, account: text(account)? })
}

/// The shim returns the `OSStatus` it saw.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn check(status: i32) -> Result<(), Error> {
    match status {
        0 => Ok(()),
        // errSecNotAvailable, errSecNoSuchKeychain, errSecNoDefaultKeychain, errSecInteractionNotAllowed
        -25291 | -25294 | -25307 | -25308 => Err(Error::Unavailable),
        // errSecAuthFailed, errSecWrPerm, errSecInvalidOwnerEdit
        -25293 | -61 | -25244 => Err(Error::Denied),
        -128 => Err(Error::Canceled), // errSecUserCanceled
        -25299 => Err(Error::Duplicate),
        -25300 => Err(Error::NotFound),
        other => Err(Error::Other(other)),
    }
}

#[cfg(not(target_os = "macos"))]
mod sys {
    use super::{AppPath, Error, Item, Upserted};

    pub(super) fn upsert(_label: &str, _item: &Item, _apps: &[AppPath]) -> Result<Upserted, Error> {
        Err(Error::Unavailable)
    }

    pub(super) fn delete(_label: &str) -> Result<(), Error> {
        Err(Error::Unavailable)
    }

    pub(super) fn list() -> Result<Vec<super::Entry>, Error> {
        Err(Error::Unavailable)
    }

    pub(super) fn count(_service: &str, _account: &str) -> Result<usize, Error> {
        Err(Error::Unavailable)
    }
}

/// An `.app` bundle the port accepts, in `dir`.
#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
fn bundle(dir: &Path, name: &str) -> AppPath {
    let app = dir.join(name);
    std::fs::create_dir_all(app.join("Contents")).unwrap();
    std::fs::write(app.join("Contents/Info.plist"), b"").unwrap();
    AppPath::new(&app).unwrap()
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    const ADDED: i32 = 0;

    #[test]
    fn statuses_map_to_errors() {
        assert_eq!(check(0), Ok(()));
        let table = [
            (-25291, Error::Unavailable),
            (-25294, Error::Unavailable),
            (-25307, Error::Unavailable),
            (-25308, Error::Unavailable),
            (-25293, Error::Denied),
            (-61, Error::Denied),
            (-25244, Error::Denied),
            (-128, Error::Canceled),
            (-25299, Error::Duplicate),
            (-25300, Error::NotFound),
            (-50, Error::Other(-50)),
            (-34018, Error::Other(-34018)),
        ];
        for (status, error) in table {
            assert_eq!(check(status), Err(error), "{status}");
        }
    }

    #[test]
    fn app_paths_must_be_existing_absolute_app_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Some App.app");
        let accepted = bundle(dir.path(), "Some App.app");
        let file = dir.path().join("File.app");
        std::fs::write(&file, b"").unwrap();
        let plain = dir.path().join("Plain");
        std::fs::create_dir(&plain).unwrap();
        let link = dir.path().join("Link.app");
        std::os::unix::fs::symlink(&plain, &link).unwrap();
        let empty = dir.path().join("Empty.app");
        std::fs::create_dir(&empty).unwrap();
        let folder = dir.path().join("Folder.app");
        std::fs::create_dir_all(folder.join("Contents/Info.plist")).unwrap();
        let unnamed = dir.path().join("Bundle");
        std::fs::create_dir_all(unnamed.join("Contents")).unwrap();
        std::fs::write(unnamed.join("Contents/Info.plist"), b"").unwrap();

        assert_eq!(accepted.as_path(), app.canonicalize().unwrap());
        assert_eq!(AppPath::new(Path::new("Some App.app")), Err(InvalidApp::Relative));
        assert_eq!(AppPath::new(&dir.path().join("Gone.app")), Err(InvalidApp::Missing));
        assert_eq!(AppPath::new(&file), Err(InvalidApp::NotBundle));
        assert_eq!(AppPath::new(&plain), Err(InvalidApp::NotBundle));
        // The resolved path counts: a `.app` name pointing at a plain directory is not a bundle.
        assert_eq!(AppPath::new(&link), Err(InvalidApp::NotBundle));
        // A bundle has a Contents/Info.plist file, and its name ends in `.app`.
        assert_eq!(AppPath::new(&empty), Err(InvalidApp::NotBundle));
        assert_eq!(AppPath::new(&folder), Err(InvalidApp::NotBundle));
        assert_eq!(AppPath::new(&unnamed), Err(InvalidApp::NotBundle));
        assert_eq!(InvalidApp::NotBundle.to_string(), "not an .app bundle");
    }

    #[test]
    fn the_apps_buffer_ends_every_path_with_a_nul() {
        let dir = tempfile::tempdir().unwrap();
        let apps = [bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app")];
        let expected = format!("{}\0{}\0", apps[0].as_path().display(), apps[1].as_path().display());
        assert_eq!(apps_buffer(&apps), expected.into_bytes());
        assert!(apps_buffer(&[]).is_empty());
    }

    /// The shim hashes the apps in the order given: the same set must always come in the same order.
    #[test]
    fn apps_are_sorted_once_each() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app"));
        assert_eq!(sorted(&[b.clone(), a.clone(), b.clone()]), [a.clone(), b.clone()]);
        assert_eq!(sorted(&[a.clone(), b.clone()]), sorted(&[b, a]));
    }

    #[test]
    fn the_shims_outcome_says_how_the_copy_was_written() {
        let dir = tempfile::tempdir().unwrap();
        let apps = [bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app")];
        let written = |written, dropped| Ok(Upserted { written, dropped, persistent_ref: b"ref".to_vec() });
        let r = b"ref";
        assert_eq!(upserted(0, ADDED, &[0, 0], &apps, r), written(Written::Added, vec![]));
        assert_eq!(upserted(0, UPDATED, &[0, 0], &apps, r), written(Written::Updated, vec![]));
        // Each flag names the app at the same place in the sorted list.
        assert_eq!(upserted(0, REPLACED, &[0, 1], &apps, r), written(Written::Replaced, vec![apps[1].clone()]));
        assert_eq!(upserted(0, ADDED, &[1, 1], &apps, r), written(Written::Added, apps.to_vec()));
        // No reference given: the next write replaces.
        let none = upserted(0, ADDED, &[0, 0], &apps, b"").unwrap();
        assert!(none.persistent_ref.is_empty());
        // Deleted, then the add failed: the cause travels with LostCopy.
        assert_eq!(upserted(-25293, LOST, &[0, 0], &apps, b""), Err(Error::LostCopy(-25293)));
        // Any other failure left the old copy (or there was none).
        assert_eq!(upserted(-25299, ADDED, &[0, 0], &apps, b""), Err(Error::Duplicate));
        assert_eq!(upserted(-25293, UPDATED, &[0, 0], &apps, b""), Err(Error::Denied));
        assert_eq!(upserted(-25293, REPLACED, &[0, 0], &apps, b""), Err(Error::Denied));
        assert_eq!(
            Error::LostCopy(-25293).to_string(),
            "the old Keychain copy was removed and the new one could not be added (OSStatus -25293)"
        );
    }

    #[test]
    fn ids_and_services_are_checked_before_any_call() {
        for id in ["0a1b-2c", "x", "a:b/c"] {
            assert_eq!(valid_id(id), Ok(()), "{id}");
        }
        for id in ["", "a b", "a\tb", "é", "a\0b", "a\u{7f}"] {
            assert_eq!(valid_id(id), Err(Error::Other(-50)), "{id:?}");
        }
        let item = |id: &str, service: &str, account: &str| Item {
            id: id.into(),
            service: service.into(),
            account: account.into(),
            value: Zeroizing::new(vec![1]),
            apps: vec![],
            persistent_ref: vec![],
        };
        assert_eq!(writable(&item("id", "svc", "me")), Ok(()));
        assert_eq!(writable(&item("id", "svc", "")), Ok(()));
        for refused in
            [item("", "svc", "me"), item("id", "", "me"), item("id", "s\0vc", "me"), item("id", "svc", "m\0e")]
        {
            assert_eq!(writable(&refused), Err(Error::Other(-50)), "{refused:?}");
        }
    }

    #[test]
    fn the_list_keeps_only_well_formed_copies_of_ours() {
        let raw = b"dybw:id-1\0svc\0me\0other\0svc\0me\0dybw:id-2\0s\xff\0me\0dybw:\0\0\0dybw:a b\0s\0me\0dybw:\xff\0s\0me\0dybw:id-4\0s\0m\xff\0dybw:id-5\0\0\0dybw:id-3\0svc";
        let entries = parse_list(raw);
        let entry = |id: &str, service: &str, account: &str| Entry {
            id: id.to_owned(),
            service: service.to_owned(),
            account: account.to_owned(),
        };
        // A foreign label, a non-UTF-8 label, service or account, an id the port refuses and a truncated tail are
        // dropped.
        assert_eq!(entries, [entry("id-1", "svc", "me"), entry("id-5", "", "")]);
        assert!(parse_list(b"").is_empty());
    }

    #[test]
    fn a_copy_is_ours_only_when_nothing_else_holds_it() {
        let ids = |ids: &[&str]| ids.iter().map(|&id| id.to_owned()).collect::<Vec<_>>();
        assert_eq!(owner_of(vec![], 0), Owner::Absent);
        assert_eq!(owner_of(vec![], 2), Owner::Foreign);
        assert_eq!(owner_of(ids(&["a"]), 1), Owner::Ours("a".into()));
        assert_eq!(owner_of(ids(&["a"]), 0), Owner::Ours("a".into()));
        // A foreign twin, or two copies of ours.
        assert_eq!(owner_of(ids(&["a"]), 2), Owner::Mixed(ids(&["a"])));
        assert_eq!(owner_of(ids(&["a", "b"]), 2), Owner::Mixed(ids(&["a", "b"])));
    }

    #[test]
    fn labels_are_made_from_the_item_id() {
        assert_eq!(label("0a1b"), "dybw:0a1b");
    }

    #[test]
    fn an_item_never_shows_its_value_in_debug_output() {
        let item = Item {
            id: "id".into(),
            service: "svc".into(),
            account: "me".into(),
            value: Zeroizing::new(b"hunter2".to_vec()),
            apps: vec![],
            persistent_ref: vec![],
        };
        let text = format!("{item:?}");
        assert!(text.contains("<redacted>") && text.contains("svc"), "{text}");
        assert!(!text.contains("hunter2") && !text.contains("104"), "{text}");
    }

    /// The real port is never called in tests (ADR 0026: the owner's probe does that); it only has to be a port.
    #[test]
    fn the_system_keychain_is_a_port() {
        let port: &dyn Keychain = &System;
        let _ = port;
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn other_systems_have_no_keychain() {
        let item = Item {
            id: "id".into(),
            service: "s".into(),
            account: "a".into(),
            value: Zeroizing::new(vec![1]),
            apps: vec![],
            persistent_ref: vec![],
        };
        assert_eq!(System.upsert(&item), Err(Error::Unavailable));
        let unlistable = Item { account: "a\0b".into(), ..item };
        assert_eq!(System.upsert(&unlistable), Err(Error::Other(-50)));
        assert_eq!(System.delete("id"), Err(Error::Unavailable));
        assert_eq!(System.delete(""), Err(Error::Other(-50)));
        assert_eq!(System.list_ours(), Err(Error::Unavailable));
        assert_eq!(System.count("s", "a"), Err(Error::Unavailable));
        assert_eq!(System.owner("s", "a"), Err(Error::Unavailable));
    }
}
