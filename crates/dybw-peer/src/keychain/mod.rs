//! The Keychain port for the one-way mirror (ADR 0026, macOS).
//!
//! [`System`] writes generic passwords into the login Keychain through the Swift shim (`keychain.swift`); other
//! systems answer [`Error::Unavailable`]. [`Fake`] (tests and the `fake` feature) keeps them in memory.
//!
//! Every copy carries the label `dybw:<item id>` (made here from the vault item id, never by the caller) and the
//! generic attribute `dybw`. The port only replaces or deletes items carrying both; an item with the same service
//! and account that is not that item's copy is refused with [`Error::Duplicate`]. No call ever reads a value back.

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
    /// Any other `OSStatus`.
    #[error("the Keychain call failed (OSStatus {0})")]
    Other(i32),
}

/// Why a `keychain:app` path is refused (the item is then mirrored with no trusted app, ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidApp {
    #[error("not an absolute path")]
    Relative,
    #[error("no such file")]
    Missing,
    #[error("not an .app bundle")]
    NotBundle,
}

/// An app allowed to read a copy without a prompt: an existing `.app` bundle directory, by its resolved path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPath(PathBuf);

impl AppPath {
    /// Accepts an absolute path to an existing directory named `*.app`, after resolving symlinks.
    pub fn new(path: &Path) -> Result<Self, InvalidApp> {
        if !path.is_absolute() {
            return Err(InvalidApp::Relative);
        }
        let real = path.canonicalize().map_err(|_| InvalidApp::Missing)?;
        if real.is_dir() && real.extension().is_some_and(|e| e == "app") {
            Ok(Self(real))
        } else {
            Err(InvalidApp::NotBundle)
        }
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
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("account", &self.account)
            .field("value", &"<redacted>")
            .field("apps", &self.apps)
            .finish()
    }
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
    /// The copy of this vault item.
    Ours(String),
    /// An item the mirror did not make.
    Foreign,
}

/// The Keychain as the mirror sees it.
pub trait Keychain: Send + Sync {
    /// Writes `item`'s copy: replaces the existing copy of `item.id` (wherever its service and account were), with a
    /// fresh access list. [`Error::Duplicate`] when another item holds the service and account.
    fn upsert(&self, item: &Item) -> Result<(), Error>;

    /// Deletes the copy of vault item `id`; [`Error::NotFound`] when there is none.
    fn delete(&self, id: &str) -> Result<(), Error>;

    /// Every copy the mirror made.
    fn list_ours(&self) -> Result<Vec<Entry>, Error>;

    /// Whether any item, ours or not, has this service and account.
    fn exists(&self, service: &str, account: &str) -> Result<bool, Error>;

    fn owner(&self, service: &str, account: &str) -> Result<Owner, Error> {
        let ours = self.list_ours()?.into_iter().find(|e| e.service == service && e.account == account);
        match ours {
            Some(entry) => Ok(Owner::Ours(entry.id)),
            None => self.exists(service, account).map(not_ours),
        }
    }
}

fn not_ours(exists: bool) -> Owner {
    if exists { Owner::Foreign } else { Owner::Absent }
}

/// The login Keychain (macOS); [`Error::Unavailable`] elsewhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Keychain for System {
    fn upsert(&self, item: &Item) -> Result<(), Error> {
        listable(item)?;
        sys::upsert(&label(&item.id), item, &apps_buffer(&item.apps))
    }

    fn delete(&self, id: &str) -> Result<(), Error> {
        sys::delete(&label(id))
    }

    fn list_ours(&self) -> Result<Vec<Entry>, Error> {
        sys::list()
    }

    fn exists(&self, service: &str, account: &str) -> Result<bool, Error> {
        sys::exists(service, account)
    }
}

/// The shim lists copies NUL-separated: a NUL in the id, service or account would make a copy `list_ours` cannot
/// see (nor `disable` remove), so none is written (errSecParam).
fn listable(item: &Item) -> Result<(), Error> {
    let fields = [&item.id, &item.service, &item.account];
    if fields.iter().any(|f| f.contains('\0')) { Err(Error::Other(-50)) } else { Ok(()) }
}

fn label(id: &str) -> String {
    format!("{LABEL_PREFIX}{id}")
}

/// The app paths for the shim: each one's bytes followed by a NUL (a resolved path holds none).
fn apps_buffer(apps: &[AppPath]) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    apps.iter().flat_map(|a| a.0.as_os_str().as_bytes().iter().copied().chain([0])).collect()
}

/// The shim's list: `label NUL service NUL account NUL` per copy. Anything else is dropped.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_list(raw: &[u8]) -> Vec<Entry> {
    let fields: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    fields.as_chunks::<3>().0.iter().filter_map(entry).collect()
}

fn entry([label, service, account]: &[&[u8]; 3]) -> Option<Entry> {
    let text = |f: &[u8]| std::str::from_utf8(f).ok().map(str::to_owned);
    let id = std::str::from_utf8(label).ok()?.strip_prefix(LABEL_PREFIX)?.to_owned();
    Some(Entry { id, service: text(service)?, account: text(account)? })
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
    use super::{Error, Item};

    pub(super) fn upsert(_label: &str, _item: &Item, _apps: &[u8]) -> Result<(), Error> {
        Err(Error::Unavailable)
    }

    pub(super) fn delete(_label: &str) -> Result<(), Error> {
        Err(Error::Unavailable)
    }

    pub(super) fn list() -> Result<Vec<super::Entry>, Error> {
        Err(Error::Unavailable)
    }

    pub(super) fn exists(_service: &str, _account: &str) -> Result<bool, Error> {
        Err(Error::Unavailable)
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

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
        std::fs::create_dir(&app).unwrap();
        let file = dir.path().join("File.app");
        std::fs::write(&file, b"").unwrap();
        let plain = dir.path().join("Plain");
        std::fs::create_dir(&plain).unwrap();
        let link = dir.path().join("Link.app");
        std::os::unix::fs::symlink(&plain, &link).unwrap();

        let accepted = AppPath::new(&app).unwrap();
        assert_eq!(accepted.as_path(), app.canonicalize().unwrap());
        assert_eq!(AppPath::new(Path::new("Some App.app")), Err(InvalidApp::Relative));
        assert_eq!(AppPath::new(&dir.path().join("Gone.app")), Err(InvalidApp::Missing));
        assert_eq!(AppPath::new(&file), Err(InvalidApp::NotBundle));
        assert_eq!(AppPath::new(&plain), Err(InvalidApp::NotBundle));
        // The resolved path counts: a `.app` name pointing at a plain directory is not a bundle.
        assert_eq!(AppPath::new(&link), Err(InvalidApp::NotBundle));
        assert_eq!(InvalidApp::NotBundle.to_string(), "not an .app bundle");
    }

    #[test]
    fn the_apps_buffer_ends_every_path_with_a_nul() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("A.app"), dir.path().join("B.app"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let apps = [AppPath::new(&a).unwrap(), AppPath::new(&b).unwrap()];
        let expected = format!("{}\0{}\0", apps[0].as_path().display(), apps[1].as_path().display());
        assert_eq!(apps_buffer(&apps), expected.into_bytes());
        assert!(apps_buffer(&[]).is_empty());
    }

    #[test]
    fn the_list_keeps_only_well_formed_copies_of_ours() {
        let raw = b"dybw:id-1\0svc\0me\0other\0svc\0me\0dybw:id-2\0s\xff\0me\0dybw:\0\0\0dybw:\xff\0s\0me\0dybw:id-4\0s\0m\xff\0dybw:id-3\0svc";
        let entries = parse_list(raw);
        let entry = |id: &str, service: &str, account: &str| Entry {
            id: id.to_owned(),
            service: service.to_owned(),
            account: account.to_owned(),
        };
        // A foreign label, a non-UTF-8 label, service or account and a truncated tail are dropped; an empty id is still a copy of ours.
        assert_eq!(entries, [entry("id-1", "svc", "me"), entry("", "", "")]);
        assert!(parse_list(b"").is_empty());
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
        };
        assert_eq!(System.upsert(&item), Err(Error::Unavailable));
        let unlistable = Item { account: "a\0b".into(), ..item };
        assert_eq!(System.upsert(&unlistable), Err(Error::Other(-50)));
        assert_eq!(System.delete("id"), Err(Error::Unavailable));
        assert_eq!(System.list_ours(), Err(Error::Unavailable));
        assert_eq!(System.exists("s", "a"), Err(Error::Unavailable));
        assert_eq!(System.owner("s", "a"), Err(Error::Unavailable));
    }
}
