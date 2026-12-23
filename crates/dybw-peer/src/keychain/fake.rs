//! An in-memory Keychain with the real port's ownership rules, for tests of the crates above this one.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::{Entry, Error, Item, Keychain, listable};

/// One item in the fake Keychain.
#[derive(Clone, PartialEq, Eq)]
pub struct Stored {
    /// The vault item id of a copy; `None` for an item the mirror did not make.
    pub id: Option<String>,
    pub service: String,
    pub account: String,
    pub value: Zeroizing<Vec<u8>>,
    pub apps: Vec<PathBuf>,
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stored")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("account", &self.account)
            .field("value", &"<redacted>")
            .field("apps", &self.apps)
            .finish()
    }
}

#[derive(Default)]
struct State {
    items: Vec<Stored>,
    fail: Option<Error>,
}

/// `add_foreign` plants an item the mirror did not make, `fail_next` makes the next call fail, `stored` shows what a
/// copy holds.
#[derive(Default)]
pub struct Fake(Mutex<State>);

impl Fake {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state, unless the test asked this call to fail.
    fn call(&self) -> Result<MutexGuard<'_, State>, Error> {
        let mut state = self.state();
        state.fail.take().map_or(Ok(state), Err)
    }

    pub fn add_foreign(&self, service: &str, account: &str) {
        let foreign = Stored {
            id: None,
            service: service.to_owned(),
            account: account.to_owned(),
            value: Zeroizing::new(Vec::new()),
            apps: Vec::new(),
        };
        self.state().items.push(foreign);
    }

    pub fn fail_next(&self, error: Error) {
        self.state().fail = Some(error);
    }

    /// The copy of vault item `id`.
    pub fn stored(&self, id: &str) -> Option<Stored> {
        self.state().items.iter().find(|s| s.id.as_deref() == Some(id)).cloned()
    }

    /// Every item, ours or not.
    pub fn all(&self) -> Vec<Stored> {
        self.state().items.clone()
    }
}

impl Keychain for Fake {
    fn upsert(&self, item: &Item) -> Result<(), Error> {
        let mut state = self.call()?;
        listable(item)?;
        let mine = Some(item.id.as_str());
        if state.items.iter().any(|s| s.service == item.service && s.account == item.account && s.id.as_deref() != mine)
        {
            return Err(Error::Duplicate);
        }
        state.items.retain(|s| s.id.as_deref() != mine);
        state.items.push(Stored {
            id: Some(item.id.clone()),
            service: item.service.clone(),
            account: item.account.clone(),
            value: item.value.clone(),
            apps: item.apps.iter().map(|a| a.as_path().to_owned()).collect(),
        });
        Ok(())
    }

    fn delete(&self, id: &str) -> Result<(), Error> {
        let mut state = self.call()?;
        let before = state.items.len();
        state.items.retain(|s| s.id.as_deref() != Some(id));
        if state.items.len() == before { Err(Error::NotFound) } else { Ok(()) }
    }

    fn list_ours(&self) -> Result<Vec<Entry>, Error> {
        let state = self.call()?;
        let ours = state.items.iter().filter_map(|s| {
            s.id.as_ref().map(|id| Entry { id: id.clone(), service: s.service.clone(), account: s.account.clone() })
        });
        Ok(ours.collect())
    }

    fn exists(&self, service: &str, account: &str) -> Result<bool, Error> {
        Ok(self.call()?.items.iter().any(|s| s.service == service && s.account == account))
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::super::{AppPath, Owner};
    use super::*;

    fn item(id: &str, service: &str, value: &[u8], apps: Vec<AppPath>) -> Item {
        Item {
            id: id.into(),
            service: service.into(),
            account: "me".into(),
            value: Zeroizing::new(value.to_vec()),
            apps,
        }
    }

    #[test]
    fn a_copy_is_added_listed_replaced_and_deleted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("A.app")).unwrap();
        let app = AppPath::new(&dir.path().join("A.app")).unwrap();
        let keychain = Fake::default();
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));

        keychain.upsert(&item("id-1", "svc", b"one", vec![app.clone()])).unwrap();
        let stored = keychain.stored("id-1").unwrap();
        assert_eq!((stored.value.as_slice(), stored.apps.as_slice()), (&b"one"[..], &[app.as_path().to_owned()][..]));
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Ours("id-1".into())));
        assert_eq!(keychain.exists("svc", "me"), Ok(true));

        // A new value and a new service replace the copy; the old service and account are free again.
        keychain.upsert(&item("id-1", "svc2", b"two", vec![])).unwrap();
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        let entry = Entry { id: "id-1".into(), service: "svc2".into(), account: "me".into() };
        assert_eq!(keychain.list_ours(), Ok(vec![entry]));
        assert_eq!(keychain.stored("id-1").unwrap().value.as_slice(), b"two");

        assert_eq!(keychain.delete("id-1"), Ok(()));
        assert_eq!(keychain.delete("id-1"), Err(Error::NotFound));
        assert_eq!(keychain.stored("id-1"), None);
        assert!(keychain.all().is_empty());
    }

    #[test]
    fn an_item_the_mirror_did_not_make_is_never_touched() {
        let keychain = Fake::default();
        keychain.add_foreign("svc", "me");
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Foreign));
        assert_eq!(keychain.upsert(&item("id-1", "svc", b"x", vec![])), Err(Error::Duplicate));
        assert_eq!(keychain.list_ours(), Ok(vec![]));
        assert_eq!(keychain.delete("id-1"), Err(Error::NotFound));
        // Nor is another vault item's copy.
        keychain.upsert(&item("id-2", "other", b"y", vec![])).unwrap();
        assert_eq!(keychain.upsert(&item("id-3", "other", b"z", vec![])), Err(Error::Duplicate));
        assert_eq!(keychain.stored("id-2").unwrap().value.as_slice(), b"y");
        assert_eq!(keychain.all().len(), 2);
    }

    #[test]
    fn a_planted_error_fails_only_the_next_call() {
        let keychain = Fake::default();
        keychain.fail_next(Error::Denied);
        assert_eq!(keychain.upsert(&item("id", "svc", b"x", vec![])), Err(Error::Denied));
        keychain.fail_next(Error::Canceled);
        assert_eq!(keychain.delete("id"), Err(Error::Canceled));
        keychain.fail_next(Error::Unavailable);
        assert_eq!(keychain.list_ours(), Err(Error::Unavailable));
        keychain.fail_next(Error::Other(-1));
        assert_eq!(keychain.exists("svc", "me"), Err(Error::Other(-1)));
        keychain.fail_next(Error::Unavailable);
        assert_eq!(keychain.owner("svc", "me"), Err(Error::Unavailable));
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        assert!(keychain.all().is_empty());
    }

    /// A NUL would hide the copy from `list_ours`, so from `disable`: refused like the real port.
    #[test]
    fn a_nul_in_the_id_service_or_account_is_refused() {
        let keychain = Fake::default();
        let base = || item("id", "svc", b"x", vec![]);
        for unlistable in [
            Item { id: "i\0d".into(), ..base() },
            Item { service: "s\0vc".into(), ..base() },
            Item { account: "m\0e".into(), ..base() },
        ] {
            assert_eq!(keychain.upsert(&unlistable), Err(Error::Other(-50)), "{unlistable:?}");
        }
        assert!(keychain.all().is_empty());
    }

    #[test]
    fn a_stored_copy_never_shows_its_value_in_debug_output() {
        let keychain = Fake::default();
        keychain.upsert(&item("id", "svc", b"hunter2", vec![])).unwrap();
        let text = format!("{:?}", keychain.stored("id").unwrap());
        assert!(text.contains("<redacted>") && text.contains("svc"), "{text}");
        assert!(!text.contains("hunter2") && !text.contains("104"), "{text}");
    }
}
