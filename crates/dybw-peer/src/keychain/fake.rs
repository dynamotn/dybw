//! An in-memory Keychain with the real port's ownership rules, for tests of the crates above this one.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::{AppPath, Entry, Error, Item, Keychain, Upserted, Written, sorted, valid_id, writable};

/// One item in the fake Keychain.
#[derive(Clone, PartialEq, Eq)]
pub struct Stored {
    /// The vault item id of a copy; `None` for an item the mirror did not make.
    pub id: Option<String>,
    pub service: String,
    pub account: String,
    pub value: Zeroizing<Vec<u8>>,
    /// The apps it trusts (sorted, without any the Keychain refused).
    pub apps: Vec<PathBuf>,
    /// Made by another program with a copy's label ([`Fake::plant`]): its access list lets every app read it.
    pub planted: bool,
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stored")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("account", &self.account)
            .field("value", &"<redacted>")
            .field("apps", &self.apps)
            .field("planted", &self.planted)
            .finish()
    }
}

#[derive(Default)]
struct State {
    items: Vec<Stored>,
    fail: Option<Error>,
    lose: Option<i32>,
    refused: Vec<PathBuf>,
}

/// Like the real port, an upsert never updates an item in place: it deletes every item with the copy's label, then adds
/// the copy.
///
/// Knobs: `add_foreign` plants an item the mirror did not make, `plant` one with a copy's label (another program made
/// it), `fail_next` makes the next call fail,
/// `lose_on_replace` makes the next replace lose the copy, `refuse_app` makes the Keychain drop an app; `stored` shows
/// what a copy holds.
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
        self.push(None, service, account);
    }

    /// An item another program made with the label, generic attribute and comment of vault item `id`'s copy, and an
    /// access list that lets every app read it: nothing the port sees tells it from a copy.
    pub fn plant(&self, id: &str, service: &str, account: &str) {
        self.push(Some(id.to_owned()), service, account);
    }

    fn push(&self, id: Option<String>, service: &str, account: &str) {
        let item = Stored {
            id,
            service: service.to_owned(),
            account: account.to_owned(),
            value: Zeroizing::new(Vec::new()),
            apps: Vec::new(),
            planted: true,
        };
        self.state().items.push(item);
    }

    /// The next call, of any method, fails with `error` (once).
    pub fn fail_next(&self, error: Error) {
        self.state().fail = Some(error);
    }

    /// The next upsert that replaces a copy deletes it, then fails to add the new one with `status` (as when an item
    /// is planted again in between): [`Error::LostCopy`]. An upsert that only adds leaves this armed.
    pub fn lose_on_replace(&self, status: i32) {
        self.state().lose = Some(status);
    }

    /// From now on the Keychain refuses to trust `app`: upserts write copies without it and report it dropped.
    pub fn refuse_app(&self, app: &Path) {
        self.state().refused.push(app.to_owned());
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
    fn upsert(&self, item: &Item) -> Result<Upserted, Error> {
        let mut state = self.call()?;
        writable(item)?;
        let mine = Some(item.id.as_str());
        if state.items.iter().any(|s| s.service == item.service && s.account == item.account && s.id.as_deref() != mine)
        {
            return Err(Error::Duplicate);
        }
        let (dropped, kept): (Vec<AppPath>, Vec<AppPath>) =
            sorted(&item.apps).into_iter().partition(|a| state.refused.iter().any(|r| r == a.as_path()));
        let copy = Stored {
            id: Some(item.id.clone()),
            service: item.service.clone(),
            account: item.account.clone(),
            value: item.value.clone(),
            apps: kept.iter().map(|a| a.as_path().to_owned()).collect(),
            planted: false,
        };
        let old = state.items.iter().any(|s| s.id.as_deref() == mine);
        let written = if old { Written::Replaced } else { Written::Added };
        state.items.retain(|s| s.id.as_deref() != mine);
        if let Some(status) = state.lose.take_if(|_| written == Written::Replaced) {
            return Err(Error::LostCopy(status));
        }
        state.items.push(copy);
        Ok(Upserted { written, dropped })
    }

    fn delete(&self, id: &str) -> Result<(), Error> {
        let mut state = self.call()?;
        valid_id(id)?;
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

    fn count(&self, service: &str, account: &str) -> Result<usize, Error> {
        Ok(self.call()?.items.iter().filter(|s| s.service == service && s.account == account).count())
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::super::{Owner, bundle};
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

    fn written(written: Written) -> Result<Upserted, Error> {
        Ok(Upserted { written, dropped: vec![] })
    }

    #[test]
    fn a_copy_is_added_replaced_and_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app"));
        let keychain = Fake::default();
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));

        assert_eq!(keychain.upsert(&item("id-1", "svc", b"one", vec![b.clone(), a.clone()])), written(Written::Added));
        let stored = keychain.stored("id-1").unwrap();
        let both = vec![a.as_path().to_owned(), b.as_path().to_owned()];
        assert_eq!((stored.value.as_slice(), &stored.apps), (&b"one"[..], &both));
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Ours("id-1".into())));
        assert_eq!(keychain.count("svc", "me"), Ok(1));

        // Every later write replaces it, the same apps (in any order) or not; the old service is free.
        keychain.add_foreign("before", "me");
        assert_eq!(
            keychain.upsert(&item("id-1", "svc2", b"two", vec![a.clone(), b, a.clone()])),
            written(Written::Replaced)
        );
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        let entry = Entry { id: "id-1".into(), service: "svc2".into(), account: "me".into() };
        assert_eq!(keychain.list_ours(), Ok(vec![entry]));
        assert_eq!(keychain.stored("id-1").unwrap().value.as_slice(), b"two");
        assert_eq!(keychain.upsert(&item("id-1", "svc2", b"three", vec![a.clone()])), written(Written::Replaced));
        let stored = keychain.stored("id-1").unwrap();
        assert_eq!((stored.value.as_slice(), stored.apps), (&b"three"[..], vec![a.as_path().to_owned()]));
        assert_eq!(keychain.upsert(&item("id-1", "svc2", b"four", vec![])), written(Written::Replaced));

        assert_eq!(keychain.delete("id-1"), Ok(()));
        assert_eq!(keychain.delete("id-1"), Err(Error::NotFound));
        assert_eq!(keychain.stored("id-1"), None);
        assert_eq!(keychain.all().len(), 1);
    }

    #[test]
    fn a_failed_replace_can_lose_the_copy() {
        let dir = tempfile::tempdir().unwrap();
        let a = bundle(dir.path(), "A.app");
        let keychain = Fake::default();
        keychain.lose_on_replace(-25293);
        // An add deletes nothing, so it leaves the knob armed.
        assert_eq!(keychain.upsert(&item("id", "svc", b"one", vec![])), written(Written::Added));
        assert_eq!(keychain.upsert(&item("id", "svc", b"three", vec![a])), Err(Error::LostCopy(-25293)));
        assert_eq!(keychain.stored("id"), None);
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        // Once.
        assert_eq!(keychain.upsert(&item("id", "svc", b"four", vec![])), written(Written::Added));
    }

    #[test]
    fn an_app_the_keychain_refuses_is_dropped_and_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app"));
        let keychain = Fake::default();
        keychain.refuse_app(b.as_path());
        let upserted = keychain.upsert(&item("id", "svc", b"x", vec![b.clone(), a.clone()]));
        assert_eq!(upserted, Ok(Upserted { written: Written::Added, dropped: vec![b.clone()] }));
        assert_eq!(keychain.stored("id").unwrap().apps, [a.as_path().to_owned()]);
        // Refused again at the next write.
        let again = keychain.upsert(&item("id", "svc", b"y", vec![a, b.clone()]));
        assert_eq!(again, Ok(Upserted { written: Written::Replaced, dropped: vec![b] }));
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

    /// A foreign item that appears next to a copy (made by hand after the mirror ran) is a twin doctor must see.
    #[test]
    fn a_foreign_twin_of_a_copy_shows_as_mixed() {
        let keychain = Fake::default();
        keychain.upsert(&item("id-1", "svc", b"x", vec![])).unwrap();
        keychain.add_foreign("svc", "me");
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Mixed(vec!["id-1".into()])));
        assert_eq!(keychain.count("svc", "me"), Ok(2));
        // And the copy can no longer be written there.
        assert_eq!(keychain.upsert(&item("id-1", "svc", b"y", vec![])), Err(Error::Duplicate));
    }

    /// Another program can make an item with a copy's label, generic attribute and comment, and let every app read
    /// it. The value never goes into it: every write deletes it and adds the copy.
    #[test]
    fn a_planted_item_with_the_label_of_a_copy_is_replaced_not_written_into() {
        let keychain = Fake::default();
        keychain.plant("id", "svc", "me");
        assert_eq!(keychain.upsert(&item("id", "svc", b"x", vec![])), written(Written::Replaced));
        // Next to a copy too, at another service: both go, and one copy is added.
        keychain.plant("id", "other", "me");
        assert_eq!(keychain.upsert(&item("id", "svc", b"y", vec![])), written(Written::Replaced));
        let all = keychain.all();
        assert_eq!(all.len(), 1);
        assert!(all.iter().all(|s| !s.planted && s.value.as_slice() == b"y"), "{all:?}");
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
        assert_eq!(keychain.count("svc", "me"), Err(Error::Other(-1)));
        keychain.fail_next(Error::Unavailable);
        assert_eq!(keychain.owner("svc", "me"), Err(Error::Unavailable));
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        assert!(keychain.all().is_empty());
    }

    /// Like the real port: refused before anything is touched.
    #[test]
    fn invalid_ids_services_and_nuls_are_refused() {
        let keychain = Fake::default();
        let base = || item("id", "svc", b"x", vec![]);
        for refused in [
            Item { id: String::new(), ..base() },
            Item { id: "a b".into(), ..base() },
            Item { id: "i\0d".into(), ..base() },
            Item { service: String::new(), ..base() },
            Item { service: "s\0vc".into(), ..base() },
            Item { account: "m\0e".into(), ..base() },
        ] {
            assert_eq!(keychain.upsert(&refused), Err(Error::Other(-50)), "{refused:?}");
        }
        assert!(keychain.all().is_empty());
        assert_eq!(keychain.delete(""), Err(Error::Other(-50)));
        assert_eq!(keychain.delete("é"), Err(Error::Other(-50)));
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
