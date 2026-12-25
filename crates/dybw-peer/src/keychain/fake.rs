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
    /// Its persistent reference: a new one for every item added.
    pub reference: Vec<u8>,
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stored")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("account", &self.account)
            .field("value", &"<redacted>")
            .field("apps", &self.apps)
            .field("reference", &self.reference)
            .finish()
    }
}

#[derive(Default)]
struct State {
    items: Vec<Stored>,
    fail: Option<Error>,
    lose: Option<i32>,
    refused: Vec<PathBuf>,
    /// Items added so far: the next persistent reference.
    added: u64,
}

impl State {
    fn reference(&mut self) -> Vec<u8> {
        self.added += 1;
        format!("ref-{}", self.added).into_bytes()
    }
}

/// Like the real port, an upsert updates a copy in place when it is the item of the persistent reference it is given
/// and trusts the same apps, and replaces it otherwise.
///
/// Knobs: `add_foreign` plants an item the mirror did not make, `plant` one that carries a copy's label (another
/// program made it), `fail_next` makes the next call fail,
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

    /// An item another program made with the label (and generic attribute and comment) of vault item `id`'s copy:
    /// the port cannot tell it from a copy, but for its persistent reference.
    pub fn plant(&self, id: &str, service: &str, account: &str) {
        self.push(Some(id.to_owned()), service, account);
    }

    fn push(&self, id: Option<String>, service: &str, account: &str) {
        let mut state = self.state();
        let reference = state.reference();
        let item = Stored {
            id,
            service: service.to_owned(),
            account: account.to_owned(),
            value: Zeroizing::new(Vec::new()),
            apps: Vec::new(),
            reference,
        };
        state.items.push(item);
    }

    /// The next call, of any method, fails with `error` (once).
    pub fn fail_next(&self, error: Error) {
        self.state().fail = Some(error);
    }

    /// The next upsert that replaces a copy (a changed app list) deletes it, then fails to add the new one with
    /// `status`: [`Error::LostCopy`]. Upserts that add or update in place leave this armed.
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
        let mut copy = Stored {
            id: Some(item.id.clone()),
            service: item.service.clone(),
            account: item.account.clone(),
            value: item.value.clone(),
            apps: kept.iter().map(|a| a.as_path().to_owned()).collect(),
            reference: item.persistent_ref.clone(),
        };
        let labelled = state.items.iter().filter(|s| s.id.as_deref() == mine).count();
        let old = state.items.iter_mut().find(|s| s.id.as_deref() == mine);
        let written = match old {
            None => Written::Added,
            // The item the last write made (one with the label, of the reference given) trusting the same apps.
            Some(old)
                if labelled == 1
                    && !copy.reference.is_empty()
                    && (&old.reference, &old.apps) == (&copy.reference, &copy.apps) =>
            {
                *old = copy;
                return Ok(Upserted {
                    written: Written::Updated,
                    dropped,
                    persistent_ref: item.persistent_ref.clone(),
                });
            }
            Some(_) => Written::Replaced,
        };
        state.items.retain(|s| s.id.as_deref() != mine);
        if let Some(status) = state.lose.take_if(|_| written == Written::Replaced) {
            return Err(Error::LostCopy(status));
        }
        copy.reference = state.reference();
        let persistent_ref = copy.reference.clone();
        state.items.push(copy);
        Ok(Upserted { written, dropped, persistent_ref })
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
            persistent_ref: vec![],
        }
    }

    /// `item`, as the copy the last write (`last`) made.
    fn after(last: &Result<Upserted, Error>, item: Item) -> Item {
        Item { persistent_ref: last.as_ref().unwrap().persistent_ref.clone(), ..item }
    }

    fn written(r: &Result<Upserted, Error>) -> Result<Written, Error> {
        r.as_ref().map(|u| u.written).map_err(|e| *e)
    }

    #[test]
    fn a_copy_is_added_updated_replaced_and_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app"));
        let keychain = Fake::default();
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));

        let first = keychain.upsert(&item("id-1", "svc", b"one", vec![b.clone(), a.clone()]));
        assert_eq!(written(&first), Ok(Written::Added));
        let stored = keychain.stored("id-1").unwrap();
        let both = vec![a.as_path().to_owned(), b.as_path().to_owned()];
        assert_eq!((stored.value.as_slice(), &stored.apps), (&b"one"[..], &both));
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Ours("id-1".into())));
        assert_eq!(keychain.count("svc", "me"), Ok(1));

        // The same apps, in any order: a new value and a new service change the copy in place; the old service is free.
        keychain.add_foreign("before", "me");
        let second = keychain.upsert(&after(&first, item("id-1", "svc2", b"two", vec![a.clone(), b, a.clone()])));
        assert_eq!(written(&second), Ok(Written::Updated));
        assert_eq!(second.as_ref().unwrap().persistent_ref, first.as_ref().unwrap().persistent_ref, "the same item");
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        let entry = Entry { id: "id-1".into(), service: "svc2".into(), account: "me".into() };
        assert_eq!(keychain.list_ours(), Ok(vec![entry]));
        assert_eq!(keychain.all().first().and_then(|s| s.id.clone()), Some("id-1".into()), "kept its place");
        assert_eq!(keychain.stored("id-1").unwrap().value.as_slice(), b"two");

        // Another app list replaces it: a new item, of another reference.
        let third = keychain.upsert(&after(&second, item("id-1", "svc2", b"three", vec![a.clone()])));
        assert_eq!(written(&third), Ok(Written::Replaced));
        assert_ne!(third.as_ref().unwrap().persistent_ref, second.as_ref().unwrap().persistent_ref);
        let stored = keychain.stored("id-1").unwrap();
        assert_eq!((stored.value.as_slice(), stored.apps), (&b"three"[..], vec![a.as_path().to_owned()]));
        let fourth = keychain.upsert(&after(&third, item("id-1", "svc2", b"four", vec![])));
        assert_eq!(written(&fourth), Ok(Written::Replaced));
        assert_eq!(
            written(&keychain.upsert(&after(&fourth, item("id-1", "svc2", b"five", vec![])))),
            Ok(Written::Updated)
        );
        // Without the reference of the last write, or with a stale one, it is replaced too.
        assert_eq!(written(&keychain.upsert(&item("id-1", "svc2", b"six", vec![]))), Ok(Written::Replaced));
        assert_eq!(
            written(&keychain.upsert(&after(&fourth, item("id-1", "svc2", b"seven", vec![])))),
            Ok(Written::Replaced)
        );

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
        // Adding and updating in place delete nothing, so they leave the knob armed.
        let one = keychain.upsert(&item("id", "svc", b"one", vec![]));
        assert_eq!(written(&one), Ok(Written::Added));
        let two = keychain.upsert(&after(&one, item("id", "svc", b"two", vec![])));
        assert_eq!(written(&two), Ok(Written::Updated));
        let three = keychain.upsert(&after(&two, item("id", "svc", b"three", vec![a])));
        assert_eq!(three, Err(Error::LostCopy(-25293)));
        assert_eq!(keychain.stored("id"), None);
        assert_eq!(keychain.owner("svc", "me"), Ok(Owner::Absent));
        // Once.
        assert_eq!(written(&keychain.upsert(&item("id", "svc", b"four", vec![]))), Ok(Written::Added));
    }

    #[test]
    fn an_app_the_keychain_refuses_is_dropped_and_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (bundle(dir.path(), "A.app"), bundle(dir.path(), "B.app"));
        let keychain = Fake::default();
        keychain.refuse_app(b.as_path());
        let upserted = keychain.upsert(&item("id", "svc", b"x", vec![b.clone(), a.clone()]));
        assert_eq!(upserted.as_ref().map(|u| (u.written, u.dropped.clone())), Ok((Written::Added, vec![b.clone()])));
        assert_eq!(keychain.stored("id").unwrap().apps, [a.as_path().to_owned()]);
        // The copy trusts the apps kept: the same request is an update in place.
        let again = keychain.upsert(&after(&upserted, item("id", "svc", b"y", vec![a, b.clone()])));
        assert_eq!(again.map(|u| (u.written, u.dropped)), Ok((Written::Updated, vec![b])));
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
    /// it. The value never goes into it: it is not the item the last write made, so it is replaced.
    #[test]
    fn a_planted_item_with_the_label_of_a_copy_is_replaced_not_written_into() {
        let keychain = Fake::default();
        keychain.plant("id", "svc", "me");
        let planted = keychain.stored("id").unwrap().reference;
        // No write made it, so no reference of it is known.
        let first = keychain.upsert(&item("id", "svc", b"x", vec![]));
        assert_eq!(written(&first), Ok(Written::Replaced));
        let copy = keychain.stored("id").unwrap();
        assert_ne!(copy.reference, planted);
        assert_eq!((copy.value.as_slice(), keychain.all().len()), (&b"x"[..], 1));
        // A plant next to a copy: two items with the label, so the copy is replaced, and the plant goes with it.
        keychain.plant("id", "other", "me");
        let second = keychain.upsert(&after(&first, item("id", "svc", b"y", vec![])));
        assert_eq!(written(&second), Ok(Written::Replaced));
        assert_eq!(keychain.all().len(), 1);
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
