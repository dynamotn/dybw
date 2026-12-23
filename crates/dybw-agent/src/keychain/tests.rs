//! The pieces of the mirror the agent-level tests (`keychain_tests.rs`) cannot reach: a Keychain that refuses a
//! removal or a write after it listed the copies, and the report and switch files.
#![expect(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]

use dybw_peer::keychain::{Entry, Fake, Upserted};
use zeroize::Zeroizing;

use super::*;

/// The fake, but refusing every removal and every write with `Denied`.
#[derive(Default)]
struct Refusing(Fake);

impl Keychain for Refusing {
    fn upsert(&self, _: &Item) -> Result<Upserted, Error> {
        Err(Error::Denied)
    }
    fn delete(&self, _: &str) -> Result<(), Error> {
        Err(Error::Denied)
    }
    fn list_ours(&self) -> Result<Vec<Entry>, Error> {
        self.0.list_ours()
    }
    fn count(&self, service: &str, account: &str) -> Result<usize, Error> {
        self.0.count(service, account)
    }
}

fn mirrored(service: &str) -> Mirrored {
    Mirrored { service: service.into(), account: "me".into(), apps: vec![], dropped: vec![], mark: [7; 32] }
}

fn wanted(id: &str, service: &str) -> Wanted {
    let item = Item {
        id: id.into(),
        service: service.into(),
        account: "me".into(),
        value: Zeroizing::new(b"v".to_vec()),
        apps: vec![],
    };
    Wanted { cipher: id.into(), item: Item { id: format!("p/{id}"), ..item }, copy: mirrored(service) }
}

fn plan(wanted: Vec<Wanted>) -> Plan {
    Plan { wanted, skipped: vec![], held: BTreeMap::new(), ciphers: BTreeMap::new(), prefix: prefix("p") }
}

#[test]
fn a_refused_removal_keeps_the_copy_and_a_refused_write_keeps_the_old_one() {
    let kc = Refusing::default();
    let last = Report { copies: [("gone".into(), mirrored("svc.gone"))].into(), skipped: vec![] };
    let (next, events) = reconcile(&kc, plan(vec![wanted("new", "svc.new")]), &last);
    assert_eq!(next.copies.keys().collect::<Vec<_>>(), ["gone"], "kept for the next run, and nothing new");
    let refused = "the Keychain refused access";
    assert_eq!(next.skipped, [Skip::new("new", Some("svc.new"), refused)]);
    let ops: Vec<_> = events.iter().map(|e| (e.op, e.verdict, e.detail.reason.clone().unwrap())).collect();
    let removal = format!("deleted; not removed: {refused}");
    assert_eq!(
        ops,
        [("keychain-remove", Verdict::Failed, removal), ("keychain-skip", Verdict::Denied, refused.into())]
    );
    // A refused write of an item that had a copy keeps the copy it had.
    let last = Report { copies: [("new".into(), mirrored("svc.old"))].into(), skipped: next.skipped };
    let (next, events) = reconcile(&kc, plan(vec![wanted("new", "svc.new")]), &last);
    assert_eq!(next.copies["new"], mirrored("svc.old"));
    assert!(events.is_empty(), "the same skip is not reported twice: {events:?}");
}

#[test]
fn the_report_and_the_switch_are_files_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let (switch, file) = (dir.path().join("p/keychain"), dir.path().join("p/keychain.json"));
    assert!(!enabled(&switch));
    set_switch(&switch, false).unwrap();
    set_switch(&switch, true).unwrap();
    assert!(enabled(&switch));
    set_switch(&switch, false).unwrap();
    assert!(!enabled(&switch));
    // A link is no switch.
    std::os::unix::fs::symlink(&file, &switch).unwrap();
    std::fs::write(&file, "on").unwrap();
    assert!(!enabled(&switch));
    // A report that does not parse reads as none.
    assert_eq!(read(&dir.path().join("none")).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    assert_eq!(load(&dir.path().join("none")), Report::default());
    assert!(read(&file).is_err());
    assert_eq!(load(&file), Report::default());
    let report = Report { copies: [("c".into(), mirrored("s"))].into(), skipped: vec![Skip::new("k", None, "why")] };
    save(&file, &report).unwrap();
    assert_eq!(load(&file), report);
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&file).unwrap().permissions()) & 0o777,
        0o600
    );
}

#[test]
fn a_run_reads_the_switch_again_before_any_keychain_call() {
    let dir = tempfile::tempdir().unwrap();
    let switch = dir.path().join("keychain");
    let kc = Fake::default();
    // Armed: any Keychain call would take it.
    kc.fail_next(Error::Denied);
    let last = Report { copies: [("c".into(), mirrored("s"))].into(), skipped: vec![] };
    let done = job(Some(plan(vec![wanted("new", "svc.new")])), switch.clone())(&kc, &last);
    assert_eq!(done, (last.clone(), vec![], true), "turned off meanwhile: nothing");
    assert_eq!(kc.list_ours(), Err(Error::Denied), "no Keychain call");
    set_switch(&switch, true).unwrap();
    let (next, _, _) = job(Some(plan(vec![wanted("new", "svc.new")])), switch)(&kc, &Report::default());
    assert!(next.copies.contains_key("new"));
}

#[test]
fn a_removal_the_keychain_refuses_keeps_the_copy_for_the_next() {
    let kc = Refusing::default();
    let last = Report { copies: [("c".into(), mirrored("s"))].into(), skipped: vec![Skip::new("k", None, "why")] };
    let (next, events, known) = clear(&kc, &last, "off", "p", false);
    assert!(known);
    assert_eq!(next, Report { skipped: vec![], ..last });
    assert_eq!(events[0].detail.reason.as_deref(), Some("off; not removed: the Keychain refused access"));
}
