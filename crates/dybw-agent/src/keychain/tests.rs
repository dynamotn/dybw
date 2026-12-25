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

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

use super::switch as switch_of;

fn mirrored(service: &str) -> Mirrored {
    Mirrored {
        service: service.into(),
        account: "me".into(),
        apps: vec![],
        dropped: vec![],
        refused: vec![],
        mark: [7; 32],
        persistent_ref: String::new(),
    }
}

fn wanted(id: &str, service: &str) -> Wanted {
    let item = Item {
        id: id.into(),
        service: service.into(),
        account: "me".into(),
        value: Zeroizing::new(b"v".to_vec()),
        apps: vec![],
        persistent_ref: vec![],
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
    let (next, events, _) = reconcile(&kc, plan(vec![wanted("new", "svc.new")]), &last);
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
    let (next, events, _) = reconcile(&kc, plan(vec![wanted("new", "svc.new")]), &last);
    assert_eq!(next.copies["new"], mirrored("svc.old"));
    assert!(events.is_empty(), "the same skip is not reported twice: {events:?}");
}

#[test]
fn the_report_and_the_switch_are_files_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let (switch, file) = (dir.path().join("p/keychain"), dir.path().join("p/keychain-report.json"));
    let me = me();
    assert_eq!(switch_of(&switch, me), Ok(false));
    set_switch(&switch, false).unwrap();
    set_switch(&switch, true).unwrap();
    assert!(enabled(&switch, me));
    // Trusted only as policy.json is: this user's, and nobody else's to read.
    assert_eq!(switch_of(&switch, me + 1), Err("it is owned by another user".into()));
    std::fs::set_permissions(&switch, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    assert_eq!(switch_of(&switch, me), Err("it must not be accessible to others (chmod 600)".into()));
    assert!(!enabled(&switch, me));
    set_switch(&switch, false).unwrap();
    assert!(!enabled(&switch, me));
    // Under a file: not a switch, and said so.
    let plain = dir.path().join("plain");
    std::fs::write(&plain, "").unwrap();
    assert!(switch_of(&plain.join("below"), me).is_err());
    // A link is no switch.
    std::os::unix::fs::symlink(&file, &switch).unwrap();
    std::fs::write(&file, "on").unwrap();
    assert_eq!(switch_of(&switch, me), Err("it is not a regular file".into()));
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
    let done = job(Some(plan(vec![wanted("new", "svc.new")])), switch.clone(), me())(&kc, &last);
    assert_eq!(done, (last.clone(), vec![], false), "turned off meanwhile: nothing, not even a listing");
    assert_eq!(kc.list_ours(), Err(Error::Denied), "no Keychain call");
    set_switch(&switch, true).unwrap();
    let (next, _, listed) = job(Some(plan(vec![wanted("new", "svc.new")])), switch, me())(&kc, &Report::default());
    assert!(next.copies.contains_key("new") && listed);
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

#[test]
fn the_switch_and_the_report_can_be_written_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let paths = crate::paths::ProfilePaths::with(dir.path(), &crate::paths::test_profile("p"));
    let report = Report { copies: [("c".into(), mirrored("s"))].into(), skipped: vec![] };
    std::thread::scope(|s| {
        let switch = s.spawn(|| (0..300).try_for_each(|i| set_switch(&paths.keychain, i % 2 == 0)));
        let saved = s.spawn(|| (0..300).try_for_each(|_| save(&paths.keychain_report, &report)));
        switch.join().unwrap().unwrap();
        saved.join().unwrap().unwrap();
    });
    assert_eq!(load(&paths.keychain_report), report);
    assert_eq!(switch_of(&paths.keychain, me()), Ok(false));
}

#[test]
fn a_totp_seed_is_known_however_it_is_written() {
    let uri = "otpauth://totp/x?issuer=a&secret=JBSWY3DPEHPK3PXP&digits=6";
    assert_eq!(*seed(uri), "JBSWY3DPEHPK3PXP");
    assert_eq!(*seed(" jbsw y3dp ehpk 3pxp== "), "JBSWY3DPEHPK3PXP");
    assert_eq!(*seed("STEAM://abcd"), "ABCD");
    assert_eq!(*seed("otpauth://totp/x"), "", "a URI without a secret has none");
    // The key's name in any case, the secret percent-decoded; a `%` that starts no escape is kept.
    assert_eq!(*seed("otpauth://totp/x?Secret=jbsw%20y3dp%3D%3D&x=%zz"), "JBSWY3DP");
    assert_eq!(*seed("otpauth://totp/x?secret=ab%2"), "AB%2");
}

#[test]
fn refused_apps_compare_in_path_order_not_text_order() {
    // Text order puts `/A/Foo-Bar` first (`-` sorts before `/`); `AppPath` order puts `/A/Foo` first.
    let want = Mirrored { apps: vec!["/A/Foo/X.app".into(), "/A/Foo-Bar/Y.app".into()], ..mirrored("s") };
    let last =
        Mirrored { apps: vec!["/A/Foo/X.app".into()], refused: vec!["/A/Foo-Bar/Y.app".into()], ..mirrored("s") };
    assert!(same(&last, &want));
    let other = Mirrored { refused: vec!["/A/Foo-Bar/Z.app".into()], ..last };
    assert!(!same(&other, &want));
    assert!(same(&want, &want) && !same(&mirrored("s"), &want));
}
