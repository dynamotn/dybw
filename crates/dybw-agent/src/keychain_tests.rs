//! The Keychain mirror through the agent (ADR 0026), against the scripted host and the in-memory Keychain: the device
//! switch, what is copied and what is skipped, each change of the vault, what another item holds, a lost copy, a
//! Keychain that fails, and the removals of `disable`, a new login and a purge. No test reaches the real Keychain.
#![expect(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dybw_peer::keychain::{Error, Fake, Keychain};
use dybw_proto::{AgentError, Op, Reply, Target};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::agent::testing::{Rig, invoker, rig, unlock};
use crate::keychain::{Listing, Report};
use crate::paths::ProfilePaths;
use crate::policy::Verdict;
use crate::worker::Cmd;
use crate::write_tests::{ai, enc, login, unknown};

fn field(name: &str, value: &str) -> Value {
    json!({ "name": enc(name), "value": enc(value), "type": 0 })
}

/// A login (user `me`, password `old-pass`) marked with `keychain:id = service` and `extra` fields.
fn marked(id: &str, service: &str, extra: &[(&str, &str)]) -> Value {
    let mut c = login(id, "Name", None);
    let fields: Vec<Value> = [("keychain:id", service)].iter().chain(extra).map(|(n, v)| field(n, v)).collect();
    c["fields"] = json!(fields);
    c
}

fn serve(rig: &Rig, ciphers: &[Value]) {
    rig.host.vault(&json!({ "ciphers": ciphers, "folders": [] }).to_string());
}

fn fake(rig: &Rig) -> Arc<Fake> {
    rig.host.world().keychain.clone()
}

fn paths(dir: &Path, rig: &Rig) -> ProfilePaths {
    ProfilePaths::with(dir, &rig.agent.config.profile(Some("work")).unwrap())
}

async fn work(rig: &Rig, cmd: Cmd) -> Reply {
    rig.agent.on_profile(Some("work"), cmd).await
}

/// Wait for the login, unlock, sync or mirror run in flight.
async fn settle(rig: &Rig) {
    assert_eq!(work(rig, Cmd::Settle).await, Reply::Done);
}

/// A sync, and the mirror run after it.
async fn sync(rig: &Rig, ciphers: &[Value]) {
    serve(rig, ciphers);
    assert_eq!(rig.agent.dispatch(Op::Sync { target: Target::Profile("work".into()) }).await, Reply::Done);
    settle(rig).await;
}

async fn enable(rig: &Rig) -> Reply {
    work(rig, Cmd::KeychainEnable { caller: invoker() }).await
}

async fn disable(rig: &Rig) -> Reply {
    work(rig, Cmd::KeychainDisable { caller: invoker() }).await
}

/// Unlock `work` on `ciphers` with the switch on, and let the first run end.
async fn mirrored(ciphers: &[Value]) -> (tempfile::TempDir, Rig) {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    serve(&rig, ciphers);
    assert_eq!(enable(&rig).await, Reply::Done);
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    (dir, rig)
}

/// The Keychain lines of the audit since the last call: op, cipher id, verdict, reason.
fn audited(rig: &Rig, seen: &mut usize) -> Vec<(&'static str, Option<String>, Verdict, Option<String>)> {
    let events = rig.audit.events();
    let fresh = events.iter().skip(*seen).filter(|e| e.op.starts_with("keychain"));
    let lines = fresh.map(|e| (e.op, e.item.clone(), e.verdict, e.keychain.as_ref().and_then(|k| k.reason.clone())));
    let lines = lines.collect();
    *seen = events.len();
    lines
}

fn line(
    op: &'static str,
    item: &str,
    verdict: Verdict,
    reason: Option<&str>,
) -> (&'static str, Option<String>, Verdict, Option<String>) {
    (op, Some(item.to_owned()), verdict, reason.map(str::to_owned))
}

fn report(dir: &Path, rig: &Rig) -> Report {
    crate::keychain::read(&paths(dir, rig).keychain_report).unwrap()
}

/// The value, service, account and apps of a copy.
fn stored(rig: &Rig, id: &str) -> Option<(String, String, String, Vec<PathBuf>)> {
    let s = fake(rig).stored(&format!("work/{id}"))?;
    Some((String::from_utf8(s.value.to_vec()).unwrap(), s.service, s.account, s.apps))
}

fn copy(value: &str, service: &str, account: &str) -> Option<(String, String, String, Vec<PathBuf>)> {
    Some((value.into(), service.into(), account.into(), vec![]))
}

/// The test invoker, detached: its parent is gone, so it may be an AI agent's leftover (ADR 0026: refused).
fn detached() -> crate::caller::Caller {
    let mut caller = invoker();
    if let crate::caller::Caller::Invoker { at, .. } = &mut caller {
        at.detached = true;
    }
    caller
}

/// An `.app` bundle under `dir`, by its resolved path.
fn app(dir: &Path, name: &str) -> PathBuf {
    let bundle = dir.join(name);
    std::fs::create_dir_all(bundle.join("Contents")).unwrap();
    std::fs::write(bundle.join("Contents/Info.plist"), "<plist/>").unwrap();
    bundle.canonicalize().unwrap()
}

#[tokio::test]
async fn a_synced_marker_exports_nothing_while_the_switch_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    let ciphers = [marked("c1", "svc.one", &[])];
    serve(&rig, &ciphers);
    // Armed: the first Keychain call of any kind would take it.
    fake(&rig).fail_next(Error::Denied);
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    sync(&rig, &ciphers).await;
    assert_eq!(fake(&rig).list_ours(), Err(Error::Denied), "no Keychain call while the switch is off");
    assert_eq!(rig.agent.opens("work").await, 0, "and no item opened");
    assert!(!paths(dir.path(), &rig).keychain_report.exists());
    let mut seen = 0;
    assert!(audited(&rig, &mut seen).is_empty());
    // Turned on, an unlocked profile is mirrored at once.
    assert_eq!(enable(&rig).await, Reply::Done);
    settle(&rig).await;
    assert_eq!(stored(&rig, "c1"), copy("old-pass", "svc.one", "me"));
    let switch = paths(dir.path(), &rig).keychain;
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&switch).unwrap().permissions()) & 0o777,
        0o600
    );
    let add = line("keychain-add", "c1", Verdict::Confirmed, None);
    assert_eq!(audited(&rig, &mut seen), [("keychain-enable", None, Verdict::Confirmed, None), add]);
    let last = rig.audit.events().last().cloned().unwrap();
    assert_eq!(last.caller, crate::worker::the_agent(), "a run is the agent's own");
    let detail = last.keychain.unwrap();
    assert_eq!((detail.service.as_deref(), detail.account.as_deref()), (Some("svc.one"), Some("me")));
    assert!(!format!("{:?}", rig.audit.events()).contains("old-pass"), "never the value");
    assert!(!std::fs::read_to_string(paths(dir.path(), &rig).keychain_report).unwrap().contains("old-pass"));
}

#[tokio::test]
async fn copies_follow_each_change_of_the_vault() {
    let apps = tempfile::tempdir().unwrap();
    let one = app(apps.path(), "One.app");
    let c2 = marked("c2", "svc.two", &[("keychain:account", "robot"), ("keychain:password", "field-secret")]);
    let mut ciphers = vec![marked("c1", "svc.one", &[]), c2, marked("c3", "svc.three", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let mut seen = 0;
    // In the order of their services.
    let adds = ["c1", "c3", "c2"].map(|id| line("keychain-add", id, Verdict::Confirmed, None));
    assert_eq!(audited(&rig, &mut seen)[1..], adds);
    assert_eq!(stored(&rig, "c2"), copy("field-secret", "svc.two", "robot"));
    // Nothing changed: nothing is written.
    sync(&rig, &ciphers).await;
    assert!(audited(&rig, &mut seen).is_empty());
    // A new value replaces the copy (no item is ever updated in place).
    ciphers[0]["login"]["password"] = json!(enc("new-pass"));
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-replace", "c1", Verdict::Confirmed, None)]);
    assert_eq!(stored(&rig, "c1"), copy("new-pass", "svc.one", "me"));
    // Another app list replaces the copy.
    ciphers[0]["fields"].as_array_mut().unwrap().push(field("keychain:app", &format!("\n {}\n", one.display())));
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-replace", "c1", Verdict::Confirmed, None)]);
    assert_eq!(stored(&rig, "c1").unwrap().3, std::slice::from_ref(&one));
    assert_eq!(report(dir.path(), &rig).copies["c1"].apps, [one.display().to_string()]);
    // Excluded now (a reprompt): the copy goes, saying why; marked again without it, it comes back.
    ciphers[2]["reprompt"] = json!(1);
    sync(&rig, &ciphers).await;
    let lines = [
        line("keychain-remove", "c3", Verdict::Confirmed, Some("reprompt")),
        line("keychain-skip", "c3", Verdict::Denied, Some("reprompt")),
    ];
    assert_eq!(audited(&rig, &mut seen), lines);
    assert!(fake(&rig).stored("work/c3").is_none());
    ciphers[2]["reprompt"] = json!(0);
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-add", "c3", Verdict::Confirmed, None)]);
    // Trashed, unmarked, deleted: each copy goes, saying why.
    ciphers[0]["deletedDate"] = json!("2026-02-01T00:00:00.000Z");
    ciphers[1]["fields"] = json!([]);
    ciphers.pop();
    sync(&rig, &ciphers).await;
    let removed = [("c1", "trashed"), ("c2", "unmarked"), ("c3", "deleted")]
        .map(|(id, why)| line("keychain-remove", id, Verdict::Confirmed, Some(why)));
    assert_eq!(audited(&rig, &mut seen), removed);
    assert!(fake(&rig).all().is_empty());
    assert_eq!(report(dir.path(), &rig), Report::default());
}

#[tokio::test]
async fn excluded_items_never_reach_the_keychain_and_each_says_why() {
    let mut ssh = marked("k1", "svc.ssh", &[]);
    ssh["type"] = json!(5);
    let mut note = marked("n1", "svc.note", &[]);
    note["type"] = json!(2);
    let mut reprompt = marked("r1", "svc.reprompt", &[]);
    reprompt["reprompt"] = json!(1);
    let mut own = marked("t2", "svc.own", &[("keychain:password", " JBSWY3DPEHPK3PXP ")]);
    own["login"]["totp"] = json!(enc("JBSWY3DPEHPK3PXP"));
    let mut spaced = marked("t3", "svc.spaced", &[("keychain:password", "jbsw y3dp ehpk 3pxp")]);
    spaced["login"]["totp"] = json!(enc("otpauth://totp/x?issuer=a&secret=JBSWY3DPEHPK3PXP"));
    let mut steam = marked("t4", "svc.steam", &[("keychain:password", "abcdefgh")]);
    steam["login"]["totp"] = json!(enc("steam://ABCDEFGH"));
    let mut padded = marked("t6", "svc.padded", &[("keychain:password", "JBSWY3DP==")]);
    padded["login"]["totp"] = json!(enc("jbsw y3dp"));
    let mut trashed = marked("x1", "svc.trash", &[]);
    trashed["deletedDate"] = json!("2026-02-01T00:00:00.000Z");
    let mut first = marked("d1", "svc.dup", &[]);
    first["creationDate"] = json!("2025-01-01T00:00:00.000Z");
    let ciphers = [
        ssh,
        note,
        reprompt,
        marked("t1", "svc.otp", &[("keychain:password", "OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP")]),
        own,
        spaced,
        steam,
        marked("t5", "svc.steamuri", &[("keychain:password", "Steam://ABCDEFGH")]),
        padded,
        trashed,
        first,
        marked("d2", "svc.dup", &[]),
        marked("i1", "bad\0service", &[]),
        marked("b1", "svc.bytes", &[("keychain:password", "AAEC"), ("keychain:encoding", "base64")]),
        // Bytes that are not text: never a seed, unless they start as a URI of one.
        marked("b2", "svc.binary", &[("keychain:password", "/w=="), ("keychain:encoding", "base64")]),
        marked("b3", "svc.binuri", &[("keychain:password", "b3RwYXV0aDovL/8="), ("keychain:encoding", "base64")]),
    ];
    let (dir, rig) = mirrored(&ciphers).await;
    // Only the base64 items and the winner of the two that share a service are copied.
    let ids: Vec<_> = fake(&rig).all().into_iter().map(|s| s.id.unwrap()).collect();
    assert!(ids.iter().all(|id| id.starts_with("work/")), "labelled per profile: {ids:?}");
    let mut ids: Vec<_> = ids.iter().map(|id| id.trim_start_matches("work/").to_owned()).collect();
    ids.sort();
    assert_eq!(ids, ["b1", "b2", "d1"]);
    assert_eq!(fake(&rig).stored("work/b1").unwrap().value.to_vec(), [0, 1, 2]);
    let skipped: Vec<_> = report(dir.path(), &rig).skipped.into_iter().map(|s| (s.item, s.reason)).collect();
    let want = [
        ("k1", "wrong-type"),
        ("i1", "invalid-id"),
        ("d2", "duplicate of d1"),
        ("b3", "totp-seed"),
        ("n1", "note-value"),
        ("t1", "totp-seed"),
        ("t2", "totp-seed"),
        ("t6", "totp-seed"),
        ("r1", "reprompt"),
        ("t3", "totp-seed"),
        ("t4", "totp-seed"),
        ("t5", "totp-seed"),
    ];
    assert_eq!(skipped, want.map(|(i, r)| (i.to_owned(), r.to_owned())));
    let mut seen = 0;
    let skips: Vec<_> = want.iter().map(|(i, r)| line("keychain-skip", i, Verdict::Denied, Some(r))).collect();
    let adds = ["b2", "b1", "d1"].map(|id| line("keychain-add", id, Verdict::Confirmed, None));
    let mut all = vec![("keychain-enable", None, Verdict::Confirmed, None)];
    all.extend(adds);
    all.extend(skips);
    assert_eq!(audited(&rig, &mut seen), all);
    // Reported once: the same skips at the next sync are not audited again.
    sync(&rig, &ciphers).await;
    assert!(audited(&rig, &mut seen).is_empty());
}

#[tokio::test]
async fn bad_app_paths_are_left_out_and_reported() {
    let apps = tempfile::tempdir().unwrap();
    let (good, refused) = (app(apps.path(), "Good.app"), app(apps.path(), "Refused.app"));
    std::fs::create_dir_all(apps.path().join("Bare.app")).unwrap();
    let list = [
        "relative/X.app".to_owned(),
        "/nonexistent/Y.app".to_owned(),
        apps.path().join("Bare.app").display().to_string(),
        good.display().to_string(),
        refused.display().to_string(),
        good.display().to_string(),
    ];
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    fake(&rig).refuse_app(&refused);
    serve(&rig, &[marked("c1", "svc.one", &[("keychain:app", &list.join("\n"))])]);
    assert_eq!(enable(&rig).await, Reply::Done);
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    assert_eq!(stored(&rig, "c1").unwrap().3, std::slice::from_ref(&good), "the copy trusts the good app only");
    let bare = format!("{} (not an .app bundle)", apps.path().join("Bare.app").display());
    let dropped =
        ["relative/X.app (not an absolute path)".to_owned(), "/nonexistent/Y.app (no such file)".to_owned(), bare];
    assert_eq!(report(dir.path(), &rig).copies["c1"].dropped, dropped);
    let add = rig.audit.events().into_iter().find(|e| e.op == "keychain-add").unwrap().keychain.unwrap();
    let mut all = dropped.to_vec();
    all.push(format!("{} (the Keychain refused it)", refused.display()));
    assert_eq!(add.dropped, all);
    assert_eq!(add.apps.len(), 2, "the apps asked for: {:?}", add.apps);
    // The report lists the apps the copy trusts, and the refused one apart; it forces no replace at the next sync.
    let c1 = &report(dir.path(), &rig).copies["c1"];
    assert_eq!(
        (c1.apps.clone(), c1.refused.clone()),
        (vec![good.display().to_string()], vec![refused.display().to_string()])
    );
    let mut seen = rig.audit.events().len();
    sync(&rig, &[marked("c1", "svc.one", &[("keychain:app", &list.join("\n"))])]).await;
    assert!(audited(&rig, &mut seen).is_empty());
}

#[tokio::test]
async fn a_switch_that_is_not_trusted_is_off() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let switch = paths(dir.path(), &rig).keychain;
    std::fs::set_permissions(&switch, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    fake(&rig).fail_next(Error::Denied);
    sync(&rig, &[marked("c1", "svc.moved", &[])]).await;
    assert_eq!(fake(&rig).list_ours(), Err(Error::Denied), "no Keychain call");
    assert_eq!(stored(&rig, "c1"), copy("old-pass", "svc.one", "me"));
}

#[tokio::test]
async fn an_item_another_keychain_item_holds_is_left_alone_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    fake(&rig).add_foreign("svc.one", "me");
    fake(&rig).add_foreign("svc.taken", "me");
    let mut ciphers = vec![marked("c1", "svc.one", &[]), marked("c2", "svc.two", &[])];
    serve(&rig, &ciphers);
    assert_eq!(enable(&rig).await, Reply::Done);
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    let taken = "another Keychain item has this service and account";
    let mut seen = 0;
    let lines = audited(&rig, &mut seen);
    assert_eq!(
        lines[1..],
        [
            line("keychain-add", "c2", Verdict::Confirmed, None),
            line("keychain-skip", "c1", Verdict::Denied, Some(taken))
        ]
    );
    assert_eq!(fake(&rig).all().iter().filter(|s| s.id.is_none()).count(), 2, "the foreign items are untouched");
    // A foreign item that comes to share a copy's service and account: the copy is kept, and that is said once.
    fake(&rig).add_foreign("svc.two", "me");
    sync(&rig, &ciphers).await;
    sync(&rig, &ciphers).await;
    let shared = "another Keychain item came to share its service and account; its copy is kept";
    assert_eq!(audited(&rig, &mut seen), [line("keychain-skip", "c2", Verdict::Denied, Some(shared))]);
    assert!(fake(&rig).stored("work/c2").is_some());
    // A copy moved onto a service another item holds stays where it was.
    ciphers[1] = marked("c2", "svc.taken", &[]);
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-skip", "c2", Verdict::Denied, Some(taken))]);
    assert_eq!(stored(&rig, "c2"), copy("old-pass", "svc.two", "me"));
    assert_eq!(report(dir.path(), &rig).copies["c2"].service, "svc.two");
}

#[tokio::test]
async fn a_lost_copy_is_audited_and_written_again() {
    let apps = tempfile::tempdir().unwrap();
    let one = app(apps.path(), "One.app");
    let mut ciphers = vec![marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let mut seen = 0;
    audited(&rig, &mut seen);
    fake(&rig).lose_on_replace(-25293);
    ciphers[0] = marked("c1", "svc.one", &[("keychain:app", &one.display().to_string())]);
    sync(&rig, &ciphers).await;
    let lost = "the old Keychain copy was removed and the new one could not be added (OSStatus -25293)";
    assert_eq!(audited(&rig, &mut seen), [line("keychain-lost", "c1", Verdict::Failed, Some(lost))]);
    assert!(fake(&rig).stored("work/c1").is_none() && !report(dir.path(), &rig).copies.contains_key("c1"));
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-add", "c1", Verdict::Confirmed, None)]);
}

/// An item another program made with a copy's label (and generic attribute and comment), with an access list that
/// lets any app read it: the value never goes into it, before the first run or after it. Each write deletes it and
/// adds the copy with dybw's own access list.
#[tokio::test]
async fn an_item_planted_with_the_label_of_a_copy_is_replaced_not_written_into() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    let mut ciphers = vec![marked("c1", "svc.one", &[])];
    serve(&rig, &ciphers);
    fake(&rig).plant("work/c1", "svc.one", "me");
    assert_eq!(enable(&rig).await, Reply::Done);
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    let mut seen = 0;
    assert_eq!(audited(&rig, &mut seen)[1..], [line("keychain-replace", "c1", Verdict::Confirmed, None)]);
    let only = |value: &str| {
        let all = fake(&rig).all();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all.iter().all(|s| !s.planted && s.value.as_slice() == value.as_bytes()), "{all:?}");
    };
    only("old-pass");
    // Deleted and planted again at the same service and account, then the vault value changes: still replaced.
    fake(&rig).delete("work/c1").unwrap();
    fake(&rig).plant("work/c1", "svc.one", "me");
    ciphers[0]["login"]["password"] = json!(enc("new-pass"));
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-replace", "c1", Verdict::Confirmed, None)]);
    only("new-pass");
}

#[tokio::test]
async fn a_keychain_error_never_fails_the_unlock_or_the_sync() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    let ciphers = [marked("c1", "svc.one", &[])];
    serve(&rig, &ciphers);
    assert_eq!(enable(&rig).await, Reply::Done);
    fake(&rig).fail_next(Error::Unavailable);
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    let mut seen = 0;
    let unread = Some("the Keychain cannot be read: the Keychain is not available".to_owned());
    assert_eq!(audited(&rig, &mut seen)[1..], [("keychain-skip", None, Verdict::Denied, unread)]);
    assert!(fake(&rig).all().is_empty());
    // Kept in the report: the same failure at the next sync is not audited again.
    assert_eq!(report(dir.path(), &rig).skipped.len(), 1);
    fake(&rig).fail_next(Error::Unavailable);
    sync(&rig, &ciphers).await;
    assert!(audited(&rig, &mut seen).is_empty());
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-add", "c1", Verdict::Confirmed, None)]);
    assert!(report(dir.path(), &rig).skipped.is_empty(), "gone once the Keychain answers");
}

#[tokio::test]
async fn a_copy_of_an_item_that_cannot_be_read_now_is_kept() {
    let mut ciphers = vec![marked("c1", "svc.one", &[]), marked("c2", "svc.two", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let mut seen = 0;
    audited(&rig, &mut seen);
    // An organization this account holds no key for, and a feature of a newer dybw.
    ciphers[0]["organizationId"] = json!("org-x");
    ciphers[1]["fields"].as_array_mut().unwrap().push(field("dybw:requires", "keychain:future"));
    sync(&rig, &ciphers).await;
    let unread = "cannot be read (OrganizationKeyMissing); its copy is kept";
    let lines = [
        line("keychain-skip", "c2", Verdict::Denied, Some("newer-format")),
        line("keychain-skip", "c1", Verdict::Denied, Some(unread)),
    ];
    assert_eq!(audited(&rig, &mut seen), lines);
    assert_eq!(fake(&rig).all().len(), 2);
    assert_eq!(report(dir.path(), &rig).copies.len(), 2);
}

#[tokio::test]
async fn only_an_attached_named_invoker_turns_the_mirror_on_or_off() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    let switch = paths(dir.path(), &rig).keychain;
    for caller in [ai(), unknown(), detached()] {
        let on = work(&rig, Cmd::KeychainEnable { caller: caller.clone() }).await;
        let off = work(&rig, Cmd::KeychainDisable { caller }).await;
        assert_eq!((on, off), (Reply::Error { error: AgentError::Denied }, Reply::Error { error: AgentError::Denied }));
    }
    assert!(!switch.exists());
    let mut seen = 0;
    let denied = |op| (op, None, Verdict::Denied, None);
    let lines = audited(&rig, &mut seen);
    let pair = [denied("keychain-enable"), denied("keychain-disable")];
    assert_eq!(lines, [pair.clone(), pair.clone(), pair].concat());
    // A switch that cannot be written or removed (a directory in its place) fails, audited.
    std::fs::create_dir_all(&switch).unwrap();
    assert_eq!(enable(&rig).await, Reply::Error { error: AgentError::Internal });
    assert_eq!(disable(&rig).await, Reply::Error { error: AgentError::Internal });
    let failed = |op| (op, None, Verdict::Failed, None);
    assert_eq!(audited(&rig, &mut seen), [failed("keychain-enable"), failed("keychain-disable")]);
    // Turned on while locked: the run waits for the unlock.
    std::fs::remove_dir(&switch).unwrap();
    serve(&rig, &[marked("c1", "svc.one", &[])]);
    assert_eq!(enable(&rig).await, Reply::Done);
    settle(&rig).await;
    assert!(fake(&rig).all().is_empty());
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    assert!(fake(&rig).stored("work/c1").is_some());
}

fn plant(rig: &Rig, id: &str, service: &str) {
    let item = dybw_peer::keychain::Item {
        id: id.into(),
        service: service.into(),
        account: "x".into(),
        value: Zeroizing::new(b"v".to_vec()),
        apps: vec![],
    };
    fake(rig).upsert(&item).unwrap();
}

#[tokio::test]
async fn disable_removes_every_copy_of_this_profile_and_nothing_else() {
    let ciphers = [marked("c1", "svc.one", &[]), marked("c2", "svc.two", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    // Another profile's copy (of a cipher with the same id), a copy of ours no report lists (a run killed before it
    // saved), and a foreign item.
    plant(&rig, "home/c1", "svc.other");
    plant(&rig, "work/orphan", "svc.orphan");
    fake(&rig).add_foreign("svc.foreign", "me");
    let mut seen = 0;
    audited(&rig, &mut seen);
    // A Keychain that cannot be listed: which copies there are is unknown, so the disable fails; the switch is off.
    fake(&rig).fail_next(Error::Denied);
    assert_eq!(disable(&rig).await, Reply::Error { error: AgentError::Internal });
    let unread = Some("the Keychain cannot be read: the Keychain refused access".to_owned());
    let lines = [("keychain-skip", None, Verdict::Denied, unread), ("keychain-disable", None, Verdict::Failed, None)];
    assert_eq!(audited(&rig, &mut seen), lines);
    assert!(!paths(dir.path(), &rig).keychain.exists(), "the switch is off");
    assert_eq!(fake(&rig).all().len(), 5);
    // Tried again (the report still lists copies), every copy of this profile goes.
    assert_eq!(disable(&rig).await, Reply::Done);
    let why = "the mirror was turned off";
    let lines = [
        line("keychain-remove", "c1", Verdict::Confirmed, Some(why)),
        line("keychain-remove", "c2", Verdict::Confirmed, Some(why)),
        line("keychain-remove", "orphan", Verdict::Confirmed, Some(why)),
        ("keychain-disable", None, Verdict::Confirmed, None),
    ];
    assert_eq!(audited(&rig, &mut seen), lines);
    let left: Vec<_> = fake(&rig).all().into_iter().map(|s| s.service).collect();
    assert_eq!(left, ["svc.other", "svc.foreign"]);
    assert_eq!(report(dir.path(), &rig), Report::default());
    // Off: a sync copies nothing.
    sync(&rig, &ciphers).await;
    assert_eq!(fake(&rig).all().len(), 2);
    assert!(audited(&rig, &mut seen).is_empty());
    // Disabled again with nothing to remove: no Keychain call at all.
    fake(&rig).fail_next(Error::Denied);
    assert_eq!(disable(&rig).await, Reply::Done);
    assert_eq!(fake(&rig).list_ours(), Err(Error::Denied));
}

#[tokio::test]
async fn a_run_removes_copies_of_this_profile_no_report_lists_and_counts_another_profiles_as_foreign() {
    // c2's service and account are those of another profile's copy.
    let ciphers = [marked("c1", "svc.one", &[]), marked("c2", "svc.two", &[("keychain:account", "x")])];
    let (dir, rig) = mirrored(&ciphers[..1]).await;
    plant(&rig, "work/c9", "svc.nine");
    plant(&rig, "home/c2", "svc.two");
    plant(&rig, "home/c9", "svc.home");
    let mut seen = 0;
    audited(&rig, &mut seen);
    sync(&rig, &ciphers).await;
    let taken = "another Keychain item has this service and account";
    let lines = [
        line("keychain-remove", "c9", Verdict::Confirmed, Some("deleted")),
        line("keychain-skip", "c2", Verdict::Denied, Some(taken)),
    ];
    assert_eq!(audited(&rig, &mut seen), lines);
    let mut ids: Vec<_> = fake(&rig).all().into_iter().map(|s| s.id.unwrap()).collect();
    ids.sort();
    assert_eq!(ids, ["home/c2", "home/c9", "work/c1"], "another profile's copies are left alone");
    assert_eq!(report(dir.path(), &rig).copies.keys().collect::<Vec<_>>(), ["c1"]);
}

#[tokio::test]
async fn a_new_login_and_a_purge_remove_the_copies_and_turn_the_switch_off() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let switch = paths(dir.path(), &rig).keychain;
    rig.host.answer(crate::host::fake::Answer::Text("user.0b3b6d1e-6f3a-4a52-9f54-2f1c8f0c9a11"));
    rig.host.answer(crate::host::fake::Answer::Text("abcdefghij0123456789"));
    assert_eq!(rig.agent.dispatch(Op::Login { profile: Some("work".into()) }).await, Reply::Done);
    assert!(fake(&rig).all().is_empty() && !switch.exists());
    let remove = rig.audit.events().into_iter().find(|e| e.op == "keychain-remove").unwrap();
    assert_eq!((remove.caller, remove.keychain.unwrap().reason.as_deref()), (invoker(), Some("a new login")));
    assert_eq!(enable(&rig).await, Reply::Done);
    settle(&rig).await;
    assert!(fake(&rig).stored("work/c1").is_some());
    rig.host.allow();
    assert_eq!(rig.agent.dispatch(Op::Purge { profile: Some("work".into()) }).await, Reply::Done);
    assert!(fake(&rig).all().is_empty() && !switch.exists());
    let last = rig.audit.events().into_iter().rfind(|e| e.op == "keychain-remove").unwrap();
    assert_eq!(last.keychain.unwrap().reason.as_deref(), Some("the profile was purged"));
    assert!(!rig.audit.events().iter().any(|e| e.op == "keychain-clear"), "nothing failed");
}

#[tokio::test]
async fn a_login_or_a_purge_whose_removal_fails_says_so() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let p = paths(dir.path(), &rig);
    let cleared = |rig: &Rig| {
        rig.audit.events().into_iter().filter(|e| e.op == "keychain-clear").map(|e| e.verdict).collect::<Vec<_>>()
    };
    // A switch that cannot be removed (a directory in its place).
    std::fs::remove_file(&p.keychain).unwrap();
    std::fs::create_dir(&p.keychain).unwrap();
    rig.host.answer(crate::host::fake::Answer::Text("user.0b3b6d1e-6f3a-4a52-9f54-2f1c8f0c9a11"));
    rig.host.answer(crate::host::fake::Answer::Text("abcdefghij0123456789"));
    assert_eq!(rig.agent.dispatch(Op::Login { profile: Some("work".into()) }).await, Reply::Done);
    assert_eq!(cleared(&rig), [Verdict::Failed]);
    std::fs::remove_dir(&p.keychain).unwrap();
    // A report that cannot be read.
    std::fs::remove_file(&p.keychain_report).unwrap();
    std::fs::create_dir(&p.keychain_report).unwrap();
    rig.host.allow();
    assert_eq!(rig.agent.dispatch(Op::Purge { profile: Some("work".into()) }).await, Reply::Done);
    assert_eq!(cleared(&rig), [Verdict::Failed, Verdict::Failed]);
}

#[tokio::test]
async fn turning_the_mirror_on_for_an_expired_profile_copies_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    serve(&rig, &[marked("k1", "svc", &[])]);
    unlock(&rig.agent, &rig.host, "work").await;
    // Past the 5 minutes of `work`, and no tick ran.
    let late = std::time::Duration::from_secs(360);
    rig.clock.advance(late, late);
    assert_eq!(enable(&rig).await, Reply::Done);
    settle(&rig).await;
    assert_eq!(stored(&rig, "k1"), None);
    // The next unlock mirrors it.
    unlock(&rig.agent, &rig.host, "work").await;
    settle(&rig).await;
    assert_eq!(stored(&rig, "k1"), copy("old-pass", "svc", "me"));
}

#[tokio::test]
async fn a_mirror_run_queued_before_the_machine_slept_copies_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    serve(&rig, &[marked("k1", "svc", &[])]);
    unlock(&rig.agent, &rig.host, "work").await;
    let (worker, now) = (rig.agent.running("work").unwrap(), rig.agent.clock.mono());
    // The worker takes the three commands in one go: the run the second asks for waits behind the third.
    let ((go, first), (wake, second)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
    let _first = worker.post(Cmd::Block(first), now);
    let enabled = worker.post(Cmd::KeychainEnable { caller: invoker() }, now);
    let _second = worker.post(Cmd::Block(second), now);
    go.send(()).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    rig.clock.advance(std::time::Duration::from_secs(3600), std::time::Duration::from_secs(1));
    wake.send(()).unwrap();
    assert_eq!(enabled.await.unwrap(), Reply::Done);
    // Nothing that would look at the clocks before the run has ended.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(stored(&rig, "k1"), None);
}

#[tokio::test]
async fn a_lock_does_not_cancel_a_disable() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let worker = rig.agent.running("work").unwrap();
    let now = crate::agent::Clock::mono(&*rig.clock);
    // A sync that never ends holds `op`; the disable waits for it, then a lock comes.
    rig.host.world().sync_hangs = true;
    let _sync = worker.post(Cmd::Sync, now);
    let off = worker.post(Cmd::KeychainDisable { caller: invoker() }, now);
    assert_eq!(work(&rig, Cmd::Lock).await, Reply::Done);
    assert_eq!(off.await.unwrap(), Reply::Done, "the lock cancelled the sync, not the disable");
    assert!(!paths(dir.path(), &rig).keychain.exists() && fake(&rig).all().is_empty());
}

#[tokio::test]
async fn a_lock_does_not_cancel_a_purge() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let worker = rig.agent.running("work").unwrap();
    let now = crate::agent::Clock::mono(&*rig.clock);
    // A sync that never ends holds `op`; the purge, confirmed, waits for it, then a lock comes.
    rig.host.world().sync_hangs = true;
    let _sync = worker.post(Cmd::Sync, now);
    rig.host.allow();
    let still = crate::worker::Recheck::new(|| true);
    let purge = worker.post(Cmd::Purge { caller: invoker(), still }, now);
    assert_eq!(work(&rig, Cmd::Lock).await, Reply::Done);
    assert_eq!(purge.await.unwrap(), Reply::Done, "the lock cancelled the sync, not the purge");
    let p = paths(dir.path(), &rig);
    assert!(!p.cache.exists() && !p.keychain.exists() && fake(&rig).all().is_empty());
}

#[tokio::test]
async fn the_listing_shows_an_ai_caller_names_only() {
    let apps = tempfile::tempdir().unwrap();
    let one = app(apps.path(), "One.app");
    let (_dir, rig) = mirrored(&[marked("c1", "svc.one", &[("keychain:app", &one.display().to_string())])]).await;
    let rig = &rig;
    let listing = |names_only| async move {
        let (out, rx) = tokio::sync::oneshot::channel();
        assert_eq!(work(rig, Cmd::KeychainList { names_only, out }).await, Reply::Done);
        rx.await.unwrap()
    };
    let Listing { enabled, report } = listing(false).await;
    let c1 = &report.copies["c1"];
    assert!(enabled);
    assert_eq!((c1.service.as_str(), c1.account.as_str(), c1.apps.len()), ("svc.one", "me", 1));
    let Listing { report, .. } = listing(true).await;
    let c1 = &report.copies["c1"];
    assert_eq!((c1.service.as_str(), c1.account.as_str(), c1.apps.len()), ("svc.one", "", 0));
    assert!(report.skipped.iter().all(|s| s.reason.is_empty()));
}

#[tokio::test]
async fn a_report_that_cannot_be_read_or_saved_still_leaves_the_audit_and_fails_a_disable() {
    let ciphers = vec![marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    // A directory in its place: no one, root included, reads or replaces it.
    let file = paths(dir.path(), &rig).keychain_report;
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let mut seen = 0;
    audited(&rig, &mut seen);
    // Read as no report: the copy is written again (replaced), and that is audited though it cannot be saved.
    sync(&rig, &ciphers).await;
    assert_eq!(audited(&rig, &mut seen), [line("keychain-replace", "c1", Verdict::Confirmed, None)]);
    // A disable finds the copy by its label and removes it, but says it failed: the report is not what it should be.
    assert_eq!(disable(&rig).await, Reply::Error { error: AgentError::Internal });
    let why = Some("the mirror was turned off");
    let lines =
        [line("keychain-remove", "c1", Verdict::Confirmed, why), ("keychain-disable", None, Verdict::Failed, None)];
    assert_eq!(audited(&rig, &mut seen), lines);
    assert!(!paths(dir.path(), &rig).keychain.exists(), "the switch is off all the same");
    assert!(fake(&rig).all().is_empty());
    // Switch off, but the report still cannot be read: a copy of ours may be anywhere, so the Keychain is asked.
    plant(&rig, "work/orphan", "svc.orphan");
    assert_eq!(disable(&rig).await, Reply::Error { error: AgentError::Internal });
    assert_eq!(audited(&rig, &mut seen)[0], line("keychain-remove", "orphan", Verdict::Confirmed, why));
    assert!(fake(&rig).all().is_empty());
}

#[tokio::test]
async fn a_report_that_does_not_parse_is_written_again_by_a_removal() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    assert_eq!(disable(&rig).await, Reply::Done);
    let file = paths(dir.path(), &rig).keychain_report;
    std::fs::write(&file, "not a report").unwrap();
    plant(&rig, "work/orphan", "svc.orphan");
    // A Keychain that cannot be listed meanwhile: the report is left as it is, so the next disable still asks.
    fake(&rig).fail_next(Error::Denied);
    assert_eq!(disable(&rig).await, Reply::Error { error: AgentError::Internal });
    assert!(crate::keychain::read(&file).is_err(), "not replaced by an empty report");
    // The copies are found by their label, and the report is written again: the disable succeeds, and so do the next.
    assert_eq!(disable(&rig).await, Reply::Done);
    assert!(fake(&rig).all().is_empty());
    assert_eq!(report(dir.path(), &rig), Report::default());
    assert_eq!(disable(&rig).await, Reply::Done);
}

#[tokio::test]
async fn a_report_that_does_not_parse_is_kept_by_a_run_that_cannot_list_the_keychain() {
    let ciphers = [marked("c1", "svc.one", &[])];
    let (dir, rig) = mirrored(&ciphers).await;
    let file = paths(dir.path(), &rig).keychain_report;
    std::fs::write(&file, "not a report").unwrap();
    fake(&rig).fail_next(Error::Denied);
    sync(&rig, &ciphers).await;
    assert_eq!(std::fs::read(&file).unwrap(), b"not a report", "not replaced before the Keychain was listed");
    sync(&rig, &ciphers).await;
    assert_eq!(report(dir.path(), &rig).copies.keys().collect::<Vec<_>>(), ["c1"]);
}

#[tokio::test]
async fn through_the_socket_only_an_attached_named_invoker_turns_the_mirror_on_or_off() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path());
    let switch = paths(dir.path(), &rig).keychain;
    let on = || Op::KeychainEnable { profile: Some("work".into()) };
    let off = || Op::KeychainDisable { profile: None };
    for caller in [ai(), unknown(), detached()] {
        let denied = Reply::Error { error: AgentError::Denied };
        assert_eq!(rig.agent.dispatch_as(on(), caller.clone()).await, denied);
        assert_eq!(rig.agent.dispatch_as(off(), caller).await, denied);
    }
    assert!(!switch.exists());
    // Refused before the worker, which is not even started: one line each, under the worker's own names.
    assert_eq!(rig.agent.worker_count(), 0);
    let mut seen = 0;
    let denied = |op| (op, None, Verdict::Denied, None);
    let lines = audited(&rig, &mut seen);
    let pair = [denied("keychain-enable"), denied("keychain-disable")];
    assert_eq!(lines, [pair.clone(), pair.clone(), pair].concat());
    assert_eq!(rig.agent.dispatch(on()).await, Reply::Done);
    assert!(switch.exists());
    assert_eq!(rig.agent.dispatch(off()).await, Reply::Done);
    assert!(!switch.exists());
    let confirmed = |op| (op, None, Verdict::Confirmed, None);
    assert_eq!(audited(&rig, &mut seen), [confirmed("keychain-enable"), confirmed("keychain-disable")]);
}

#[tokio::test]
async fn the_listing_through_the_socket_shows_an_ai_caller_services_and_ids_only() {
    let apps = tempfile::tempdir().unwrap();
    let one = app(apps.path(), "One.app");
    let mut skipped = marked("c2", "svc.two", &[]);
    skipped["reprompt"] = json!(1);
    let ciphers = [marked("c1", "svc.one", &[("keychain:app", &format!("{}\nrelative.app", one.display()))]), skipped];
    let (_dir, rig) = mirrored(&ciphers).await;
    let list = || Op::KeychainList { profile: None };
    let full = Reply::Keychain {
        enabled: true,
        copies: vec![dybw_proto::KeychainCopy {
            item: "c1".into(),
            service: "svc.one".into(),
            account: "me".into(),
            apps: vec![one.display().to_string()],
            dropped: vec!["relative.app (not an absolute path)".into()],
            refused: vec![],
        }],
        skipped: vec![dybw_proto::KeychainSkip {
            item: "c2".into(),
            service: Some("svc.two".into()),
            reason: "reprompt".into(),
        }],
    };
    let got = rig.agent.dispatch(list()).await;
    assert_eq!(got, full);
    let names = Reply::Keychain {
        enabled: true,
        copies: vec![dybw_proto::KeychainCopy {
            item: "c1".into(),
            service: "svc.one".into(),
            account: String::new(),
            apps: vec![],
            dropped: vec![],
            refused: vec![],
        }],
        skipped: vec![dybw_proto::KeychainSkip {
            item: "c2".into(),
            service: Some("svc.two".into()),
            reason: String::new(),
        }],
    };
    // An unknown caller may be an AI agent (ADR 0012): it gets the same.
    assert_eq!(rig.agent.dispatch_as(list(), unknown()).await, names);
    assert_eq!(rig.agent.dispatch_as(list(), ai()).await, names);
    // As `list` and `ssh list`: an AI-class or unknown caller's listing leaves a line, an invoker's none.
    let listed: Vec<_> =
        rig.audit.events().iter().filter(|e| e.op == "keychain-list").map(|e| (e.caller.clone(), e.verdict)).collect();
    assert_eq!(listed, [(unknown(), Verdict::Listed), (ai(), Verdict::Listed)]);
    // A profile the config does not name answers as every other request does.
    let nope = Op::KeychainList { profile: Some("nope".into()) };
    assert_eq!(rig.agent.dispatch(nope).await, Reply::Error { error: AgentError::Config });
}

#[tokio::test]
async fn the_keychain_commands_are_refused_off_macos() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = rig(dir.path());
    Arc::get_mut(&mut rig.agent).unwrap().keychain = false;
    let ops = [
        Op::KeychainEnable { profile: None },
        Op::KeychainDisable { profile: None },
        Op::KeychainList { profile: None },
    ];
    for op in ops {
        assert_eq!(rig.agent.dispatch(op).await, Reply::Error { error: AgentError::MacOsOnly });
    }
    assert!(!paths(dir.path(), &rig).keychain.exists());
    // The caller rules come first: an AI-class caller is denied, and that is audited.
    let on = Op::KeychainEnable { profile: None };
    assert_eq!(rig.agent.dispatch_as(on, ai()).await, Reply::Error { error: AgentError::Denied });
}
