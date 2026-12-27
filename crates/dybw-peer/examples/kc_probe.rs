//! The Keychain mirror's port against the real login Keychain (ADR 0026), run by hand on a Mac by the owner:
//!
//!     cargo run -p dybw-peer --example kc_probe
//!     cargo run -p dybw-peer --example kc_probe -- --app "/Applications/Some App.app" --pause
//!
//! Uses the throwaway service `dybw-kc-probe` and item id `kc-probe`: (a) add, (b) owner check, (c) rewrite with the
//! same apps, a new value and a new service: a replace (no item is ever updated in place), one item left, the old
//! service free, (d) replace (another app list), (e) list, (f) delete. Each step prints PASS or
//! FAIL; the copy is deleted at the end whatever failed. The exit code is the number of failures. `--app` adds a
//! trusted app (an existing `.app` bundle); step (d) then drops the apps, and without `--app` it adds Calculator.
//! `--pause` waits for Enter after (c) and after (d), to inspect the copy's access list in Keychain Access or with
//! `security find-generic-password -s dybw-kc-probe-2` (no `-w`: that prints the value; it should prompt).
//! The values are fixed test strings, never printed.

use dybw_peer::keychain::{AppPath, Item, Keychain, Owner, System, Written};
use zeroize::Zeroizing;

const ID: &str = "kc-probe";
const SERVICE: &str = "dybw-kc-probe";
const SERVICE_2: &str = "dybw-kc-probe-2";
const ACCOUNT: &str = "probe";
const CALCULATOR: &str = "/System/Applications/Calculator.app";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let pause = |what: &str| {
        if args.iter().any(|a| a == "--pause") {
            println!("inspect {SERVICE_2} now ({what}); press Enter to go on");
            let _ = std::io::stdin().read_line(&mut String::new());
        }
    };
    let apps: Vec<AppPath> = args
        .windows(2)
        .filter(|w| w.first().is_some_and(|a| a == "--app"))
        .filter_map(|w| w.get(1))
        .filter_map(|p| match AppPath::new(std::path::Path::new(p)) {
            Ok(app) => Some(app),
            Err(e) => {
                println!("ignored --app {p}: {e}");
                None
            }
        })
        .collect();
    let other_apps: Vec<AppPath> =
        if apps.is_empty() { AppPath::new(std::path::Path::new(CALCULATOR)).into_iter().collect() } else { vec![] };
    let keychain = System;
    let mut failures = 0;
    let mut report = |step: &str, ok: bool, note: String| {
        println!("{} {step}: {note}", if ok { "PASS" } else { "FAIL" });
        failures += usize::from(!ok);
    };
    let item = |service: &str, value: &[u8], apps: &[AppPath]| Item {
        id: ID.to_owned(),
        service: service.to_owned(),
        account: ACCOUNT.to_owned(),
        value: Zeroizing::new(value.to_vec()),
        apps: apps.to_vec(),
    };
    let wrote = |result: &Result<dybw_peer::keychain::Upserted, _>, how: Written| {
        result.as_ref().is_ok_and(|u| u.written == how && u.dropped.is_empty())
    };

    let added = keychain.upsert(&item(SERVICE, b"dybw-kc-probe-value-1", &apps));
    report("(a) add", wrote(&added, Written::Added), format!("{added:?}, apps {apps:?}"));

    let owner = keychain.owner(SERVICE, ACCOUNT);
    report("(b) owner", owner == Ok(Owner::Ours(ID.to_owned())), format!("{owner:?}"));
    let absent = keychain.owner(SERVICE, "no-such-account");
    report("(b) owner of nothing", absent == Ok(Owner::Absent), format!("{absent:?}"));

    let rewritten = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-2", &apps));
    let moved = keychain.owner(SERVICE, ACCOUNT);
    let one = keychain.list_ours().map(|l| l.iter().filter(|e| e.id == ID).count());
    let ok = wrote(&rewritten, Written::Replaced) && moved == Ok(Owner::Absent) && one == Ok(1);
    report("(c) rewrite: replaced", ok, format!("{rewritten:?}, old service: {moved:?}, copies: {one:?}"));
    pause("replaced: the same access list");

    if other_apps.is_empty() && apps.is_empty() {
        println!("SKIP (d) replace: no --app and no {CALCULATOR}");
    } else {
        let replaced = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-3", &other_apps));
        let owner = keychain.owner(SERVICE_2, ACCOUNT);
        let ok = wrote(&replaced, Written::Replaced) && owner == Ok(Owner::Ours(ID.to_owned()));
        report("(d) replace (access list)", ok, format!("{replaced:?}, apps {other_apps:?}, then {owner:?}"));
        pause("replaced: the new access list");
    }

    let listed = keychain.list_ours();
    let found = listed.as_ref().is_ok_and(|l| l.iter().any(|e| e.id == ID && e.service == SERVICE_2));
    report("(e) list", found, format!("{listed:?}"));

    let deleted = keychain.delete(ID);
    let gone = keychain.owner(SERVICE_2, ACCOUNT);
    report("(f) delete", deleted.is_ok() && gone == Ok(Owner::Absent), format!("{deleted:?}, then {gone:?}"));
    std::process::exit(i32::try_from(failures).unwrap_or(i32::MAX));
}
