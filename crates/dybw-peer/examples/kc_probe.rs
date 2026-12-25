//! The Keychain mirror's port against the real login Keychain (ADR 0026), run by hand on a Mac by the owner:
//!
//!     cargo run -p dybw-peer --example kc_probe
//!     cargo run -p dybw-peer --example kc_probe -- --app "/Applications/Some App.app" --pause
//!
//! Uses the throwaway service `dybw-kc-probe` and item id `kc-probe`: (a) add, (b) owner check, (c) update in place
//! (same apps, new value and service, given the persistent reference (a) returned), (c2) the same write without that
//! reference, as for an item another program planted with the copy's label: a replace, and the new item must have
//! another persistent reference (if not, a delete-and-replant at the same service and account would pass for the
//! copy), (c3) in place again with the new reference, (d) replace (another app list), (e) list, (f) delete. Each step
//! prints PASS or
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
    let item = |service: &str, value: &[u8], apps: &[AppPath], known: &[u8]| Item {
        id: ID.to_owned(),
        service: service.to_owned(),
        account: ACCOUNT.to_owned(),
        value: Zeroizing::new(value.to_vec()),
        apps: apps.to_vec(),
        persistent_ref: known.to_vec(),
    };
    let reference = |result: &Result<dybw_peer::keychain::Upserted, _>| {
        result.as_ref().map(|u: &dybw_peer::keychain::Upserted| u.persistent_ref.clone()).unwrap_or_default()
    };
    let wrote = |result: &Result<dybw_peer::keychain::Upserted, _>, how: Written| {
        result.as_ref().is_ok_and(|u| u.written == how && u.dropped.is_empty())
    };

    let added = keychain.upsert(&item(SERVICE, b"dybw-kc-probe-value-1", &apps, &[]));
    let ok = wrote(&added, Written::Added) && !reference(&added).is_empty();
    report("(a) add, with a persistent reference", ok, format!("{added:?}, apps {apps:?}"));

    let owner = keychain.owner(SERVICE, ACCOUNT);
    report("(b) owner", owner == Ok(Owner::Ours(ID.to_owned())), format!("{owner:?}"));
    let absent = keychain.owner(SERVICE, "no-such-account");
    report("(b) owner of nothing", absent == Ok(Owner::Absent), format!("{absent:?}"));

    let updated = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-2", &apps, &reference(&added)));
    let moved = keychain.owner(SERVICE, ACCOUNT);
    let ok = wrote(&updated, Written::Updated) && moved == Ok(Owner::Absent) && !reference(&updated).is_empty();
    let same = reference(&updated) == reference(&added);
    report("(c) update in place", ok, format!("{updated:?}, old service: {moved:?}, same reference: {same}"));
    pause("updated in place: the same access list");

    let unknown = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-2b", &apps, &[]));
    let fresh = !reference(&unknown).is_empty() && reference(&unknown) != reference(&updated);
    let ok = wrote(&unknown, Written::Replaced) && fresh;
    report("(c2) no known reference: replaced, with another reference", ok, format!("{unknown:?}"));
    let again = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-2c", &apps, &reference(&unknown)));
    report("(c3) the new reference: in place", wrote(&again, Written::Updated), format!("{again:?}"));

    if other_apps.is_empty() && apps.is_empty() {
        println!("SKIP (d) replace: no --app and no {CALCULATOR}");
    } else {
        let replaced = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-3", &other_apps, &reference(&again)));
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
