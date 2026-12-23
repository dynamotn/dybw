//! The Keychain mirror's port against the real login Keychain (ADR 0026), run by hand on a Mac by the owner:
//!
//!     cargo run -p dybw-peer --example kc_probe
//!     cargo run -p dybw-peer --example kc_probe -- --app "/Applications/Some App.app" --pause
//!
//! Uses the throwaway service `dybw-kc-probe` and item id `kc-probe`: (a) add, (b) owner check, (c) update with a
//! new value and service, (d) list, (e) delete. Each step prints PASS or FAIL; the copy is deleted at the end
//! whatever failed. The exit code is the number of failures. `--app` adds a trusted app (an existing `.app`);
//! `--pause` waits for Enter before deleting, to inspect the copy in Keychain Access or with
//! `security find-generic-password -s dybw-kc-probe-2` (no `-w`: that prints the value; it should prompt).
//! The values are fixed test strings, never printed.

use dybw_peer::keychain::{AppPath, Item, Keychain, Owner, System};
use zeroize::Zeroizing;

const ID: &str = "kc-probe";
const SERVICE: &str = "dybw-kc-probe";
const SERVICE_2: &str = "dybw-kc-probe-2";
const ACCOUNT: &str = "probe";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let pause = args.iter().any(|a| a == "--pause");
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
    let keychain = System;
    let mut failures = 0;
    let mut report = |step: &str, ok: bool, note: String| {
        println!("{} {step}: {note}", if ok { "PASS" } else { "FAIL" });
        failures += usize::from(!ok);
    };
    let item = |service: &str, value: &[u8]| Item {
        id: ID.to_owned(),
        service: service.to_owned(),
        account: ACCOUNT.to_owned(),
        value: Zeroizing::new(value.to_vec()),
        apps: apps.clone(),
    };

    let added = keychain.upsert(&item(SERVICE, b"dybw-kc-probe-value-1"));
    report("(a) add", added.is_ok(), format!("{added:?}, apps {apps:?}"));

    let owner = keychain.owner(SERVICE, ACCOUNT);
    report("(b) owner", owner == Ok(Owner::Ours(ID.to_owned())), format!("{owner:?}"));
    let absent = keychain.owner(SERVICE, "no-such-account");
    report("(b) owner of nothing", absent == Ok(Owner::Absent), format!("{absent:?}"));

    let updated = keychain.upsert(&item(SERVICE_2, b"dybw-kc-probe-value-2"));
    let moved = keychain.owner(SERVICE, ACCOUNT);
    report("(c) update", updated.is_ok() && moved == Ok(Owner::Absent), format!("{updated:?}, old service: {moved:?}"));

    let listed = keychain.list_ours();
    let found = listed.as_ref().is_ok_and(|l| l.iter().any(|e| e.id == ID && e.service == SERVICE_2));
    report("(d) list", found, format!("{listed:?}"));

    if pause {
        println!("inspect {SERVICE_2} now; press Enter to delete it");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    let deleted = keychain.delete(ID);
    let gone = keychain.owner(SERVICE_2, ACCOUNT);
    report("(e) delete", deleted.is_ok() && gone == Ok(Owner::Absent), format!("{deleted:?}, then {gone:?}"));
    std::process::exit(i32::try_from(failures).unwrap_or(i32::MAX));
}
