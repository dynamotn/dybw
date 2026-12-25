//! macOS: the Swift shim's C ABI (`keychain.swift`, built by build.rs). Every buffer is ours; strings and the value
//! go as (pointer, length), the app paths as one buffer of NUL-terminated paths.
//!
//! Never called by tests: the owner's probe (`examples/kc_probe.rs`) exercises it against the real Keychain.

use super::{AppPath, Entry, Error, Item, Upserted, apps_buffer, check, parse_list, upserted};

/// The first list buffer: room for a few hundred copies; the shim says how much it needs when it is not enough.
const LIST_CAP: usize = 64 * 1024;
/// errSecBufferTooSmall
const BUFFER_TOO_SMALL: i32 = -25301;
/// Room for a copy's persistent reference; one that does not fit comes back empty (the next write replaces).
const REF_CAP: usize = 4096;

unsafe extern "C" {
    fn dybw_kc_upsert(
        service: *const u8,
        service_len: isize,
        account: *const u8,
        account_len: isize,
        label: *const u8,
        label_len: isize,
        value: *const u8,
        value_len: isize,
        apps: *const u8,
        apps_len: isize,
        dropped: *mut u8,
        dropped_cap: isize,
        known: *const u8,
        known_len: isize,
        reference: *mut u8,
        reference_cap: isize,
        reference_len: *mut isize,
        outcome: *mut i32,
    ) -> i32;
    fn dybw_kc_delete(label: *const u8, label_len: isize) -> i32;
    fn dybw_kc_list(out: *mut u8, cap: isize, len: *mut isize) -> i32;
    fn dybw_kc_count(
        service: *const u8,
        service_len: isize,
        account: *const u8,
        account_len: isize,
        count: *mut isize,
    ) -> i32;
}

fn len(bytes: &[u8]) -> Result<isize, Error> {
    isize::try_from(bytes.len()).map_err(|_| Error::Other(-50))
}

pub(super) fn upsert(label: &str, item: &Item, apps: &[AppPath]) -> Result<Upserted, Error> {
    let (service, account, label) = (item.service.as_bytes(), item.account.as_bytes(), label.as_bytes());
    let value = item.value.as_slice();
    let buffer = apps_buffer(apps);
    let mut dropped = vec![0u8; apps.len()];
    let known = item.persistent_ref.as_slice();
    let mut reference = vec![0u8; REF_CAP];
    let (mut reference_len, mut outcome): (isize, i32) = (0, 0);
    let lens = (len(service)?, len(account)?, len(label)?, len(value)?, len(&buffer)?, len(&dropped)?);
    let (known_len, reference_cap) = (len(known)?, len(&reference)?);
    // SAFETY: each input pointer is valid for reads of the length passed with it for the whole call; the shim neither
    // keeps nor writes through any of them (the value is wrapped without a copy and handed to Security). `dropped` is
    // `lens.5` writable bytes and `reference` `reference_cap`, and the shim writes at most that many into each;
    // `reference_len` and `outcome` are valid for one write each.
    let status = unsafe {
        dybw_kc_upsert(
            service.as_ptr(),
            lens.0,
            account.as_ptr(),
            lens.1,
            label.as_ptr(),
            lens.2,
            value.as_ptr(),
            lens.3,
            buffer.as_ptr(),
            lens.4,
            dropped.as_mut_ptr(),
            lens.5,
            known.as_ptr(),
            known_len,
            reference.as_mut_ptr(),
            reference_cap,
            &mut reference_len,
            &mut outcome,
        )
    };
    reference.truncate(usize::try_from(reference_len).unwrap_or(0).min(REF_CAP));
    upserted(status, outcome, &dropped, apps, &reference)
}

pub(super) fn delete(label: &str) -> Result<(), Error> {
    let label = label.as_bytes();
    let label_len = len(label)?;
    // SAFETY: `label` is `label_len` readable bytes for the call.
    check(unsafe { dybw_kc_delete(label.as_ptr(), label_len) })
}

pub(super) fn list() -> Result<Vec<Entry>, Error> {
    let mut out = vec![0u8; LIST_CAP];
    let (mut status, mut written) = list_into(&mut out)?;
    if status == BUFFER_TOO_SMALL {
        // The copies grew past the first buffer: once more with the size the shim asked for.
        out = vec![0u8; written];
        (status, written) = list_into(&mut out)?;
    }
    check(status)?;
    out.truncate(written);
    Ok(parse_list(&out))
}

/// The shim's status, and the bytes it wrote (or, when `out` was too small, needs).
fn list_into(out: &mut [u8]) -> Result<(i32, usize), Error> {
    let cap = len(out)?;
    let mut written: isize = 0;
    // SAFETY: `out` is `cap` writable bytes and the shim writes at most `cap`; `written` is valid for one write.
    let status = unsafe { dybw_kc_list(out.as_mut_ptr(), cap, &mut written) };
    Ok((status, usize::try_from(written).unwrap_or(0)))
}

pub(super) fn count(service: &str, account: &str) -> Result<usize, Error> {
    let (service, account) = (service.as_bytes(), account.as_bytes());
    let (service_len, account_len) = (len(service)?, len(account)?);
    let mut count: isize = 0;
    // SAFETY: both strings are readable for their lengths during the call; `count` is valid for one write.
    let status = unsafe { dybw_kc_count(service.as_ptr(), service_len, account.as_ptr(), account_len, &mut count) };
    check(status).map(|()| usize::try_from(count).unwrap_or(0))
}
