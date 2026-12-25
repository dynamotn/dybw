// The Keychain mirror (ADR 0026) behind a C ABI, for `keychain/mac.rs`.
//
// Every function returns the OSStatus it saw (0: errSecSuccess); Rust maps it. No Swift error crosses the ABI.
// Strings arrive as (pointer, length) UTF-8; the value as bytes the caller owns and wipes, wrapped here in a CFData
// that does not copy them (CFDataCreateWithBytesNoCopy with kCFAllocatorNull; Data(bytesNoCopy:) would copy a short
// value inline). The one copy left is Security.framework's own: SecItemAdd and SecItemUpdate serialize the value to
// securityd, which encrypts it into the keychain file. It is never read back (no query asks for kSecReturnData).
//
// Ownership: an item is ours when its generic attribute is `dybw` and its label starts with `dybw:`. That is checked
// here, byte-wise, on the attributes each search returns, never left to the search predicate, and only items so
// checked are updated or deleted, by reference.
//
// The access list uses SecAccessCreate and SecTrustedApplicationCreateFromPath, deprecated since macOS 10.10 (warnings
// only) but still the only way to give an item of a file-based keychain (the login keychain) a list of trusted apps;
// the data protection keychain has no per-app list. So every call here sets kSecUseDataProtectionKeychain to false.
// SecItemUpdate cannot change an access list, so each copy keeps in kSecAttrComment a tag of the apps it trusts: the
// same tag updates the copy in place, another replaces it (delete, then add).
//
// Label, generic attribute and comment can all be planted by any program that writes the login Keychain, with an
// access list that lets every app read the item. So an update in place also needs the item's persistent reference to
// be the one the caller kept from the last write (`known`); any other item with the label is deleted and the copy
// added again with its own access list. Each write hands back the copy's persistent reference.
//
// No kSecAttrAccessible: a file keychain does not enforce it (the keychain's own lock governs every item in it), and
// together with kSecAttrAccess it may make SecItemAdd fail.

import CryptoKit
import Foundation
import Security

private let GENERIC = Data("dybw".utf8)
private let LABEL_PREFIX = "dybw:"
private let APPS_TAG = "dybw-apps:"

// What `dybw_kc_upsert` did, in its `outcome`. LOST: the old copy was deleted, then the add failed.
private let ADDED: Int32 = 0
private let UPDATED: Int32 = 1
private let REPLACED: Int32 = 2
private let LOST: Int32 = 3

private func text(_ bytes: UnsafePointer<UInt8>, _ count: Int) -> String? {
    String(bytes: UnsafeBufferPointer(start: bytes, count: count), encoding: .utf8)
}

/// The attributes (and a reference) of every generic password matching `query`; never its data.
private func search(_ query: [String: Any]) -> ([[String: Any]], OSStatus) {
    var q = query
    q[kSecClass as String] = kSecClassGenericPassword
    q[kSecMatchLimit as String] = kSecMatchLimitAll
    q[kSecReturnAttributes as String] = true
    q[kSecReturnRef as String] = true
    q[kSecReturnPersistentRef as String] = true
    q[kSecUseDataProtectionKeychain as String] = false
    var result: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &result)
    if status == errSecItemNotFound { return ([], errSecSuccess) }
    guard status == errSecSuccess else { return ([], status) }
    return ((result as? [[String: Any]]) ?? [], errSecSuccess)
}

private func labelOf(_ item: [String: Any]) -> String? {
    item[kSecAttrLabel as String] as? String
}

/// Ours: the generic attribute and the label prefix; with `label`, that exact label. Compared as bytes: String
/// comparison would match a canonically equivalent label.
private func isOurs(_ item: [String: Any], label: String? = nil) -> Bool {
    guard item[kSecAttrGeneric as String] as? Data == GENERIC, let found = labelOf(item),
        found.utf8.starts(with: LABEL_PREFIX.utf8)
    else { return false }
    return label.map { Array(found.utf8) == Array($0.utf8) } ?? true
}

/// A query for one item by its reference, pinned to the file keychain's generic passwords.
private func byRef(_ ref: Any) -> CFDictionary {
    [
        kSecClass as String: kSecClassGenericPassword,
        kSecUseDataProtectionKeychain as String: false,
        kSecValueRef as String: ref,
    ] as CFDictionary
}

/// Deletes each item by its reference; also says how many went.
private func remove(_ items: [[String: Any]]) -> (OSStatus, Int) {
    var deleted = 0
    for item in items {
        guard let ref = item[kSecValueRef as String] else { return (errSecItemNotFound, deleted) }
        let status = SecItemDelete(byRef(ref))
        guard status == errSecSuccess else { return (status, deleted) }
        deleted += 1
    }
    return (errSecSuccess, deleted)
}

/// This program, then every path in `apps` (`count` bytes of NUL-terminated paths) that Security accepts. A path it
/// refuses is skipped (ADR 0026: mirrored without that app) and flagged in `dropped` (one byte per path, `droppedCap`
/// of them). Also the tag of the apps kept: `dybw-apps:` and the SHA-256 of their NUL-terminated paths, in the
/// caller's (sorted) order.
private func trusted(
    _ apps: UnsafePointer<UInt8>, _ count: Int, _ dropped: UnsafeMutablePointer<UInt8>, _ droppedCap: Int
) -> ([SecTrustedApplication], String, OSStatus) {
    var list: [SecTrustedApplication] = []
    var hash = SHA256()
    var me: SecTrustedApplication?
    let status = SecTrustedApplicationCreateFromPath(nil, &me)
    guard status == errSecSuccess, let me else { return ([], "", status == errSecSuccess ? errSecParam : status) }
    list.append(me)
    var (start, index) = (0, 0)
    for end in 0..<count where apps[end] == 0 {
        var app: SecTrustedApplication?
        let path = UnsafeRawPointer(apps + start).assumingMemoryBound(to: CChar.self)
        if SecTrustedApplicationCreateFromPath(path, &app) == errSecSuccess, let app {
            list.append(app)
            hash.update(bufferPointer: UnsafeRawBufferPointer(start: apps + start, count: end + 1 - start))
        } else if index < droppedCap {
            dropped[index] = 1
        }
        (start, index) = (end + 1, index + 1)
    }
    guard start == count else { return ([], "", errSecParam) }  // the last path must end with a NUL
    let tag = APPS_TAG + hash.finalize().map { String(format: "%02x", $0) }.joined()
    return (list, tag, errSecSuccess)
}

/// Writes `reference` (at most `cap` bytes) and its length to `len`; one that does not fit is left out (length 0),
/// so the next write replaces the copy rather than trusting a truncated reference.
private func put(_ data: Data?, _ reference: UnsafeMutablePointer<UInt8>, _ cap: Int, _ len: UnsafeMutablePointer<Int>) {
    guard let data, data.count <= cap else { return }
    data.copyBytes(to: reference, count: data.count)
    len.pointee = data.count
}

/// Writes the copy labelled `label`: updates it in place when it is the item whose persistent reference is `known`
/// and trusts the same apps, otherwise replaces (or adds) it. Refuses (errSecDuplicateItem) when the service and
/// account belong to any other item. `outcome` says which write was made (ADDED, UPDATED, REPLACED), or LOST when the
/// old copy was deleted and the add then failed; `dropped` flags each app path that Security refused; `reference`
/// gets the copy's persistent reference after a write (length in `referenceLen`, 0 when there is none).
@_cdecl("dybw_kc_upsert")
public func kcUpsert(
    _ servicePtr: UnsafePointer<UInt8>, _ serviceLen: Int, _ accountPtr: UnsafePointer<UInt8>, _ accountLen: Int,
    _ labelPtr: UnsafePointer<UInt8>, _ labelLen: Int, _ value: UnsafePointer<UInt8>, _ valueLen: Int,
    _ apps: UnsafePointer<UInt8>, _ appsLen: Int, _ dropped: UnsafeMutablePointer<UInt8>, _ droppedCap: Int,
    _ knownPtr: UnsafePointer<UInt8>, _ knownLen: Int, _ reference: UnsafeMutablePointer<UInt8>, _ referenceCap: Int,
    _ referenceLen: UnsafeMutablePointer<Int>, _ outcome: UnsafeMutablePointer<Int32>
) -> Int32 {
    outcome.pointee = ADDED
    referenceLen.pointee = 0
    let known = Data(bytes: knownPtr, count: knownLen)
    guard let service = text(servicePtr, serviceLen), let account = text(accountPtr, accountLen),
        let label = text(labelPtr, labelLen), label.utf8.starts(with: LABEL_PREFIX.utf8)
    else { return errSecParam }
    let (holders, found) = search([kSecAttrService as String: service, kSecAttrAccount as String: account])
    guard found == errSecSuccess else { return found }
    guard holders.allSatisfy({ isOurs($0, label: label) }) else { return errSecDuplicateItem }

    let (readers, tag, made) = trusted(apps, appsLen, dropped, droppedCap)
    guard made == errSecSuccess else { return made }
    let (old, searched) = search([kSecAttrLabel as String: label])
    guard searched == errSecSuccess else { return searched }
    let ours = old.filter { isOurs($0, label: label) }
    guard let secret = CFDataCreateWithBytesNoCopy(nil, value, valueLen, kCFAllocatorNull) else { return errSecAllocate }

    if ours.count == 1, let copy = ours.first, let ref = copy[kSecValueRef as String],
        copy[kSecAttrComment as String] as? String == tag, !known.isEmpty,
        copy[kSecValuePersistentRef as String] as? Data == known
    {
        outcome.pointee = UPDATED
        let changes: [String: Any] = [
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: label,
            kSecValueData as String: secret,
        ]
        let status = SecItemUpdate(byRef(ref), changes as CFDictionary)
        guard status == errSecSuccess else { return status }
        // Read again: a new service or account may give the item another persistent reference.
        let (now, _) = search([kSecAttrLabel as String: label])
        let mine = now.filter { isOurs($0, label: label) }
        if mine.count == 1, let found = mine.first?[kSecValuePersistentRef as String] as? Data {
            put(found, reference, referenceCap, referenceLen)
        }
        return status
    }

    var access: SecAccess?
    let created = SecAccessCreate(label as CFString, readers as CFArray, &access)
    guard created == errSecSuccess, let access else { return created == errSecSuccess ? errSecParam : created }
    let (removed, deleted) = remove(ours)
    if deleted > 0 { outcome.pointee = LOST }
    guard removed == errSecSuccess else { return removed }
    let attributes: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecUseDataProtectionKeychain as String: false,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrLabel as String: label,
        kSecAttrGeneric as String: GENERIC,
        kSecAttrComment as String: tag,
        kSecAttrAccess as String: access,
        kSecValueData as String: secret,
        kSecReturnPersistentRef as String: true,
    ]
    var added: CFTypeRef?
    let status = SecItemAdd(attributes as CFDictionary, &added)
    if status == errSecSuccess {
        outcome.pointee = deleted > 0 ? REPLACED : ADDED
        put(added as? Data, reference, referenceCap, referenceLen)
    }
    return status
}

/// Deletes our copy labelled `label`; errSecItemNotFound when there is none.
@_cdecl("dybw_kc_delete")
public func kcDelete(_ labelPtr: UnsafePointer<UInt8>, _ labelLen: Int) -> Int32 {
    guard let label = text(labelPtr, labelLen), label.utf8.starts(with: LABEL_PREFIX.utf8) else { return errSecParam }
    let (items, status) = search([kSecAttrLabel as String: label])
    guard status == errSecSuccess else { return status }
    let ours = items.filter { isOurs($0, label: label) }
    guard !ours.isEmpty else { return errSecItemNotFound }
    return remove(ours).0
}

/// Writes `label NUL service NUL account NUL` for each copy of ours into `out` (at most `cap` bytes) and the length
/// in `len`; errSecBufferTooSmall, with the length needed in `len`, when it does not fit.
@_cdecl("dybw_kc_list")
public func kcList(_ out: UnsafeMutablePointer<UInt8>, _ cap: Int, _ len: UnsafeMutablePointer<Int>) -> Int32 {
    len.pointee = 0
    let (items, status) = search([:])
    guard status == errSecSuccess else { return status }
    var data = Data()
    for item in items where isOurs(item) {
        let fields = [
            labelOf(item) ?? "", item[kSecAttrService as String] as? String ?? "",
            item[kSecAttrAccount as String] as? String ?? "",
        ]
        guard !fields.contains(where: { $0.utf8.contains(0) }) else { continue }
        for field in fields {
            data.append(contentsOf: Array(field.utf8))
            data.append(0)
        }
    }
    len.pointee = data.count
    guard data.count <= cap else { return errSecBufferTooSmall }
    data.copyBytes(to: out, count: data.count)
    return errSecSuccess
}

/// How many items, ours or not, have this service and account.
@_cdecl("dybw_kc_count")
public func kcCount(
    _ servicePtr: UnsafePointer<UInt8>, _ serviceLen: Int, _ accountPtr: UnsafePointer<UInt8>, _ accountLen: Int,
    _ count: UnsafeMutablePointer<Int>
) -> Int32 {
    count.pointee = 0
    guard let service = text(servicePtr, serviceLen), let account = text(accountPtr, accountLen) else {
        return errSecParam
    }
    let (items, status) = search([kSecAttrService as String: service, kSecAttrAccount as String: account])
    count.pointee = items.count
    return status
}
