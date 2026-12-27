// The Keychain mirror (ADR 0026) behind a C ABI, for `keychain/mac.rs`.
//
// Every function returns the OSStatus it saw (0: errSecSuccess); Rust maps it. No Swift error crosses the ABI.
// Strings arrive as (pointer, length) UTF-8; the value as bytes the caller owns and wipes, wrapped here in a CFData
// that does not copy them (CFDataCreateWithBytesNoCopy with kCFAllocatorNull; Data(bytesNoCopy:) would copy a short
// value inline). The one copy left is Security.framework's own: SecItemAdd serializes the value to
// securityd, which encrypts it into the keychain file. It is never read back (no query asks for kSecReturnData).
//
// Ownership: an item is ours when its generic attribute is `dybw` and its label starts with `dybw:`. That is checked
// here, byte-wise, on the attributes each search returns, never left to the search predicate, and only items so
// checked are deleted, by reference.
//
// The access list uses SecAccessCreate and SecTrustedApplicationCreateFromPath, deprecated since macOS 10.10 (warnings
// only) but still the only way to give an item of a file-based keychain (the login keychain) a list of trusted apps;
// the data protection keychain has no per-app list. So every call here sets kSecUseDataProtectionKeychain to false.
//
// No item is ever updated in place: a label, generic attribute and comment can be planted by any program that writes
// the login Keychain, with an access list that lets every app read the item, and nothing about an item (its persistent
// reference included, which a file keychain derives from service and account) tells it from a copy. So every write
// deletes every item with the copy's label and adds the copy again with dybw's own access list. An item planted again
// between the two makes the add fail (errSecDuplicateItem): the copy is lost, and reported, but the value never goes
// into an item dybw did not make.
//
// No kSecAttrAccessible: a file keychain does not enforce it (the keychain's own lock governs every item in it), and
// together with kSecAttrAccess it may make SecItemAdd fail.

import Foundation
import Security

private let GENERIC = Data("dybw".utf8)
private let LABEL_PREFIX = "dybw:"

// What `dybw_kc_upsert` did, in its `outcome`. LOST: an old item was deleted, then the add failed. (1 was an update in
// place, no longer made.)
private let ADDED: Int32 = 0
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
/// of them).
private func trusted(
    _ apps: UnsafePointer<UInt8>, _ count: Int, _ dropped: UnsafeMutablePointer<UInt8>, _ droppedCap: Int
) -> ([SecTrustedApplication], OSStatus) {
    var list: [SecTrustedApplication] = []
    var me: SecTrustedApplication?
    let status = SecTrustedApplicationCreateFromPath(nil, &me)
    guard status == errSecSuccess, let me else { return ([], status == errSecSuccess ? errSecParam : status) }
    list.append(me)
    var (start, index) = (0, 0)
    for end in 0..<count where apps[end] == 0 {
        var app: SecTrustedApplication?
        let path = UnsafeRawPointer(apps + start).assumingMemoryBound(to: CChar.self)
        if SecTrustedApplicationCreateFromPath(path, &app) == errSecSuccess, let app {
            list.append(app)
        } else if index < droppedCap {
            dropped[index] = 1
        }
        (start, index) = (end + 1, index + 1)
    }
    guard start == count else { return ([], errSecParam) }  // the last path must end with a NUL
    return (list, errSecSuccess)
}

/// Writes the copy labelled `label`: deletes every item of ours with that label, then adds the copy (never an update
/// in place, see the top). Refuses (errSecDuplicateItem) when the service and account belong to any other item.
/// `outcome` says which write was made (ADDED, REPLACED), or LOST when an old item was deleted and the add then failed;
/// `dropped` flags each app path that Security refused.
@_cdecl("dybw_kc_upsert")
public func kcUpsert(
    _ servicePtr: UnsafePointer<UInt8>, _ serviceLen: Int, _ accountPtr: UnsafePointer<UInt8>, _ accountLen: Int,
    _ labelPtr: UnsafePointer<UInt8>, _ labelLen: Int, _ value: UnsafePointer<UInt8>, _ valueLen: Int,
    _ apps: UnsafePointer<UInt8>, _ appsLen: Int, _ dropped: UnsafeMutablePointer<UInt8>, _ droppedCap: Int,
    _ outcome: UnsafeMutablePointer<Int32>
) -> Int32 {
    outcome.pointee = ADDED
    guard let service = text(servicePtr, serviceLen), let account = text(accountPtr, accountLen),
        let label = text(labelPtr, labelLen), label.utf8.starts(with: LABEL_PREFIX.utf8)
    else { return errSecParam }
    let (holders, found) = search([kSecAttrService as String: service, kSecAttrAccount as String: account])
    guard found == errSecSuccess else { return found }
    guard holders.allSatisfy({ isOurs($0, label: label) }) else { return errSecDuplicateItem }

    let (readers, made) = trusted(apps, appsLen, dropped, droppedCap)
    guard made == errSecSuccess else { return made }
    let (old, searched) = search([kSecAttrLabel as String: label])
    guard searched == errSecSuccess else { return searched }
    let ours = old.filter { isOurs($0, label: label) }
    guard let secret = CFDataCreateWithBytesNoCopy(nil, value, valueLen, kCFAllocatorNull) else { return errSecAllocate }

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
        kSecAttrAccess as String: access,
        kSecValueData as String: secret,
    ]
    let status = SecItemAdd(attributes as CFDictionary, nil)
    if status == errSecSuccess { outcome.pointee = deleted > 0 ? REPLACED : ADDED }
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
