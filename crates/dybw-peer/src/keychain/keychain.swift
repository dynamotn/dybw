// The Keychain mirror (ADR 0026) behind a C ABI, for `keychain/mac.rs`.
//
// Every function returns the OSStatus it saw (0: errSecSuccess); Rust maps it. No Swift error crosses the ABI.
// Strings arrive as (pointer, length) UTF-8; the value as bytes the caller owns and wipes: wrapped here without a
// copy, handed to SecItemAdd, and never read back (no query asks for kSecReturnData).
//
// Ownership: an item is ours when its generic attribute is `dybw` and its label starts with `dybw:`. That is checked
// here on the attributes each search returns, never left to the search predicate, and only items so checked are
// deleted, by reference.
//
// The access list uses SecAccessCreate and SecTrustedApplicationCreateFromPath, deprecated since macOS 10.10 (warnings only)
// but still the only way to give an item of a file-based keychain (the login keychain) a list of trusted apps; the
// data protection keychain has no per-app list. So every call here sets kSecUseDataProtectionKeychain to false.

import Foundation
import Security

private let GENERIC = Data("dybw".utf8)
private let LABEL_PREFIX = "dybw:"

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

/// Ours: the generic attribute and the label prefix; with `label`, that exact label.
private func isOurs(_ item: [String: Any], label: String? = nil) -> Bool {
    guard item[kSecAttrGeneric as String] as? Data == GENERIC, let found = labelOf(item),
        found.hasPrefix(LABEL_PREFIX)
    else { return false }
    return label == nil || found == label
}

/// Deletes each item by its reference.
private func remove(_ items: [[String: Any]]) -> OSStatus {
    for item in items {
        guard let ref = item[kSecValueRef as String] else { return errSecItemNotFound }
        let status = SecItemDelete([kSecValueRef as String: ref] as CFDictionary)
        guard status == errSecSuccess else { return status }
    }
    return errSecSuccess
}

/// This program, then every path in `apps` (`count` bytes of NUL-terminated paths).
private func trusted(_ apps: UnsafePointer<UInt8>, _ count: Int) -> ([SecTrustedApplication], OSStatus) {
    var list: [SecTrustedApplication] = []
    var me: SecTrustedApplication?
    var status = SecTrustedApplicationCreateFromPath(nil, &me)
    guard status == errSecSuccess, let me else { return ([], status == errSecSuccess ? errSecParam : status) }
    list.append(me)
    var start = 0
    for end in 0..<count where apps[end] == 0 {
        var app: SecTrustedApplication?
        let path = UnsafeRawPointer(apps + start).assumingMemoryBound(to: CChar.self)
        status = SecTrustedApplicationCreateFromPath(path, &app)
        guard status == errSecSuccess, let app else { return ([], status == errSecSuccess ? errSecParam : status) }
        list.append(app)
        start = end + 1
    }
    guard start == count else { return ([], errSecParam) }  // the last path must end with a NUL
    return (list, errSecSuccess)
}

/// Adds the copy labelled `label`, replacing the existing copy with that label. Refuses (errSecDuplicateItem) when
/// the service and account belong to any other item.
@_cdecl("dybw_kc_upsert")
public func kcUpsert(
    _ servicePtr: UnsafePointer<UInt8>, _ serviceLen: Int, _ accountPtr: UnsafePointer<UInt8>, _ accountLen: Int,
    _ labelPtr: UnsafePointer<UInt8>, _ labelLen: Int, _ value: UnsafePointer<UInt8>, _ valueLen: Int,
    _ apps: UnsafePointer<UInt8>, _ appsLen: Int
) -> Int32 {
    guard let service = text(servicePtr, serviceLen), let account = text(accountPtr, accountLen),
        let label = text(labelPtr, labelLen), label.hasPrefix(LABEL_PREFIX)
    else { return errSecParam }
    let (holders, found) = search([kSecAttrService as String: service, kSecAttrAccount as String: account])
    guard found == errSecSuccess else { return found }
    guard holders.allSatisfy({ isOurs($0, label: label) }) else { return errSecDuplicateItem }

    let (readers, made) = trusted(apps, appsLen)
    guard made == errSecSuccess else { return made }
    var access: SecAccess?
    let created = SecAccessCreate(label as CFString, readers as CFArray, &access)
    guard created == errSecSuccess, let access else { return created == errSecSuccess ? errSecParam : created }

    // Replace rather than update: a fresh item gets the new access list without changing an existing ACL.
    let (old, searched) = search([kSecAttrLabel as String: label])
    guard searched == errSecSuccess else { return searched }
    let removed = remove(old.filter { isOurs($0, label: label) })
    guard removed == errSecSuccess else { return removed }

    let secret = Data(
        bytesNoCopy: UnsafeMutableRawPointer(mutating: value), count: valueLen, deallocator: .none)
    let attributes: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecUseDataProtectionKeychain as String: false,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrLabel as String: label,
        kSecAttrGeneric as String: GENERIC,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked,
        kSecAttrAccess as String: access,
        kSecValueData as String: secret,
    ]
    return SecItemAdd(attributes as CFDictionary, nil)
}

/// Deletes our copy labelled `label`; errSecItemNotFound when there is none.
@_cdecl("dybw_kc_delete")
public func kcDelete(_ labelPtr: UnsafePointer<UInt8>, _ labelLen: Int) -> Int32 {
    guard let label = text(labelPtr, labelLen), label.hasPrefix(LABEL_PREFIX) else { return errSecParam }
    let (items, status) = search([kSecAttrLabel as String: label])
    guard status == errSecSuccess else { return status }
    let ours = items.filter { isOurs($0, label: label) }
    guard !ours.isEmpty else { return errSecItemNotFound }
    return remove(ours)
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
