import AuthenticationServices
import Foundation
import LarsalCore

/// The one crossing E24-S5 proposes for LD-220 (INT-04.E24.20, .21): macOS 26's exchange API takes each private
/// key as `Data` and hands one back. On export the key's words go from Rust straight into the buffers `handOver`
/// passes to `exportCredentials(_:)`, overwritten when the call returns; on import `take` copies each key word by
/// word into Rust and overwrites the OS's buffer at once, and every other `Data` buffer of the payload too
/// (`ExchangeWipe`, R3-2). Each overwrite is in place where Larsal holds the only reference; where the OS still
/// holds one, Foundation copies first and the OS's copy is the OS's (R3-3). No key sits in a property, a view's
/// state, a Codable or JSON value Larsal makes, a log, a file, a temporary file or a pasteboard. The OS and the
/// receiving app keep their own copies: Larsal cannot recall or erase those.
@MainActor
enum ExchangeCustody {
    /// The CXF version Rust reads for the OS's negotiated one (INT-04.E24.12).
    @available(macOS 26.0, *)
    static func cxf(_ version: ASExportedCredentialData.FormatVersion) -> String? {
        switch version {
        case .v1: "1.0"
        @unknown default: nil
        }
    }

    /// The export's custody boundary, in one function: each protected part goes from Rust's words into a buffer
    /// here, the OS call gets them, and when it returns or throws every buffer is overwritten (`zero`).
    @available(macOS 26.0, *)
    static func handOver(
        _ export: ExchangeExport, _ staged: [ExchangeOutgoing], to manager: CredentialExchangeManager
    ) async throws {
        var buffers: [Data] = []
        defer { wipe(&buffers) }
        for (index, row) in staged.enumerated() {
            let parts: [(ExchangePart, UInt32)] = [
                (.credentialId, row.idLen), (.userHandle, row.handleLen), (.key, row.keyLen),
            ]
            for (part, count) in parts {
                buffers.append(Data(count: Int(count)))
                try buffers[buffers.count - 1].withUnsafeMutableBytes { raw in
                    for offset in 0..<(raw.count + 7) / 8 {
                        let word = try export.word(index: UInt32(index), part: part, at: UInt32(offset))
                        for byte in 0..<min(8, raw.count - offset * 8) {
                            raw[offset * 8 + byte] = UInt8(truncatingIfNeeded: word >> (8 * UInt64(byte)))
                        }
                    }
                }
            }
        }
        // The payload lives only in this block; when it ends Larsal holds the buffers alone again, and the
        // defer overwrites them where they lie. R4-2: each item's id is Rust's 16 fresh random bytes, never the
        // entry's id, and its title Rust's (a hidden one is never sent).
        do {
            let now = Clock.now()
            let items = staged.enumerated().map { index, row in
                let passkey = ASImportableCredential.Passkey(
                    credentialID: buffers[index * 3], relyingPartyIdentifier: row.site, userName: row.account,
                    userDisplayName: row.display, userHandle: buffers[index * 3 + 1], key: buffers[index * 3 + 2])
                return ASImportableItem(
                    id: row.item, created: now, lastModified: now, title: row.title,
                    credentials: [.passkey(passkey)])
            }
            let account = ASImportableAccount(
                id: Data(PasskeyExchanges.exporter.utf8), userName: "", email: "", collections: [], items: items)
            try await manager.exportCredentials(
                ASExportedCredentialData(
                    accounts: [account], formatVersion: .v1,
                    exporterRelyingPartyIdentifier: PasskeyExchanges.exporter, exporterDisplayName: "Larsal",
                    timestamp: now))
        }
    }

    private static func wipe(_ buffers: inout [Data]) {
        for index in buffers.indices { zero(&buffers[index]) }
        buffers.removeAll()
    }

    /// Overwrites `data` in place where Larsal holds the only reference; where the OS still holds one, Foundation
    /// copies first, the copy is overwritten, and the OS's copy is the OS's (disclosed with the OS's own copies,
    /// INT-04.E24.20 and .21; R3-3). Then shows it to a test's observer.
    static func zero(_ data: inout Data) {
        data.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress { memset_s(base, raw.count, 0, raw.count) }
        }
        PasskeyExchanges.wiped?(data)
    }

    /// The import's custody boundary (INT-04.E24.16, .20): first every credential is moved out of the OS's value,
    /// so Larsal holds its buffers alone: each passkey kept, every buffer of every other kind overwritten at once
    /// (R3-2); then every level is opened and closed in Rust (the depth cap), each passkey's protected parts copied
    /// word by word into Rust's wiping memory and overwritten at once, other kinds counted; however the walk ends,
    /// every passkey's buffers and the account level's are overwritten. With no import (a late answer), everything
    /// is only overwritten. The walk's end, Rust's key checks (`finish`), is the caller's, off the main thread
    /// (R4-9 (b)); a refused walk is cancelled here.
    @available(macOS 26.0, *)
    static func take(
        _ payload: consuming ASExportedCredentialData, into rust: ExchangeImport?
    ) throws -> ExchangeImport? {
        var accounts: [ASImportableAccount] = []
        swap(&accounts, &payload.accounts)
        var found: [ASImportableCredential.Passkey] = []
        defer {
            for index in found.indices { overwrite(&found[index]) }
            ExchangeWipe.accounts(&accounts)
        }
        var buffers: [Data] = []
        let shape = moveOut(&accounts, into: &found, buffers: &buffers)
        // R3-2: gathered while their credentials lived, these are held alone now.
        for index in buffers.indices { zero(&buffers[index]) }
        guard let rust else { return nil }
        do {
            var next = 0
            for (account, counts) in shape.enumerated() {
                try rust.open()
                try walk(accounts[account].collections, rust)
                for (passkeys, others) in counts {
                    try rust.open()
                    for _ in 0..<others { try rust.other() }
                    for _ in 0..<passkeys {
                        try feed(found[next], rust)
                        overwrite(&found[next])
                        next += 1
                    }
                    try rust.close()
                }
                try rust.close()
            }
        } catch {
            rust.cancel()
            throw error
        }
        return rust
    }

    /// Every passkey moved out of `accounts` into `found`, in order, so Larsal holds its buffers alone; every other
    /// kind's buffers into `buffers` (R3-2); each item's count of passkeys and of other kinds. No bytes are copied,
    /// only references moved.
    @available(macOS 26.0, *)
    private static func moveOut(
        _ accounts: inout [ASImportableAccount], into found: inout [ASImportableCredential.Passkey],
        buffers: inout [Data]
    ) -> [[(passkeys: Int, others: Int)]] {
        var shape: [[(passkeys: Int, others: Int)]] = []
        for account in accounts.indices {
            var counts: [(passkeys: Int, others: Int)] = []
            for item in accounts[account].items.indices {
                var credentials: [ASImportableCredential] = []
                swap(&credentials, &accounts[account].items[item].credentials)
                // R4-6: a buffer of 14 bytes or less lies inside the value itself, where the pop below would leave
                // it in freed memory: overwritten here first.
                for index in credentials.indices { ExchangeWipe.short(&credentials[index]) }
                var mine: [ASImportableCredential.Passkey] = []
                var others = 0
                while let credential = credentials.popLast() {
                    if case .passkey(let passkey) = credential {
                        mine.append(passkey)
                    } else {
                        others += 1
                        ExchangeWipe.gather(credential, into: &buffers)
                    }
                }
                found.append(contentsOf: mine.reversed())
                counts.append((mine.count, others))
            }
            shape.append(counts)
        }
        return shape
    }

    /// Collections hold only links, but their nesting counts toward the depth cap.
    @available(macOS 26.0, *)
    private static func walk(_ collections: [ASImportableCollection], _ rust: ExchangeImport) throws {
        for collection in collections {
            try rust.open()
            try walk(collection.subcollections, rust)
            try rust.close()
        }
    }

    /// One passkey into Rust, word by word; each length goes first, so Rust checks the caps before its buffer.
    @available(macOS 26.0, *)
    private static func feed(_ passkey: ASImportableCredential.Passkey, _ rust: ExchangeImport) throws {
        try rust.passkey(site: passkey.relyingPartyIdentifier, user: passkey.userName, display: passkey.userDisplayName)
        let parts: [(ExchangePart, Data)] = [
            (.credentialId, passkey.credentialID), (.userHandle, passkey.userHandle), (.key, passkey.key),
        ]
        for (part, bytes) in parts {
            try rust.value(part: part, len: UInt64(bytes.count))
            try bytes.withUnsafeBytes { raw in
                for offset in stride(from: 0, to: raw.count, by: 8) {
                    var word: UInt64 = 0
                    for byte in 0..<min(8, raw.count - offset) {
                        word |= UInt64(raw[offset + byte]) << (8 * UInt64(byte))
                    }
                    try rust.word(word: word)
                }
            }
        }
        // INT-04.E24.15: FIDO2 extension state (hmac-secret, large blob) is state Larsal cannot keep: it blocks that
        // passkey, which is counted, not imported.
        if #available(macOS 26.4, *), let more = passkey.fido2Extensions, more != ASImportableFIDO2Extensions() {
            try rust.unsupported()
        }
    }

    /// The OS's buffers of one passkey, overwritten: its three parts and (R3-2) its FIDO2 extensions' buffers.
    @available(macOS 26.0, *)
    private static func overwrite(_ passkey: inout ASImportableCredential.Passkey) {
        zero(&passkey.key)
        zero(&passkey.credentialID)
        zero(&passkey.userHandle)
        if #available(macOS 26.4, *) { ExchangeWipe.extensions(&passkey.fido2Extensions) }
    }
}

/// R3-2 (INT-04.E24.20): every buffer typed `Data` of an imported payload besides a passkey's credential id, user
/// handle and key, overwritten with `ExchangeCustody.zero` before the value is released, whether its credential is
/// taken, counted unsupported or counted as another kind. The fields, by their line in Xcode's MacOSX.sdk
/// (AuthenticationServices.swiftinterface, arm64e): the account's `id` (842), the collection's `id` (861), the
/// linked item's `item` and `account` (881, 882), the item's `id` (896), the Android app's `fingerprint` (962), the
/// editable field's `id` (998), the custom fields' `id` (1093), the SSH key's `privateKey` (1245), the TOTP `secret`
/// (1273), the hmac-secret `credentialWithUV` and `credentialWithoutUV` (1341, 1342), the large blob's `data`
/// (1357) and the sharing accessor's `accountID` (1406). Fields typed `String` cannot be overwritten (an editable
/// field's `value` holds a password or a card number, for one); INT-04.E24.20 names them.
@MainActor
enum ExchangeWipe {
    /// A passkey's FIDO2 extension buffers (macOS 26.4 and later), where they lie.
    @available(macOS 26.4, *)
    static func extensions(_ more: inout ASImportableFIDO2Extensions?) {
        more?.hmacCredentials?.credentialWithUV.exchangeZero()
        more?.hmacCredentials?.credentialWithoutUV.exchangeZero()
        more?.largeBlob?.data.exchangeZero()
    }

    /// R4-6 (INT-04.E24.20): a TOTP secret, and a passkey's FIDO2 extension buffer (a large blob, an hmac-secret),
    /// of 14 bytes or less lies inside the credential's own value (Foundation keeps it inline), so a move leaves
    /// its bytes behind: overwritten where `credential` lies, in the array, before it moves. A longer one shares
    /// its storage and is overwritten once Larsal holds it alone (`gather`, `overwrite`): a copy of it here would
    /// overwrite only the copy. A passkey's own parts are left whole: Rust reads them next.
    @available(macOS 26.0, *)
    static func short(_ credential: inout ASImportableCredential) {
        if case .totp(var totp) = credential, totp.secret.count <= 14 {
            totp.secret.exchangeZero()
            credential = .totp(totp)
        }
        guard #available(macOS 26.4, *), case .passkey(var passkey) = credential else { return }
        var found = false
        if let count = passkey.fido2Extensions?.hmacCredentials?.credentialWithUV.count, count <= 14 {
            passkey.fido2Extensions?.hmacCredentials?.credentialWithUV.exchangeZero()
            found = true
        }
        if let count = passkey.fido2Extensions?.hmacCredentials?.credentialWithoutUV.count, count <= 14 {
            passkey.fido2Extensions?.hmacCredentials?.credentialWithoutUV.exchangeZero()
            found = true
        }
        if let count = passkey.fido2Extensions?.largeBlob?.data.count, count <= 14 {
            passkey.fido2Extensions?.largeBlob?.data.exchangeZero()
            found = true
        }
        if found { credential = .passkey(passkey) }
    }

    /// The buffers of a credential of another kind than a passkey, gathered while it lives: once it is gone they
    /// are held alone, and the caller overwrites them where they lie. Every kind the SDK names is listed (R4-14):
    /// a later SDK's new kind is a warning, which the build treats as an error.
    @available(macOS 26.0, *)
    static func gather(_ credential: ASImportableCredential, into buffers: inout [Data]) {
        switch credential {
        case .customFields(let custom):
            buffers += ([custom.id] + custom.fields.map(\.id)).compactMap { $0 }
        case .itemReference(let link):
            buffers += [link.reference.item] + [link.reference.account].compactMap { $0 }
        case .sshKey(let key):
            buffers += [key.privateKey] + ids([key.creationDate, key.expiryDate, key.keyGenerationSource])
        case .totp(let totp):
            buffers.append(totp.secret)
        case .address, .apiKey, .basicAuthentication, .creditCard, .driversLicense, .generatedPassword,
            .identityDocument, .note, .passkey, .passport, .personName, .wifi:
            buffers += ids(fields(credential) + moreFields(credential))
        @unknown default:
            buffers += ids(fields(credential) + moreFields(credential))
        }
    }

    @available(macOS 26.0, *)
    private static func ids(_ fields: [ASImportableEditableField?]) -> [Data] {
        fields.compactMap { $0?.id }
    }

    /// The editable fields of the kinds made only of them (a generated password has none), first part.
    @available(macOS 26.0, *)
    private static func fields(_ credential: ASImportableCredential) -> [ASImportableEditableField?] {
        switch credential {
        case .address(let address):
            return [
                address.streetAddress, address.postalCode, address.city, address.territory, address.country,
                address.telephone,
            ]
        case .apiKey(let key):
            return [key.key, key.userName, key.keyType, key.url, key.validFrom, key.expiryDate]
        case .basicAuthentication(let login):
            return [login.userName, login.password]
        case .creditCard(let card):
            return [
                card.number, card.fullName, card.cardType, card.verificationNumber, card.pin, card.expiryDate,
                card.validFrom,
            ]
        case .note(let note):
            return [note.content]
        case .wifi(let wifi):
            return [wifi.ssid, wifi.networkSecurityType, wifi.passphrase, wifi.hidden]
        case .customFields, .driversLicense, .generatedPassword, .identityDocument, .itemReference, .passkey,
            .passport, .personName, .sshKey, .totp:
            return []
        @unknown default:
            return []
        }
    }

    /// The editable fields of the kinds made only of them, second part.
    @available(macOS 26.0, *)
    private static func moreFields(_ credential: ASImportableCredential) -> [ASImportableEditableField?] {
        switch credential {
        case .driversLicense(let license):
            return [
                license.fullName, license.birthDate, license.issueDate, license.expiryDate, license.issuingAuthority,
                license.territory, license.country, license.licenseNumber, license.licenseClass,
            ]
        case .identityDocument(let document):
            return [
                document.issuingCountry, document.documentNumber, document.identificationNumber, document.nationality,
                document.fullName, document.birthDate, document.birthPlace, document.sex, document.issueDate,
                document.expiryDate, document.issuingAuthority,
            ]
        case .passport(let passport):
            return [
                passport.issuingCountry, passport.passportType, passport.passportNumber,
                passport.nationalIdentificationNumber, passport.nationality, passport.fullName, passport.birthDate,
                passport.birthPlace, passport.sex, passport.issueDate, passport.expiryDate, passport.issuingAuthority,
            ]
        case .personName(let name):
            return [
                name.title, name.given, name.givenInformal, name.given2, name.surnamePrefix, name.surname,
                name.surname2, name.credentials, name.generation,
            ]
        case .address, .apiKey, .basicAuthentication, .creditCard, .customFields, .generatedPassword, .itemReference,
            .note, .passkey, .sshKey, .totp, .wifi:
            return []
        @unknown default:
            return []
        }
    }

    /// The account level's buffers: the account's and each item's `id` and the Android apps' fingerprints where
    /// they lie; the collections' ids and links and (macOS 26.4) the sharing accessors' account ids gathered as
    /// their values are moved out (no recursion, however deep the nesting), then overwritten.
    @available(macOS 26.0, *)
    static func accounts(_ accounts: inout [ASImportableAccount]) {
        var buffers: [Data] = []
        for account in accounts.indices {
            accounts[account].id.exchangeZero()
            for index in accounts[account].items.indices {
                item(&accounts[account].items[index], &buffers)
            }
            var work: [ASImportableCollection] = []
            swap(&work, &accounts[account].collections)
            while let next = work.popLast() {
                buffers.append(next.id)
                buffers += next.items.map(\.item) + next.items.compactMap(\.account)
                work += next.subcollections
            }
        }
        for index in buffers.indices { buffers[index].exchangeZero() }
    }

    @available(macOS 26.0, *)
    private static func item(_ item: inout ASImportableItem, _ buffers: inout [Data]) {
        item.id.exchangeZero()
        for app in item.scope?.androidApps.indices ?? 0..<0 {
            item.scope?.androidApps[app].certificate?.fingerprint.exchangeZero()
        }
        guard #available(macOS 26.4, *) else { return }
        var list: [ASImportableExtension] = []
        swap(&list, &item.extensions)
        while let next = list.popLast() {
            if case .shared(let shared) = next { buffers += shared.accessors.map(\.accountID) }
        }
    }
}

extension Data {
    /// `ExchangeCustody.zero` as a method, so optional chaining reaches a buffer where it lies (R3-2).
    @MainActor
    mutating func exchangeZero() { ExchangeCustody.zero(&self) }
}
