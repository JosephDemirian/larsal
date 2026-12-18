import AuthenticationServices
import Foundation

/// One passkey of the other provider's demo data (K1 of crates/larsal-browser/tests/int04.rs, public demo data).
struct DemoPasskey {
    var site: String
    var user = "dana"
    var display = "Dana Demo"
    var id: [UInt8]
    var handle: [UInt8]
    var key: [UInt8] = PasskeyExchangeTests.demoKey

    init(_ site: String, _ mark: UInt8) {
        self.site = site
        id = [UInt8](repeating: mark, count: 20)
        handle = Array("\(site) demo user".utf8)
    }
}

/// The exchange managers as the tests give them (INT-04.E24.13): it records what it is given, every buffer's
/// address while the OS would hold it, and never calls the OS.
@available(macOS 26.0, *)
@MainActor
final class FakeExchange: CredentialExchangeManager {
    var version = ASExportedCredentialData.FormatVersion.v1
    /// `requestExport` throws this (a cancel, or an API or entitlement failure).
    var chooser: Error?
    /// `importCredentials` throws this.
    var failure: Error?
    /// `exportCredentials` throws this after it read its argument (the other app failed after the handoff).
    var handover: Error?
    /// The other provider's passkeys and other credentials for `importCredentials`.
    var incoming: [DemoPasskey] = []
    var notes = 0
    /// R3-2: `importCredentials` also holds a buffer in every other field typed `Data` (`withEveryKind(_:)`).
    var everyKind = false
    /// Holds `requestExport` until the test resumes it.
    var hold = false
    private(set) var gate: CheckedContinuation<Void, Never>?
    /// R4-10: holds `exportCredentials`, after it read its argument, until the test resumes it.
    var holdExport = false
    private(set) var exportGate: CheckedContinuation<Void, Never>?
    private(set) var requested = 0
    private(set) var tokens: [UUID] = []
    /// What `exportCredentials` got, by passkey: the site, the user name and display name.
    private(set) var exported: [String] = []
    /// R4-2: each item's title and id `exportCredentials` got.
    private(set) var titles: [String] = []
    private(set) var items: [[UInt8]] = []
    /// Each protected buffer `exportCredentials` got: where it lay and what it held, during the call.
    private(set) var seen: [Int] = []
    private(set) var keys: [[UInt8]] = []
    /// Each credential id and user handle `exportCredentials` got, byte for byte (R2-1).
    private(set) var ids: [[UInt8]] = []
    private(set) var handles: [[UInt8]] = []
    /// Where each buffer `importCredentials` made lies (more than 14 bytes: Foundation keeps it out of line).
    private(set) var made: [Int] = []

    func requestExport() async throws -> ASExportedCredentialData.FormatVersion {
        requested += 1
        if hold { await withCheckedContinuation { gate = $0 } }
        if let chooser { throw chooser }
        return version
    }

    func resume() {
        gate?.resume()
        gate = nil
    }

    func resumeExport() {
        exportGate?.resume()
        exportGate = nil
    }

    func exportCredentials(_ data: ASExportedCredentialData) async throws {
        for item in data.accounts.flatMap(\.items) {
            titles.append(item.title)
            items.append([UInt8](item.id))
            for case .passkey(let passkey) in item.credentials {
                exported.append("\(passkey.relyingPartyIdentifier) \(passkey.userName) \(passkey.userDisplayName)")
                for part in [passkey.credentialID, passkey.userHandle, passkey.key] {
                    seen.append(part.withUnsafeBytes { Int(bitPattern: $0.baseAddress) })
                }
                keys.append([UInt8](passkey.key))
                ids.append([UInt8](passkey.credentialID))
                handles.append([UInt8](passkey.userHandle))
            }
        }
        if holdExport { await withCheckedContinuation { exportGate = $0 } }
        if let handover { throw handover }
    }

    func importCredentials(token: UUID) async throws -> ASExportedCredentialData {
        tokens.append(token)
        if let failure { throw failure }
        var items: [ASImportableItem] = []
        // macOS 26.0's item initialiser (the one without dates is 26.1's).
        let now = Clock.now()
        for (index, demo) in incoming.enumerated() {
            let parts = [Data(demo.id), Data(demo.handle), Data(demo.key)]
            made += parts.filter { $0.count > 14 }.map { $0.withUnsafeBytes { Int(bitPattern: $0.baseAddress) } }
            let passkey = ASImportableCredential.Passkey(
                credentialID: parts[0], relyingPartyIdentifier: demo.site, userName: demo.user,
                userDisplayName: demo.display, userHandle: parts[1], key: parts[2])
            items.append(
                ASImportableItem(
                    id: Data([UInt8(index)]), created: now, lastModified: now, title: demo.site,
                    credentials: [.passkey(passkey)]))
        }
        for index in 0..<notes {
            let field = ASImportableEditableField(id: nil, fieldType: .string, value: "demo note \(index)")
            items.append(
                ASImportableItem(
                    id: Data([0xF0]), created: now, lastModified: now, title: "Note",
                    credentials: [.note(.init(content: field))]))
        }
        var account = ASImportableAccount(id: Data([1]), userName: "", email: "", collections: [], items: items)
        if #available(macOS 26.4, *), everyKind { account = withEveryKind(account) }
        return ASExportedCredentialData(
            accounts: [account], formatVersion: version, exporterRelyingPartyIdentifier: "provider.example",
            exporterDisplayName: "Other provider", timestamp: now)
    }
}

/// R3-2: a buffer in every field typed `Data` of AuthenticationServices.swiftinterface (Xcode's MacOSX.sdk) besides
/// the plain passkeys', each recorded where it lies, as `importCredentials` records the passkeys' parts.
@available(macOS 26.4, *)
extension FakeExchange {
    /// More than 14 bytes, so Foundation keeps it out of line.
    func blob(_ mark: UInt8) -> Data {
        let data = Data(repeating: mark, count: 24)
        made.append(data.withUnsafeBytes { Int(bitPattern: $0.baseAddress) })
        return data
    }

    func field() -> ASImportableEditableField {
        ASImportableEditableField(id: blob(0xE1), fieldType: .string, value: "demo value")
    }

    /// `account` with its own id, a collection with a linked item and a subcollection, a passkey with both FIDO2
    /// extensions (counted unsupported), an item with every other kind of credential, each editable field set,
    /// an Android app's fingerprint and a sharing accessor.
    func withEveryKind(_ account: ASImportableAccount) -> ASImportableAccount {
        var account = account
        account.id = blob(0xE0)
        let link = ASImportableLinkedItem(item: blob(0xE2), account: blob(0xE3))
        let inner = ASImportableCollection(id: blob(0xE4), created: nil, lastModified: nil, title: "In", items: [])
        let outer = ASImportableCollection(
            id: blob(0xE5), created: nil, lastModified: nil, title: "Out", items: [link], subcollections: [inner])
        account.collections = [outer]
        let hmac = ASImportableFIDO2HMACCredential(
            algorithm: .sha256, credentialWithUV: blob(0xE6), credentialWithoutUV: blob(0xE7))
        let large = ASImportableFIDO2LargeBlob(uncompressedSize: 24, data: blob(0xE8))
        let passkey = ASImportableCredential.Passkey(
            credentialID: blob(0xE9), relyingPartyIdentifier: "blob.example", userName: "dana",
            userDisplayName: "Dana Demo", userHandle: blob(0xEA), key: Data(PasskeyExchangeTests.demoKey),
            fido2Extensions: ASImportableFIDO2Extensions(hmacCredentials: hmac, largeBlob: large))
        made.append(passkey.key.withUnsafeBytes { Int(bitPattern: $0.baseAddress) })
        let cert = ASImportableCredentialScope.AndroidAppCertificationFingerprint(
            fingerprint: blob(0xEB), hashAlgorithm: "sha256")
        let app = ASImportableCredentialScope.AndroidAppID(bundleID: "example.demo", certificate: cert, name: nil)
        let accessor = ASImportableExtension.Shared.SharingAccessor(
            type: .user, accountID: blob(0xEC), name: "Dana", permissions: [.read])
        account.items.append(
            ASImportableItem(id: blob(0xED), title: "Blob", credentials: [.passkey(passkey)], extensions: []))
        account.items.append(
            ASImportableItem(
                id: blob(0xEE), title: "Every kind", scope: .init(urls: [], androidApps: [app]),
                credentials: otherKinds() + shortSecrets(), extensions: [.shared(.init(accessors: [accessor]))]))
        account.items += shortBlobs()
        return account
    }

    /// R4-6: a TOTP secret of 10 bytes and one of 14, which Foundation keeps inside the value itself (no address).
    private func shortSecrets() -> [ASImportableCredential] {
        [10, 14].map { (count: Int) -> ASImportableCredential in
            let secret = Data(repeating: 0xD1, count: count)
            return .totp(.init(secret: secret, period: 30, digits: 6, userName: "dana", algorithm: .sha1))
        }
    }

    /// R4-6: two passkeys (counted unsupported), each with a large blob of 10 or 14 bytes, inside the value itself.
    private func shortBlobs() -> [ASImportableItem] {
        [10, 14].map { (count: Int) -> ASImportableItem in
            let mark = UInt8(0xC0 + count)
            let large = ASImportableFIDO2LargeBlob(uncompressedSize: count, data: Data(repeating: 0xD2, count: count))
            let passkey = ASImportableCredential.Passkey(
                credentialID: blob(mark), relyingPartyIdentifier: "short.example", userName: "dana",
                userDisplayName: "Dana Demo", userHandle: blob(mark + 1), key: Data(PasskeyExchangeTests.demoKey),
                fido2Extensions: ASImportableFIDO2Extensions(largeBlob: large))
            made.append(passkey.key.withUnsafeBytes { Int(bitPattern: $0.baseAddress) })
            return ASImportableItem(
                id: blob(mark + 2), title: "Short", credentials: [.passkey(passkey)], extensions: [])
        }
    }

    /// Every kind of credential but a passkey, in the SDK's order.
    private func otherKinds() -> [ASImportableCredential] {
        var all: [ASImportableCredential] = []
        all.append(
            .address(
                .init(
                    streetAddress: field(), postalCode: field(), city: field(), territory: field(), country: field(),
                    telephone: field())))
        all.append(
            .apiKey(
                .init(
                    key: field(), userName: field(), keyType: field(), url: field(), validFrom: field(),
                    expiryDate: field())))
        all.append(.basicAuthentication(.init(userName: field(), password: field())))
        all.append(
            .creditCard(
                .init(
                    number: field(), fullName: field(), cardType: field(), verificationNumber: field(), pin: field(),
                    expiryDate: field(), validFrom: field())))
        all.append(.customFields(.init(id: blob(0xEF), label: "Demo", fields: [field(), field()])))
        return all + laterKinds()
    }

    /// The SDK's kinds from the driver's license on, but the passkey.
    private func laterKinds() -> [ASImportableCredential] {
        var all: [ASImportableCredential] = []
        all.append(
            .driversLicense(
                .init(
                    fullName: field(), birthDate: field(), issueDate: field(), expiryDate: field(),
                    issuingAuthority: field(), territory: field(), country: field(), licenseNumber: field(),
                    licenseClass: field())))
        all.append(.generatedPassword(.init(password: "demo-generated-1")))
        all.append(
            .identityDocument(
                .init(
                    issuingCountry: field(), documentNumber: field(), identificationNumber: field(),
                    nationality: field(), fullName: field(), birthDate: field(), birthPlace: field(), sex: field(),
                    issueDate: field(), expiryDate: field(), issuingAuthority: field())))
        all.append(.itemReference(.init(reference: .init(item: blob(0xF1), account: blob(0xF2)))))
        all.append(.note(.init(content: field())))
        all.append(
            .passport(
                .init(
                    issuingCountry: field(), passportType: field(), passportNumber: field(),
                    nationalIdentificationNumber: field(), nationality: field(), fullName: field(),
                    birthDate: field(), birthPlace: field(), sex: field(), issueDate: field(), expiryDate: field(),
                    issuingAuthority: field())))
        all.append(
            .personName(
                .init(
                    title: field(), given: field(), givenInformal: field(), given2: field(), surnamePrefix: field(),
                    surname: field(), surname2: field(), credentials: field(), generation: field())))
        all.append(
            .sshKey(
                .init(
                    keyType: "ssh-ed25519", privateKey: blob(0xF3), keyComment: "demo", creationDate: field(),
                    expiryDate: field(), keyGenerationSource: field())))
        all.append(.totp(.init(secret: blob(0xF4), period: 30, digits: 6, userName: "dana", algorithm: .sha1)))
        all.append(.wifi(.init(ssid: field(), networkSecurityType: field(), passphrase: field(), hidden: field())))
        return all
    }
}

/// Each overwrite `ExchangeCustody` reports: where the buffer lay and whether it is all zero now.
@MainActor
final class WipeRecorder {
    private(set) var zeroed: Set<Int> = []
    private(set) var count = 0
    private(set) var allZero = true
    /// R4-6: the overwrites by length: a buffer of 14 bytes or less has no address of its own to tell it by.
    private(set) var sizes: [Int: Int] = [:]

    func record(_ data: Data) {
        count += 1
        sizes[data.count, default: 0] += 1
        let zero = data.allSatisfy { $0 == 0 }
        allZero = allZero && zero
        if zero, data.count > 14 { zeroed.insert(data.withUnsafeBytes { Int(bitPattern: $0.baseAddress) }) }
    }

    /// A new step's overwrites alone: a freed buffer's address may come back for the next one of its size.
    func reset() {
        zeroed = []
        count = 0
        allZero = true
        sizes = [:]
    }
}
