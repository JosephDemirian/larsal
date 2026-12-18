import AuthenticationServices
import Foundation
import LarsalCore
import SwiftUI
import Testing

/// E24-S5 round 2: the credential id and the user handle through the Swift custody byte for byte (R2-1), the
/// review frame's count (R2-13) and a token spent once seen (R2-14); round 3: every buffer of an import overwritten
/// where it lay (R3-2). The suite is in PasskeyExchangeTests.swift.
extension PasskeyExchangeTests {
    /// The `.passkey` file Rust writes for `entry` (INT-04.49, after its warning): the members the vault stores,
    /// read back through the bridge; the file goes at once. Demo key K1 only.
    static func stored(_ demo: Demo, _ entry: String) throws -> [String: String] {
        let folder = ParityDemo.root.appending(path: "target/option-a/e24s5-stored")
        try? FileManager.default.removeItem(at: folder)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let written = try demo.session.exportPasskey(
            vault: demo.vault, entry: entry, folder: folder.path(percentEncoded: false), warned: true, replace: true)
        guard case .written(let path) = written else { throw PasskeyExchange.Refused() }
        let members = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(filePath: path)))
        return try #require(members as? [String: String])
    }

    /// RFC 4648 section 5 without padding, as the vault and WebAuthn write ids and handles.
    static func unpadded(_ text: String?) -> [UInt8]? {
        guard let text else { return nil }
        var plain = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        plain += String(repeating: "=", count: (4 - plain.count % 4) % 4)
        return Data(base64Encoded: plain).map { [UInt8]($0) }
    }

    static func unpadded(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    @Test("R2-1 E24-P18 E24-P19: an id of 1023 bytes and a handle of 64 go in, sign in and go out byte for byte")
    @available(macOS 26.0, *)
    func r21ExactIdAndHandle() async throws {
        let demo = try Self.demo("e24s5-exact")
        defer { try? demo.session.lock(vault: demo.vault) }
        // Lengths and bytes no swap can hide: each holds 0x00 and 0xFF.
        var exact = DemoPasskey("site-a.test", 0)
        exact.id = (0..<1023).map { UInt8(255 - $0 % 256) }
        exact.handle = [0x00, 0xFF] + (2..<64).map { UInt8($0) }
        let fake = FakeExchange()
        fake.incoming = [exact]
        _ = Self.install(fake)
        // In: the fake's data through ExchangeCustody.take and feed, into the vault.
        let entry = try await Self.imported(demo, fake)
        let stored = try Self.stored(demo, entry)
        #expect(Self.unpadded(stored["credentialId"]) == exact.id, "the stored credential id")
        #expect(Self.unpadded(stored["userHandle"]) == exact.handle, "the stored user handle")
        // Sign-in: the browser bridge's passkey.get for E7-S7b's demo page, the extension's route (E7-S5).
        let page = try String(
            contentsOf: ParityDemo.root.appending(path: "extension/test/sites/site-a.test/passkey.html"),
            encoding: .utf8)
        let attribute = page.components(separatedBy: "data-challenge=\"").dropFirst().first ?? ""
        let challenge = attribute.components(separatedBy: "\"").first ?? ""
        let request = """
            {"origin":"https://site-a.test","public_key":{"challenge":"\(challenge)","rpId":"site-a.test",\
            "allowCredentials":[{"id":"\(Self.unpadded(exact.id))","type":"public-key"}],\
            "userVerification":"required","timeout":60000}}
            """
        let reply = try demo.session.exchangeTestSignIn(
            vault: demo.vault, entry: entry, request: request, password: Self.pass)
        let assertion = try #require(try JSONSerialization.jsonObject(with: Data(reply.utf8)) as? [String: Any])
        let response = try #require(assertion["response"] as? [String: Any])
        #expect(Self.unpadded(assertion["id"] as? String) == exact.id, "the assertion's credential id")
        #expect(Self.unpadded(response["userHandle"] as? String) == exact.handle, "the assertion's user handle")
        // Out: the export through ExchangeCustody.handOver; the fake records what the OS would get.
        let model = try Self.open(demo, [entry])
        model.reviewExport()
        model.askVerification()
        model.password = Self.pass
        await model.confirm()
        #expect(model.step == .complete(.sent(1)))
        #expect(fake.ids == [exact.id] && fake.handles == [exact.handle], "handed over byte for byte, as stored")
        PasskeyExchanges.close()
    }

    @Test("R2-13 INT-04.E24.14, .19: the review frame's count is the export's plan, the list's one selected passkey")
    @available(macOS 26.0, *)
    func r213ReviewCount() async throws {
        let demo = try Self.demo("e24s5-count")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x68), DemoPasskey("shop.example", 0x69)]
        _ = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        let model = try Self.open(demo, [entry])
        model.reviewExport()
        let screen = Offscreen(PasskeyExchangeView(model: model).fixedSize(), size: CGSize(width: 600, height: 420))
        let strings = await screen.strings()
        let line = strings.first { $0.hasPrefix("Transfer ") } ?? ""
        let drawn = line.split(separator: " ").dropFirst().first.flatMap { Int($0) }
        model.askVerification()
        model.password = Self.pass
        await model.confirm()
        #expect(drawn == 1 && model.step == .complete(.sent(1)) && fake.exported.count == 1, "\(line)")
        PasskeyExchanges.close()
    }

    @Test("R2-14 INT-04.E24.13: a token seen while nothing waits is spent: the same token is refused later")
    @available(macOS 26.0, *)
    func r214SeenTokenSpent() async throws {
        let demo = try Self.demo("e24s5-spent")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        _ = Self.install(fake)
        let model = try Self.open(demo)
        let early = UUID()
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: early), "nothing waits")
        model.waitForImport()
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: early.uuidString), "spent")
        #expect(fake.tokens.isEmpty && model.waiting && model.step == .progress)
        PasskeyExchanges.close()
    }

    @Test("R3-2 R4-6 INT-04.E24.20: every Data buffer of an import, of every kind and size, overwritten where it lay")
    @available(macOS 26.4, *)
    func r32EveryBufferOverwritten() async throws {
        let demo = try Self.demo("e24s5-every-buffer")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x69)]
        fake.everyKind = true
        let recorder = Self.install(fake)
        let model = try Self.open(demo)
        model.waitForImport()
        await model.receive(token: UUID())
        // The 3 passkeys with FIDO2 extensions are counted unsupported, the 17 credentials of other kinds as others.
        let review = ImportReview(new: 1, duplicates: 0, others: 17, unsupported: 3, held: [])
        #expect(model.step == .importReview(review), "\(model.step)")
        // The plain passkey's 3 buffers and 100 more: each FIDO2 extension's, the TOTP secret, the SSH private key,
        // every editable field's id, every id and link of the account level, and the short blobs' passkeys.
        #expect(fake.made.count == 103 && Set(fake.made).isSubset(of: recorder.zeroed), "\(fake.made.count)")
        // R4-6: the TOTP secrets and large blobs of 10 and 14 bytes lie inside the value and have no address: each
        // is overwritten where the OS's value holds it, before it moves (1 each), then as before: a secret's gathered
        // copy (1), a blob after Rust read its passkey and as the walk ends (2). 5 of each length; 3 without R4-6.
        #expect(recorder.sizes[10] == 5 && recorder.sizes[14] == 5, "\(recorder.sizes)")
        #expect(recorder.allZero && !Self.holds(model, Self.demoKey))
        PasskeyExchanges.close()
    }
}
