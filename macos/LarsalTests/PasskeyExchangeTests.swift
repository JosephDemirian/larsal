import AppKit
import AuthenticationServices
import LarsalCore
import SwiftUI
import Testing

/// E24-S5 (INT-04.E24.12 to .21, E24-P12 to P21) on the Mac: every flow through `FakeExchange`, never the OS's
/// managers and never a system sheet; the demo vault "password-only" (testdata/README.md), copied under target/;
/// the frames drawn offscreen (AGENTS.md rule 10). More of the suite in PasskeyExchangeFlowTests.swift.
@MainActor
@Suite(.serialized)
struct PasskeyExchangeTests {
    /// K1's PKCS#8 DER (public demo data).
    static let demoKey = [UInt8](
        Data(
            base64Encoded: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+ZGtQqZRub8OxZ2f2ES/PiR8GdzBm"
                + "hRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8QrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7")
            ?? Data())
    static let pass = "demo-pass-1"

    init() { ParityDemo.setUp() }

    /// The copied demo vault, unlocked.
    struct Demo {
        let session: Session
        let vault: UInt64
        let path: String

        func bytes() throws -> Data { try Data(contentsOf: URL(filePath: path)) }
        func unsaved() throws -> UInt32 { try session.saveStatus(vault: vault).changes }
    }

    static func demo(_ folder: String) throws -> Demo {
        let place = ParityDemo.root.appending(path: "target/option-a/" + folder)
        try FileManager.default.createDirectory(at: place, withIntermediateDirectories: true)
        let target = place.appending(path: "password-only.larsalvault")
        try? FileManager.default.removeItem(at: target)
        try FileManager.default.copyItem(
            at: ParityDemo.root.appending(path: "testdata/password-only.larsalvault"), to: target)
        let session = try ParityDemo.session()
        let vault = try session.open(path: target.path(percentEncoded: false))
        #expect(try session.unlock(vault: vault, password: pass, keyFile: nil) == .unlocked)
        // A version 3 file: its first save waits for APP-05.32's notice, which the user confirmed.
        try session.confirmFormatNotice(vault: vault)
        return Demo(session: session, vault: vault, path: target.path(percentEncoded: false))
    }

    /// The fake in place of the OS's managers, no panel, and the overwrites recorded.
    @available(macOS 26.0, *)
    static func install(_ fake: FakeExchange) -> WipeRecorder {
        let recorder = WipeRecorder()
        PasskeyExchanges.close()
        PasskeyExchanges.makeManager = { fake }
        PasskeyExchanges.present = { _ in }
        PasskeyExchanges.wiped = { recorder.record($0) }
        return recorder
    }

    static func open(_ demo: Demo, _ selected: [String] = []) throws -> PasskeyExchange {
        PasskeyExchanges.start(session: demo.session, vault: demo.vault, name: "password-only", selected: selected)
        return try #require(PasskeyExchanges.shown)
    }

    /// Waits for work behind a task, up to two minutes: a Mac under load never fails these tests by the clock.
    static func until(_ done: () -> Bool) async throws {
        for _ in 0..<4_800 where !done() { try await Task.sleep(for: .milliseconds(25)) }
    }

    /// The other provider's passkeys imported through the fake and saved; the first new entry's id.
    @available(macOS 26.0, *)
    static func imported(_ demo: Demo, _ fake: FakeExchange) async throws -> String {
        let model = try open(demo)
        model.waitForImport()
        #expect(PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: UUID()))
        try await until { model.step != .progress }
        model.askVerification()
        model.password = pass
        await model.confirm()
        guard case .complete(.imported(let done)) = model.step else {
            Issue.record("not imported: \(model.step)")
            return ""
        }
        PasskeyExchanges.close()
        return try #require(done.first?.entry)
    }

    /// Whether any stored value under `value` holds `key`'s bytes (the model's properties, as Mirror sees them).
    static func holds(_ value: Any, _ key: [UInt8], depth: Int = 0) -> Bool {
        if let data = value as? Data { return data.range(of: Data(key)) != nil }
        if let bytes = value as? [UInt8] { return Data(bytes).range(of: Data(key)) != nil }
        guard depth < 8, !(value is Session) else { return false }
        return Mirror(reflecting: value).children.contains { holds($0.value, key, depth: depth + 1) }
    }

    @Test("E24-P13 INT-04.E24.13: without the API (macOS 14, 15) the unavailable frame, nothing prepared; retry")
    @available(macOS 26.0, *)
    func e24P13Unavailable() async throws {
        let demo = try Self.demo("e24s5-unavailable")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x5A)]
        _ = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        PasskeyExchanges.makeManager = { nil }
        let model = try Self.open(demo, [entry])
        #expect(model.step == .unavailable && model.first == nil, "nothing prepared")
        model.reviewExport()
        await model.runExport()
        #expect(model.step == .unavailable, "never a success")
        // Move Passkeys… again is the retry path.
        PasskeyExchanges.makeManager = { fake }
        let again = try Self.open(demo, [entry])
        #expect(again.step == .start && again.first?.site == "site-a.test")
        // An API or entitlement failure before the handoff: unavailable, nothing handed over.
        fake.chooser = NSError(domain: "demo.entitlement", code: 1)
        again.reviewExport()
        again.askVerification()
        again.password = Self.pass
        await again.confirm()
        #expect(again.step == .unavailable && fake.requested == 1 && fake.exported.isEmpty)
        // A failed import call is unavailable too.
        fake.failure = NSError(domain: "demo.entitlement", code: 2)
        let third = try Self.open(demo)
        third.waitForImport()
        await third.receive(token: UUID())
        #expect(third.step == .unavailable)
        #expect(try demo.unsaved() == 0)
    }

    @Test("E24-P13 INT-04.E24.13: only the exchange activity with a new token while Larsal waits; the string 1.0")
    @available(macOS 26.0, *)
    func e24P13Tokens() async throws {
        let demo = try Self.demo("e24s5-tokens")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x5B)]
        _ = Self.install(fake)
        let model = try Self.open(demo)
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: UUID()), "unsolicited")
        model.waitForImport()
        let token = UUID()
        #expect(!PasskeyExchanges.receive(type: "app.larsal.other", token: token), "wrong type")
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: nil), "missing")
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: "not a token"), "malformed")
        let activity = NSUserActivity(activityType: ASCredentialExchangeActivity)
        activity.userInfo = [ASCredentialImportToken: token.uuidString]
        #expect(PasskeyExchanges.receive(activity), "the OS's activity")
        try await Self.until { fake.tokens.count == 1 }
        model.waitForImport()
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: token), "replayed")
        #expect(fake.tokens == [token])
        // The credential provider extension's keys (E24-S4 signs them): the string "1.0" only.
        func info(_ versions: [Any], _ enabled: Bool = true) -> [String: Any] {
            let capabilities: [String: Any] = [
                "SupportsCredentialExchange": enabled, "SupportedCredentialExchangeVersions": versions,
            ]
            let attributes: [String: Any] = ["ASCredentialProviderExtensionCapabilities": capabilities]
            return ["NSExtension": ["NSExtensionAttributes": attributes]]
        }
        #expect(ExchangeConfig.valid(info(["1.0"])))
        #expect(!ExchangeConfig.valid(info([1.0])) && !ExchangeConfig.valid(info([1])), "a number is refused")
        #expect(!ExchangeConfig.valid(info(["1.0"], false)) && !ExchangeConfig.valid(info(["1.0", "2.0"])))
        #expect(!ExchangeConfig.valid([:]))
        #expect(try demo.unsaved() == 0)
        // LD-395: the constants' values as this OS gives them, recorded for E24-S4's NSUserActivityTypes (no
        // literal is written anywhere in Larsal).
        #expect(!ASCredentialExchangeActivity.isEmpty && !ASCredentialImportToken.isEmpty)
        let record = ParityDemo.shotsDirectory.appending(path: "e24-s5-exchange-activity.txt")
        try Data("\(ASCredentialExchangeActivity)\n\(ASCredentialImportToken)\n".utf8).write(to: record)
    }

    @Test("E24-P15 E24-P18 E24-P20 INT-04.E24.15, .18, .20: an import reviewed, verified, saved; buffers overwritten")
    @available(macOS 26.0, *)
    func e24P18Import() async throws {
        let demo = try Self.demo("e24s5-import")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x5C), DemoPasskey("shop.example", 0x5D)]
        fake.notes = 1
        let recorder = Self.install(fake)
        let model = try Self.open(demo)
        model.waitForImport()
        #expect(PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: UUID()))
        try await Self.until { model.step != .progress }
        #expect(model.step == .importReview(ImportReview(new: 2, duplicates: 0, others: 1, unsupported: 0, held: [])))
        // INT-04.E24.20: each buffer the OS handed over was overwritten where it lay, before the review.
        #expect(fake.made.count == 6 && Set(fake.made).isSubset(of: recorder.zeroed), "\(fake.made)")
        #expect(recorder.allZero && !Self.holds(model, Self.demoKey))
        #expect(model.place.isEmpty && model.places.first?.name.hasSuffix("Imported Passkeys") == true)
        let before = try demo.bytes()
        model.askVerification()
        #expect(model.step == .verify(importing: true))
        model.password = "wrong"
        await model.confirm()
        #expect(model.problem != nil && model.step == .verify(importing: true) && model.password.isEmpty)
        #expect(try demo.bytes() == before, "nothing before the verification")
        model.password = Self.pass
        await model.confirm()
        guard case .complete(.imported(let done)) = model.step else {
            Issue.record("\(model.step)")
            return
        }
        #expect(done.imported == 2 && done.duplicates == 0 && done.place.hasSuffix("Imported Passkeys"))
        #expect(try demo.unsaved() == 0 && demo.bytes() != before, "complete only when saved")
        // R2-1: the vault holds the other provider's credential id and user handle, byte for byte.
        let stored = try Self.stored(demo, try #require(done.first?.entry))
        let source = try #require(fake.incoming.first { $0.site == stored["relyingParty"] })
        #expect(Self.unpadded(stored["credentialId"]) == source.id, "the credential id")
        #expect(Self.unpadded(stored["userHandle"]) == source.handle, "the user handle")
        // The same passkeys again: exact duplicates, nothing new.
        let again = try Self.open(demo)
        again.waitForImport()
        await again.receive(token: UUID())
        #expect(again.step == .importReview(ImportReview(new: 0, duplicates: 2, others: 1, unsupported: 0, held: [])))
        PasskeyExchanges.close()
    }

    @Test("E24-P16 INT-04.E24.16: a broken import: the error frame, nothing saved, every buffer overwritten")
    @available(macOS 26.0, *)
    func e24P16Broken() async throws {
        let demo = try Self.demo("e24s5-broken")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        var broken = DemoPasskey("bad.example", 0x61)
        broken.key = Array("not a PKCS#8 key, demo bytes".utf8)
        fake.incoming = [DemoPasskey("site-a.test", 0x62), broken]
        let recorder = Self.install(fake)
        let before = try demo.bytes()
        let model = try Self.open(demo)
        model.waitForImport()
        await model.receive(token: UUID())
        #expect(model.step == .error)
        #expect(Set(fake.made).isSubset(of: recorder.zeroed) && recorder.allZero)
        #expect(try demo.bytes() == before && demo.unsaved() == 0, "nothing saved")
        model.reviewAgain()
        #expect(model.step == .progress && model.waiting)
        PasskeyExchanges.close()
    }
}
