import AppKit
import AuthenticationServices
import LarsalCore
import SwiftUI
import Testing

/// E24-S5's export, Cancel, lock and frame tests (the suite is in PasskeyExchangeTests.swift).
extension PasskeyExchangeTests {
    @Test("E24-P19 E24-P20 E24-P21 INT-04.E24.19 to .21: an export hands over once; every buffer overwritten in place")
    @available(macOS 26.0, *)
    func e24P20Export() async throws {
        let demo = try Self.demo("e24s5-export")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x5E), DemoPasskey("shop.example", 0x5F)]
        let recorder = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        let before = try demo.bytes()
        let model = try Self.open(demo, [entry])
        #expect(model.first?.site == "site-a.test")
        model.reviewExport()
        guard case .review(let review) = model.step else {
            Issue.record("\(model.step)")
            return
        }
        #expect(review.ready.map(\.site) == ["site-a.test"] && review.notSelected.map(\.site) == ["shop.example"])
        model.askVerification()
        model.password = Self.pass
        recorder.reset()
        await model.confirm()
        #expect(model.step == .complete(.sent(1)))
        // Only the reviewed passkey, as reviewed, never rekeyed (INT-04.E24.19).
        #expect(fake.requested == 1 && fake.exported == ["site-a.test dana Dana Demo"])
        #expect(fake.keys == [Self.demoKey])
        // INT-04.E24.20: after the call every buffer it got was overwritten where it lay: Larsal held the only
        // reference, so no copy stayed in a property.
        #expect(fake.seen.count == 3 && Set(fake.seen).isSubset(of: recorder.zeroed), "\(fake.seen)")
        #expect(recorder.allZero && !Self.holds(model, Self.demoKey))
        #expect(try demo.bytes() == before && demo.unsaved() == 0, "no source deletion")
        // E24-P19, P21: the other app fails after the handoff: the result is unknown, never a completed transfer;
        // the buffers it got are overwritten all the same.
        let failing = try Self.open(demo, [entry])
        failing.reviewExport()
        failing.askVerification()
        failing.password = Self.pass
        fake.handover = NSError(domain: "demo.receiver", code: 3)
        recorder.reset()
        await failing.confirm()
        #expect(failing.step == .complete(.uncertain) && fake.requested == 2 && fake.keys.count == 2)
        #expect(fake.seen.count == 6 && Set(fake.seen.suffix(3)).isSubset(of: recorder.zeroed) && recorder.allZero)
        #expect(try demo.bytes() == before && demo.unsaved() == 0, "the source stays")
        PasskeyExchanges.close()
    }

    @Test("E24-P14 INT-04.E24.14: Cancel is the default: Return and Escape close the review and transfer nothing")
    @available(macOS 26.0, *)
    func e24P14CancelDefault() async throws {
        let demo = try Self.demo("e24s5-cancel")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x60)]
        _ = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        for (code, key) in [(UInt16(36), "\r"), (53, "\u{1b}")] {
            let model = try Self.open(demo, [entry])
            model.reviewExport()
            let screen = Offscreen(PasskeyExchangeView(model: model).fixedSize(), size: CGSize(width: 600, height: 420))
            await screen.settle()
            let press = try MenuKeysTests.key(code, key, key, [])
            #expect(screen.window.performKeyEquivalent(with: press), "a key for the review: \(code)")
            #expect(PasskeyExchanges.shown == nil, "closed by \(code)")
            #expect(fake.requested == 0 && fake.exported.isEmpty, "nothing transferred")
        }
    }

    @Test("E24-P21 INT-04.E24.21: a lock while the chooser is open hands nothing over; a late answer saves nothing")
    @available(macOS 26.0, *)
    func e24P21Lock() async throws {
        let demo = try Self.demo("e24s5-lock")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x63)]
        let recorder = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        let model = try Self.open(demo, [entry])
        model.reviewExport()
        model.askVerification()
        model.password = Self.pass
        fake.hold = true
        let running = Task { await model.confirm() }
        try await Self.until { fake.gate != nil }
        try demo.session.lock(vault: demo.vault)
        fake.resume()
        await running.value
        #expect(fake.exported.isEmpty && PasskeyExchanges.shown == nil, "pre-handoff: nothing")
        #expect(try demo.session.unlock(vault: demo.vault, password: Self.pass, keyFile: nil) == .unlocked)
        // Cancel in the chooser, before the handoff: nothing left Larsal, and the sheet says so (INT-04.E24.25).
        let cancelled = try Self.open(demo, [entry])
        cancelled.reviewExport()
        cancelled.askVerification()
        cancelled.password = Self.pass
        fake.hold = false
        fake.chooser = CancellationError()
        await cancelled.confirm()
        #expect(cancelled.step == .complete(.cancelled) && fake.exported.isEmpty)
        fake.chooser = nil
        PasskeyExchanges.close()
        // A late import answer after Cancel Transfer: only overwritten.
        let before = try demo.bytes()
        let late = try Self.open(demo)
        late.waitForImport()
        let made = fake.made.count
        recorder.reset()
        let answer = Task { await late.receive(token: UUID()) }
        PasskeyExchanges.close()
        await answer.value
        // One passkey: its credential id, user handle and key, each overwritten where the OS's value held it; and
        // (R3-2) the account's id and the item's id.
        #expect(fake.made.count == made + 3 && Set(fake.made.suffix(3)).isSubset(of: recorder.zeroed))
        #expect(recorder.count == 5 && recorder.allZero)
        #expect(try demo.bytes() == before && demo.unsaved() == 0)
        #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: UUID()), "no sheet waits")
    }

    /// A row of the frames' demo data.
    static func frameRow(_ site: String, _ account: String, _ place: String = "Personal › Accounts") -> ExchangeRow {
        ExchangeRow(entry: site, title: "Example", site: site, account: account, place: place)
    }

    /// Each frame's state and the words it must show (design/option-a/proposals.html `E24_FRAMES`), then the
    /// states no frame draws (findings for the owner's review), under E24-S5's own ids.
    static func frameStates() -> KeyValuePairs<String, (ExchangeStep, [String])> {
        let imported = "Personal › Imported Passkeys"
        // R2-13: Move Passkeys… takes the list's one selected entry, so the review shows one passkey.
        let review = ExportReview(
            ready: [frameRow("example.com", "alex@example.com")], deviceBound: [], notExportable: [],
            notSelected: [frameRow("shop.example", "alex"), frameRow("work.example", "alex")])
        let done = ImportDone(
            imported: 2, duplicates: 1, place: imported, first: frameRow("example.com", "alex@example.com", imported))
        return [
            "exchange": (.start, ["Move passkeys", "Import from Another Provider…", "Export Selected Passkeys…"]),
            "exchange-review": (
                .review(review),
                ["Transfer 1 selected passkey to the app you choose next.", "Verify and Choose Provider…"]
            ),
            "exchange-duplicates": (
                .importReview(ImportReview(new: 2, duplicates: 1, others: 0, unsupported: 0, held: [])),
                ["Choose the destination for 2 new passkeys.", "1 exact duplicate · existing entry kept"]
            ),
            "exchange-progress": (
                .progress,
                [
                    "Waiting for the other app", "Cancel Transfer", "Waiting for credential transfer",
                    "Transfer in progress · finish time unknown",
                ]
            ),
            "exchange-complete": (
                .complete(.imported(done)),
                ["2 passkeys imported into Personal › Imported Passkeys.", "1 duplicate kept unchanged."]
            ),
            "exchange-error": (.error, ["These credentials could not be imported", "Review Selection…"]),
            "exchange-unavailable": (.unavailable, ["Credential exchange unavailable", ExchangeWords.unavailableNote]),
            "s5-verify": (.verify(importing: false), ["Confirm it's you", "Vault password", "Confirm"]),
            "s5-sent": (.complete(.sent(2)), ["Passkeys sent", "2 passkeys handed to the app you chose."]),
            "s5-uncertain": (.complete(.uncertain), ["Transfer may have reached the other app. Check there."]),
            "s5-cancelled": (.complete(.cancelled), ["Transfer cancelled before handoff"]),
        ]
    }

    @Test("E24-S5: frames e24-s1-exchange, -review, -duplicates, -progress, -complete, -error, -unavailable")
    @available(macOS 26.0, *)
    func e24Frames() async throws {
        let demo = try Self.demo("e24s5-frames")
        defer { try? demo.session.lock(vault: demo.vault) }
        _ = Self.install(FakeExchange())
        let model = try Self.open(demo)
        defer { PasskeyExchanges.close() }
        for (state, (step, words)) in Self.frameStates() {
            model.step = step
            model.maskUserNames = false
            model.first = Self.frameRow("example.com", "alex@example.com")
            model.places = [PlaceRow(id: "", name: "Personal › Imported Passkeys")]
            let view = PasskeyExchangeView(model: model)
            let id = state.hasPrefix("s5-") ? "e24-" + state : "e24-s1-" + state
            let size = try await Shots.write(
                view.fixedSize().font(.sans(14)).foregroundStyle(Tok.text), size: nil, frame: id)
            #expect(size.width == 600, "\(state)")
            let strings = await Offscreen(view, size: size).strings()
            #expect(words.allSatisfy { word in strings.contains { $0.contains(word) } }, "\(state): \(strings)")
        }
    }
}
