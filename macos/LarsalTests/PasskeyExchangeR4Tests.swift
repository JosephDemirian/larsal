import AppKit
import AuthenticationServices
import LarsalCore
import SwiftUI
import Testing
import os

/// E24-S5 round 4 on the Mac: R4-1's account names named before Confirm, R4-2's fresh item ids and the words of
/// what an export sends, R4-7's Mask User Names, R4-8's long reviews, R4-9 (b)'s key checks and commit off the main
/// thread, R4-10's kept Task of the OS call. The suite is in PasskeyExchangeTests.swift.
extension PasskeyExchangeTests {
    /// R4-9 (b): a stage that waits off the main thread until `open` (at most 10 s), counted as it starts and ends.
    nonisolated final class SlowStage: Sendable {
        let started = OSAllocatedUnfairLock(initialState: 0)
        let finished = OSAllocatedUnfairLock(initialState: 0)
        let open = OSAllocatedUnfairLock(initialState: false)

        func run() {
            started.withLock { $0 += 1 }
            for _ in 0..<5_000 where !open.withLock({ $0 }) { usleep(2_000) }
            finished.withLock { $0 += 1 }
        }
    }

    /// The sheet at its own size, as its panel takes it.
    static func sheetSize(_ model: PasskeyExchange) -> CGSize {
        NSHostingView(rootView: PasskeyExchangeView(model: model).fixedSize()).fittingSize
    }

    /// The sheet's words at its own size, drawn offscreen.
    static func sheetWords(_ model: PasskeyExchange) async -> [String] {
        await Offscreen(PasskeyExchangeView(model: model).fixedSize(), size: sheetSize(model)).strings()
    }

    /// S-VIEW-06, Mask User Names, as the View menu saves it.
    static func mask(_ demo: Demo, _ masked: Bool) throws {
        try demo.session.saveSettings(changes: [LarsalSetting(key: "display.hide_usernames", value: .flag(on: masked))])
    }

    @Test("R4-1 (a) MOD-08.28: an account name the save guard refuses is named before Confirm; its user name empty")
    @available(macOS 26.0, *)
    func r41HeldNamesNamedBeforeConfirm() async throws {
        let demo = try Self.demo("e24s5-r41")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        var held = DemoPasskey("held.example", 0x71)
        held.user = "{PASSWORD}"
        fake.incoming = [DemoPasskey("site-a.test", 0x72), held]
        _ = Self.install(fake)
        let model = try Self.open(demo)
        model.waitForImport()
        await model.receive(token: UUID())
        let review = ImportReview(new: 2, duplicates: 0, others: 0, unsupported: 0, held: ["held.example"])
        #expect(model.step == .importReview(review), "\(model.step)")
        let strings = await Self.sheetWords(model)
        let line = "1 passkey · user name left empty, the account name kept in the passkey only"
        let shown = { (word: String) in strings.contains { $0.contains(word) } }
        #expect(shown(line) && shown("held.example"), "\(strings)")
        model.askVerification()
        model.password = Self.pass
        await model.confirm()
        guard case .complete(.imported(let done)) = model.step else {
            Issue.record("\(model.step)")
            return
        }
        #expect(done.imported == 2 && done.duplicates == 0)
        PasskeyExchanges.close()
    }

    @Test("R4-2 INT-04.E24.19: each item a fresh random id, never the entry's; what goes is named before consent")
    @available(macOS 26.0, *)
    func r42FreshItemIds() async throws {
        let demo = try Self.demo("e24s5-r42")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x75)]
        _ = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        for _ in 0..<2 {
            let model = try Self.open(demo, [entry])
            model.reviewExport()
            model.askVerification()
            let strings = await Self.sheetWords(model)
            #expect(strings.contains { $0.contains("user name and display name as stored") }, "\(strings)")
            model.password = Self.pass
            await model.confirm()
            #expect(model.step == .complete(.sent(1)), "\(model.step)")
            PasskeyExchanges.close()
        }
        #expect(fake.items.count == 2 && fake.items.allSatisfy { $0.count == 16 }, "\(fake.items)")
        #expect(fake.items.first != fake.items.last, "fresh for each transfer")
        #expect(fake.titles == ["site-a.test (Passkey)", "site-a.test (Passkey)"], "\(fake.titles)")
        #expect(fake.exported == ["site-a.test dana Dana Demo", "site-a.test dana Dana Demo"], "as stored")
    }

    @Test("R4-7 LD-219 (1) APP-01.23: the sheet follows Mask User Names: each account it draws masked, read hidden")
    @available(macOS 26.0, *)
    func r47SheetFollowsMaskUserNames() async throws {
        let demo = try Self.demo("e24s5-r47")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x76)]
        _ = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        defer { try? Self.mask(demo, false) }
        for masked in [true, false] {
            // The setting is on only while the sheet opens: no other suite's test runs in between.
            try Self.mask(demo, masked)
            let model = try Self.open(demo, [entry])
            try Self.mask(demo, false)
            #expect(model.maskUserNames == masked)
            let start = await Self.sheetWords(model)
            model.reviewExport()
            let review = await Self.sheetWords(model)
            for strings in [start, review] {
                #expect(strings.contains { $0.contains("dana") } != masked, "mask \(masked): \(strings)")
                #expect(strings.contains { $0.hasSuffix(", " + Masked.spoken) } == masked, "mask \(masked): \(strings)")
            }
            PasskeyExchanges.close()
        }
    }

    @Test("R4-8 INT-04.E24.14, .15: 60 rows scroll inside a review, and its buttons stay on a 900-point screen")
    @available(macOS 26.0, *)
    func r48LongReviewsScroll() async throws {
        let demo = try Self.demo("e24s5-r48")
        defer { try? demo.session.lock(vault: demo.vault) }
        _ = Self.install(FakeExchange())
        let model = try Self.open(demo)
        defer { PasskeyExchanges.close() }
        let rows = (0..<60).map { Self.frameRow("site-\($0).example", "alex") }
        let held = (0..<60).map { "held-\($0).example" }
        let export = ExportReview(ready: rows, deviceBound: [], notExportable: [], notSelected: rows)
        let incoming = ImportReview(new: 60, duplicates: 0, others: 0, unsupported: 0, held: held)
        let steps: [(ExchangeStep, String)] = [
            (.review(export), "Verify and Choose Provider…"), (.importReview(incoming), "Verify and Import"),
        ]
        for (step, primary) in steps {
            model.step = step
            let size = Self.sheetSize(model)
            // The menu bar and the panel's title bar fit beside it on a screen 900 points high.
            #expect(size.width == 600 && size.height <= 820, "\(primary): \(size)")
            let strings = await Self.sheetWords(model)
            let shown = { (word: String) in strings.contains { $0.contains(word) } }
            #expect(shown("Cancel") && shown(primary), "\(primary): \(strings)")
        }
    }

    @Test("R4-9 (b) INT-04.E24.21: key checks and commit run off the main thread; Cancel and a lock work meanwhile")
    @available(macOS 26.0, *)
    func r49SlowStageOffTheMainThread() async throws {
        let demo = try Self.demo("e24s5-r49")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x73)]
        _ = Self.install(fake)
        let stage = SlowStage()
        PasskeyExchanges.slowStage = { stage.run() }
        defer { PasskeyExchanges.slowStage = nil }
        let before = try demo.bytes()
        // Rust's key checks and the review wait in the stage while the sheet answers: Cancel ends it.
        let cancelled = try Self.open(demo)
        cancelled.waitForImport()
        let answer = Task { await cancelled.receive(token: UUID()) }
        try await Self.until { stage.started.withLock { $0 } == 1 }
        #expect(stage.finished.withLock { $0 } == 0 && cancelled.step == .progress, "off the main thread")
        PasskeyExchanges.close()
        #expect(PasskeyExchanges.shown == nil, "Cancel works meanwhile")
        stage.open.withLock { $0 = true }
        await answer.value
        #expect(cancelled.step == .progress, "the closed sheet stays as it was")
        // The commit waits in the stage: a lock meanwhile ends the sheet, and nothing is stored.
        let model = try Self.open(demo)
        model.waitForImport()
        await model.receive(token: UUID())
        #expect(model.step == .importReview(ImportReview(new: 1, duplicates: 0, others: 0, unsupported: 0, held: [])))
        model.askVerification()
        model.password = Self.pass
        stage.open.withLock { $0 = false }
        let saving = Task { await model.confirm() }
        try await Self.until { stage.started.withLock { $0 } == 3 }
        #expect(model.working && stage.finished.withLock { $0 } == 2, "the commit waits off the main thread")
        try demo.session.lock(vault: demo.vault)
        #expect(PasskeyExchanges.shown == nil, "a lock works meanwhile")
        stage.open.withLock { $0 = true }
        await saving.value
        #expect(!model.working && model.step == .verify(importing: true), "\(model.step)")
        #expect(try demo.bytes() == before, "nothing stored")
    }

    @Test("R4-10 INT-04.E24.21: a lock during the OS call: the sheet goes, its Task cancelled, the buffers overwritten")
    @available(macOS 26.0, *)
    func r410LockDuringTheCall() async throws {
        let demo = try Self.demo("e24s5-r410")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x74)]
        let recorder = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        let model = try Self.open(demo, [entry])
        model.reviewExport()
        model.askVerification()
        model.password = Self.pass
        fake.holdExport = true
        recorder.reset()
        let running = Task { await model.confirm() }
        try await Self.until { fake.exportGate != nil }
        let transfer = try #require(model.transfer)
        #expect(!transfer.isCancelled && fake.seen.count == 3 && recorder.count == 0, "the OS call holds the buffers")
        try demo.session.lock(vault: demo.vault)
        #expect(PasskeyExchanges.shown == nil && transfer.isCancelled && model.transfer == nil, "gone, cancelled")
        // The SDK has no cancel call: the buffers are overwritten when the call returns.
        #expect(recorder.count == 0)
        fake.resumeExport()
        await running.value
        #expect(recorder.count == 3 && Set(fake.seen).isSubset(of: recorder.zeroed) && recorder.allZero)
    }
}
