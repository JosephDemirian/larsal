import AuthenticationServices
import LarsalCore
import Testing

/// R2-2 (APP-02.15 step 5, INT-04.E24.21): a lock or a close of the exchange's vault, or Lock Everything, ends the
/// sheet on screen at once, at review, at verify and at progress, for an export and for an import, and Confirm is
/// out of reach after it; R3-7: a lock of the window's vault closes the exchange sheet before step 7 asks (the
/// Import Passkey dialog's tests are in its own suite, PasskeyImportLockTests.swift). The suite is in
/// PasskeyExchangeTests.swift.
extension PasskeyExchangeTests {
    /// The vault menu's Lock and Close of one vault, and Lock Everything, as Rust runs them.
    enum VaultEnd: CaseIterable {
        case lock, close, lockAll
    }

    /// Whether the presenter shows a sheet.
    final class Panel {
        private(set) var onScreen = false

        func show(_ model: PasskeyExchange?) { onScreen = model != nil }
    }

    static func happen(_ end: VaultEnd, _ demo: Demo) throws {
        switch end {
        case .lock: try demo.session.lock(vault: demo.vault)
        case .close: try demo.session.close(vault: demo.vault)
        case .lockAll: demo.session.lockAll()
        }
    }

    /// The vault unlocked again after `happen`; a closed file opens again under a new id.
    static func again(_ demo: Demo, after end: VaultEnd) throws -> Demo {
        let vault = end == .close ? try demo.session.open(path: demo.path) : demo.vault
        #expect(try demo.session.unlock(vault: vault, password: pass, keyFile: nil) == .unlocked)
        try demo.session.confirmFormatNotice(vault: vault)
        return Demo(session: demo.session, vault: vault, path: demo.path)
    }

    @Test("R2-2 APP-02.15 step 5: a lock or a close of the vault, or Lock Everything, ends an export's sheet at once")
    @available(macOS 26.0, *)
    func r22ExportEnds() async throws {
        var demo = try Self.demo("e24s5-ends-export")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x66)]
        _ = Self.install(fake)
        let entry = try await Self.imported(demo, fake)
        let panel = Panel()
        PasskeyExchanges.present = { panel.show($0) }
        for end in VaultEnd.allCases {
            for stage in ["review", "verify", "progress"] {
                let model = try Self.open(demo, [entry])
                model.reviewExport()
                if stage != "review" { model.askVerification() }
                var running: Task<Void, Never>?
                if stage == "progress" {
                    fake.hold = true
                    model.password = Self.pass
                    running = Task { await model.confirm() }
                    try await Self.until { fake.gate != nil }
                }
                let before = model.step
                #expect(panel.onScreen && before != .start, "\(end) at \(stage): \(before)")
                try Self.happen(end, demo)
                #expect(PasskeyExchanges.shown == nil && !panel.onScreen, "\(end) at \(stage): gone at once")
                fake.hold = false
                fake.resume()
                await running?.value
                // Confirm is out of reach: the step stays, nothing reaches the chooser or the other app.
                let asked = fake.requested
                model.askVerification()
                model.password = Self.pass
                await model.confirm()
                #expect(model.step == before && model.password.isEmpty, "\(end) at \(stage): \(model.step)")
                #expect(fake.requested == asked && fake.exported.isEmpty, "\(end) at \(stage): nothing handed over")
                demo = try Self.again(demo, after: end)
            }
        }
    }

    @Test("R2-2 APP-02.15 step 5: a lock or a close of the vault, or Lock Everything, ends an import's sheet at once")
    @available(macOS 26.0, *)
    func r22ImportEnds() async throws {
        var demo = try Self.demo("e24s5-ends-import")
        defer { try? demo.session.lock(vault: demo.vault) }
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x67)]
        _ = Self.install(fake)
        let panel = Panel()
        PasskeyExchanges.present = { panel.show($0) }
        let file = try demo.bytes()
        for end in VaultEnd.allCases {
            for stage in ["progress", "review", "verify"] {
                let model = try Self.open(demo)
                model.waitForImport()
                if stage != "progress" { await model.receive(token: UUID()) }
                if stage == "verify" { model.askVerification() }
                let before = model.step
                #expect(panel.onScreen && before != .start, "\(end) at \(stage): \(before)")
                try Self.happen(end, demo)
                #expect(PasskeyExchanges.shown == nil && !panel.onScreen, "\(end) at \(stage): gone at once")
                #expect(!PasskeyExchanges.receive(type: ASCredentialExchangeActivity, token: UUID()), "none waits")
                model.askVerification()
                model.password = Self.pass
                await model.confirm()
                #expect(model.step == before && model.password.isEmpty, "\(end) at \(stage): \(model.step)")
                #expect(try demo.bytes() == file, "\(end) at \(stage): nothing saved")
                demo = try Self.again(demo, after: end)
            }
        }
    }

    /// R3-7 (APP-02.15 step 5): `open` shows a sheet over the vault of window `folder`, which holds an unsaved edit;
    /// the window's Lock closes it (`shown` false) before step 7 asks, Cancel leaves the vault unlocked and the sheet
    /// closed, and Discard locks. Each sheet's own suite calls it, as the sheet's state is shared by its suite only.
    static func r37LockAsks(
        _ folder: String, shown: () -> Bool, open: @MainActor (MainWindowModel, UInt64) async throws -> Void
    ) async throws {
        let model = try ParityDemo.window(folder)
        let main = try #require(model.main)
        main.autosave = false
        main.disk.watch = nil
        let screen = Screen(model)
        await screen.settle()
        let id = main.vault.id
        let unlocked = { model.session.vaults().first { $0.id == id }?.locked == false }
        // Unsaved edits in the entry editor: step 7 asks.
        let rows = try main.session.list(vault: id, view: .all).rows
        main.edit(try #require(rows.first { $0.title == "Wise" }?.id))
        try #require(main.editor).set(.title, "Wise (demo edit)")
        try await open(model, id)
        #expect(shown(), "shown")
        model.lock(id)
        #expect(main.dialog == .lockDiscardEdit && unlocked(), "step 7 asks")
        #expect(!shown(), "the sheet is gone first")
        await screen.settle()
        try await screen.press("Cancel")
        #expect(main.dialog == nil && unlocked() && !shown(), "Cancel keeps the vault unlocked and the sheet closed")
        model.lock(id)
        await screen.settle()
        try await screen.press("Discard")
        #expect(!unlocked(), "Discard: the vault locks")
    }

    @Test("R3-7 APP-02.15 step 5: a lock closes the exchange sheet before step 7 asks")
    @available(macOS 26.0, *)
    func r37SheetClosesBeforeTheQuestion() async throws {
        let fake = FakeExchange()
        fake.incoming = [DemoPasskey("site-a.test", 0x6A)]
        _ = Self.install(fake)
        let panel = Panel()
        PasskeyExchanges.present = { panel.show($0) }
        let shown = { PasskeyExchanges.shown != nil || panel.onScreen }
        try await Self.r37LockAsks("e24s5-r37", shown: shown) { model, id in
            PasskeyExchanges.start(session: model.session, vault: id, name: "Personal", selected: [])
            let exchange = try #require(PasskeyExchanges.shown)
            exchange.waitForImport()
            await exchange.receive(token: UUID())
            let review = ImportReview(new: 1, duplicates: 0, others: 0, unsupported: 0, held: [])
            #expect(exchange.step == .importReview(review))
        }
    }

    @Test("R3-7 APP-02.15 step 5: another session's lock of a vault with the same id leaves the exchange sheet open")
    @available(macOS 26.0, *)
    func r37OtherSessionLeavesTheSheet() async throws {
        let demo = try Self.demo("e24s5-r37-own")
        defer { try? demo.session.lock(vault: demo.vault) }
        _ = Self.install(FakeExchange())
        let sheet = try Self.open(demo)
        // Another window's session: it numbers its vaults from 1 too.
        PasskeyExchanges.closeSheets(of: demo.vault, in: try ParityDemo.session())
        #expect(PasskeyExchanges.shown === sheet, "another session's vault \(demo.vault) leaves it open")
        PasskeyExchanges.closeSheets(of: demo.vault, in: demo.session)
        #expect(PasskeyExchanges.shown == nil, "its own session's vault closes it")
    }
}
