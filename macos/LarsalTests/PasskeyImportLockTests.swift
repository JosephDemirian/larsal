import Foundation
import LarsalCore
import Testing

/// R2-2 for the base's Import Passkey dialog (APP-02.15 step 5): a lock or a close of the vault it shows, or Lock
/// Everything, ends it at once through the exchange sheet's watch, and the vault list's choice moves the watch. R3-7:
/// a window's Lock closes it before step 7 asks, and only a lock in the dialog's own session does. These tests are in
/// the dialog's suite, the one suite whose tests show it (each suite runs side by side with the others).
extension PasskeyImportTests {
    @Test("R2-2 APP-02.15 step 5: a lock or a close of its vault, or Lock Everything, ends the Import Passkey dialog")
    func r22ImportPasskeyEnds() throws {
        var demo = try PasskeyExchangeTests.demo("e7s5-import-ends")
        defer { try? demo.session.lock(vault: demo.vault) }
        let folder = URL(filePath: demo.path).deletingLastPathComponent()
        let file = folder.appending(path: "p1.passkey")
        try Data(Self.file.utf8).write(to: file)
        let seen = Seen()
        PasskeyImports.choose = { file.path(percentEncoded: false) }
        PasskeyImports.alert = { seen.alerts.append($0) }
        PasskeyImports.present = { seen.shown.append($0 != nil) }
        defer {
            PasskeyImports.close()
            PasskeyImports.choose = { PasskeyImportPanel.chooseFile() }
            PasskeyImports.alert = { PasskeyImportPanel.alert($0) }
            PasskeyImports.present = { PasskeyImportPanel.present($0) }
            try? FileManager.default.removeItem(at: file)
        }
        for end in PasskeyExchangeTests.VaultEnd.allCases {
            PasskeyImports.start(session: demo.session, vault: demo.vault)
            #expect(PasskeyImports.shown != nil && seen.shown.last == true, "\(end): shown")
            try PasskeyExchangeTests.happen(end, demo)
            #expect(PasskeyImports.shown == nil && seen.shown.last == false, "\(end): gone at once")
            demo = try PasskeyExchangeTests.again(demo, after: end)
        }
        // The vault list's choice: the dialog ends with the vault it shows now, not the one it started on.
        let copy = folder.appending(path: "second.larsalvault")
        try? FileManager.default.removeItem(at: copy)
        try FileManager.default.copyItem(at: URL(filePath: demo.path), to: copy)
        let second = try demo.session.open(path: copy.path(percentEncoded: false))
        #expect(try demo.session.unlock(vault: second, password: PasskeyExchangeTests.pass, keyFile: nil) == .unlocked)
        PasskeyImports.start(session: demo.session, vault: demo.vault)
        let model = try #require(PasskeyImports.shown)
        model.choose(vault: second)
        try demo.session.lock(vault: demo.vault)
        #expect(PasskeyImports.shown === model, "another vault's lock leaves it")
        try demo.session.lock(vault: second)
        #expect(PasskeyImports.shown == nil && seen.shown.last == false, "its vault's lock ends it")
        #expect(seen.alerts.isEmpty)
    }

    /// R3-7: the dialog's seams for a demo file (K1), with no panel; the closure puts them back.
    static func r37Seams() throws -> () -> Void {
        let place = ParityDemo.temporaryDirectory.appending(path: "spec-int04/e24s5-r37")
        try FileManager.default.createDirectory(at: place, withIntermediateDirectories: true)
        let file = place.appending(path: "p1.passkey")
        try Data(Self.file.utf8).write(to: file)
        PasskeyImports.choose = { file.path(percentEncoded: false) }
        PasskeyImports.alert = { _ in }
        PasskeyImports.present = { _ in }
        return {
            PasskeyImports.close()
            PasskeyImports.choose = { PasskeyImportPanel.chooseFile() }
            PasskeyImports.alert = { PasskeyImportPanel.alert($0) }
            PasskeyImports.present = { PasskeyImportPanel.present($0) }
            try? FileManager.default.removeItem(at: place)
        }
    }

    @Test("R3-7 APP-02.15 step 5: a lock closes the Import Passkey dialog before step 7 asks")
    func r37DialogClosesBeforeTheQuestion() async throws {
        let restore = try Self.r37Seams()
        defer { restore() }
        let shown = { PasskeyImports.shown != nil }
        try await PasskeyExchangeTests.r37LockAsks("e24s5-r37-dialog", shown: shown) { model, id in
            PasskeyImports.start(session: model.session, vault: id)
        }
    }

    @Test("R3-7 APP-02.15 step 5: another session's lock of a vault with the same id leaves the Import Passkey dialog")
    func r37OtherSessionLeavesTheDialog() async throws {
        let demo = try PasskeyExchangeTests.demo("e24s5-r37-dialog-own")
        defer { try? demo.session.lock(vault: demo.vault) }
        let restore = try Self.r37Seams()
        defer { restore() }
        PasskeyImports.start(session: demo.session, vault: demo.vault)
        let dialog = try #require(PasskeyImports.shown)
        // Another window's session: it numbers its vaults from 1 too.
        PasskeyExchanges.closeSheets(of: demo.vault, in: try ParityDemo.session())
        #expect(PasskeyImports.shown === dialog, "another session's vault \(demo.vault) leaves it open")
        PasskeyExchanges.closeSheets(of: demo.vault, in: demo.session)
        #expect(PasskeyImports.shown == nil, "its own session's vault closes it")
    }

    @Test("R4-1 (c) MOD-08.28: a file's account name the save guard refuses: the import names the entry it saved")
    func r41FileAccountHeld() throws {
        let demo = try PasskeyExchangeTests.demo("e24s5-r41-file")
        defer { try? demo.session.lock(vault: demo.vault) }
        let place = ParityDemo.temporaryDirectory.appending(path: "spec-int04/e24s5-r41")
        try FileManager.default.createDirectory(at: place, withIntermediateDirectories: true)
        let file = place.appending(path: "held.passkey")
        let held = Self.file.replacingOccurrences(of: #""username":"alice""#, with: #""username":"{PASSWORD}""#)
        try Data(held.utf8).write(to: file)
        let seen = Seen()
        PasskeyImports.choose = { file.path(percentEncoded: false) }
        PasskeyImports.alert = { seen.alerts.append($0) }
        PasskeyImports.present = { seen.shown.append($0 != nil) }
        defer {
            PasskeyImports.close()
            PasskeyImports.choose = { PasskeyImportPanel.chooseFile() }
            PasskeyImports.alert = { PasskeyImportPanel.alert($0) }
            PasskeyImports.present = { PasskeyImportPanel.present($0) }
            try? FileManager.default.removeItem(at: place)
        }
        PasskeyImports.start(session: demo.session, vault: demo.vault)
        let model = try #require(PasskeyImports.shown)
        #expect(held != Self.file && model.account.hasSuffix("{PASSWORD}"), "the file's name, shown as text")
        model.importNow()
        #expect(PasskeyImports.shown == nil && model.problem == nil && seen.shown == [true, false])
        // Rust's words: the entry's user name stays empty, the passkey keeps the name (MOD-08.28).
        let named = "left the user name of “example.com (Passkey)” empty"
        #expect(seen.alerts.count == 1 && seen.alerts.first?.contains(named) == true, "\(seen.alerts)")
    }
}
