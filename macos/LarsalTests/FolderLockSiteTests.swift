import AppKit
import LarsalCore
import Testing

/// The window, its shown vault and the folder that vault's entry unlocked.
@MainActor
struct FolderLockSite {
    let window: MainWindowModel
    let main: VaultModel
    let folder: FolderSession
}

extension FolderSuites {
    /// FIL-05.14 (C1R2-07): each of the window's seven ways out of a vault or the session
    /// locks the folders first, at its own call. One test per call: each stops at the
    /// question that comes after it (editor edits ask), where the folder must already be
    /// locked, and no other call runs before that question.
    @MainActor
    @Suite(.serialized)
    struct FolderLockSiteTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05-T14 C1R2-07: a switch locks the shown vault's folders before its leave question")
        func switchTo() async throws {
            let site = try await setUp("switchTo")
            let other = try #require(site.window.vaults.first { $0.id != site.main.vault.id }).id
            site.window.switchTo(other)
            #expect(site.main.dialog == .leaveEditor && site.folder.locked())
            finish(site)
        }

        @Test("FIL-05-T14 C1R2-07: a lock locks the vault's folders before its discard question")
        func lock() async throws {
            let site = try await setUp("lock")
            site.window.lock(site.main.vault.id)
            #expect(site.main.dialog == .lockDiscardEdit && site.folder.locked())
            finish(site)
        }

        @Test("FIL-05-T14 C1R2-07: the lock after a save locks the vault's folders before its discard question")
        func lockNow() async throws {
            let site = try await setUp("lockNow")
            site.window.lockNow(site.main.vault.id)
            #expect(site.main.dialog == .lockDiscardEdit && site.folder.locked())
            finish(site)
        }

        @Test("FIL-05-T14 C1R2-07: Lock Everything locks every folder before its discard question")
        func lockAll() async throws {
            let site = try await setUp("lockAll")
            site.window.lockAll(asks: true)
            #expect(site.main.dialog == .lockDiscardEdit && site.folder.locked())
            finish(site)
        }

        @Test("FIL-05-T14 C1R2-07: a close locks the vault's folders before its leave question")
        func close() async throws {
            let site = try await setUp("close")
            site.window.close(site.main.vault.id)
            #expect(site.main.dialog == .leaveEditor && site.folder.locked())
            finish(site)
        }

        @Test("FIL-05-T14 C1R2-07: the close after a save locks the vault's folders before its leave question")
        func closeNow() async throws {
            let site = try await setUp("closeNow")
            site.window.closeNow(site.main.vault.id)
            #expect(site.main.dialog == .leaveEditor && site.folder.locked())
            finish(site)
        }

        @Test("FIL-05-T14 C1R2-07: the user's quit locks every folder before its discard question")
        func quitReply() async throws {
            let site = try await setUp("quitReply")
            var replies: [Bool] = []
            // Never answered: Discard would end the test run (LockLeaveTests).
            #expect(site.window.quitReply(asks: true) { replies.append($0) } == .terminateCancel)
            #expect(site.main.dialog == .lockDiscardEdit && site.folder.locked() && replies.isEmpty)
            finish(site)
        }

        /// Personal shown and unlocked, the editor on Wise with a change, and a folder whose
        /// password Personal's "Google" entry keeps, unlocked by that entry.
        private func setUp(_ site: String) async throws -> FolderLockSite {
            let window = try ParityDemo.window("folders-site-" + site)
            let main = try #require(window.main)
            let id = main.vault.id
            let entry = try #require(main.rows.first { $0.title == "Google" }?.id)
            // The test learns the demo value as Show would; the flows never do.
            let kept = try window.session.showField(vault: id, entry: entry, field: "Password")
            let top = try FolderDemo.place("site-" + site)
            try await FolderDemo.locked(try await FolderDemo.created(window.session, in: top, password: kept))
            let flow = FolderFlow(session: window.session)
            flow.choice = { FolderEntryChoice(vault: id, entry: entry, place: "Personal ▸ Google") }
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            #expect(flow.chooseFolder())
            flow.chooseEntry()
            flow.unlockWithEntry()
            try await FolderDemo.settled(flow)
            let folder = try #require(flow.folder)
            let rows = try main.session.list(vault: id, view: .all).rows
            main.edit(try #require(rows.first { $0.title == "Wise" }?.id))
            try #require(main.editor).set(.title, "Wise (demo edit)")
            #expect(!folder.locked() && main.editor?.view.changed.isEmpty == false)
            return FolderLockSite(window: window, main: main, folder: folder)
        }

        /// The question goes unanswered (Cancel); every vault then locks without asking.
        private func finish(_ site: FolderLockSite) {
            site.main.afterLeave = nil
            site.main.dialog = nil
            site.window.lockAll()
        }
    }
}
