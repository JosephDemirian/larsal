import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E7-S4's bridge dialogs: the unlock panel (INT-02.11, S-BRW-10) through a
/// presenter the test replaces, so it never shows (AGENTS.md rule 10); the
/// update question (MI02-07), the group question (MI02-08) and the vault
/// picker (MI02-09) over the window; and the four proposed frames of
/// design/option-a/proposals.html (section e7-s4) drawn offscreen, light
/// and dark, each PNG named by its frame id (not compared by a tool, as the
/// lead ruled). Demo vaults only.
@MainActor
@Suite(.serialized)
struct BrowserRequestTests {
    init() { ParityDemo.setUp() }

    /// The panel's presenter, as the tests see it.
    final class Seen {
        var ids: [UInt64?] = []
    }

    static func unlock(id: UInt64, vault: UInt64) -> BrowserQuestion {
        BrowserQuestion(
            id: id, vault: vault, kind: "unlock", title: "", text: "Firefox asks to use this vault.", name: "",
            words: "", rows: [], remember: nil, line: nil, hidden: false, vaults: [])
    }
    /// Rust's MI02-07 (vaults.rs `update`).
    static let update = BrowserQuestion(
        id: 11, vault: 1, kind: "update", title: "",
        text: "Update the sign-in “GitHub” for github.com with what Firefox sent?", name: "", words: "", rows: [],
        remember: nil, line: nil, hidden: false, vaults: [])
    /// Rust's MI02-08 (vaults.rs `groups_create`).
    static let group = BrowserQuestion(
        id: 12, vault: 1, kind: "group", title: "",
        text: "Firefox wants to make the group “Shopping/Stores” in “Personal”.", name: "", words: "", rows: [],
        remember: nil, line: nil, hidden: false, vaults: [])
    /// Rust's MI02-09 with the usable vaults, the shown one (here the first)
    /// chosen.
    static let pick = BrowserQuestion(
        id: 13, vault: 1, kind: "pick", title: "Save the sign-in in which vault?", text: "", name: "", words: "",
        rows: [], remember: nil, line: nil, hidden: false,
        vaults: [
            BrowserVaultRow(id: 1, name: "Personal"),
            BrowserVaultRow(id: 2, name: "Work"),
            BrowserVaultRow(id: 3, name: "Family"),
        ])

    private func shot(_ root: some View, _ name: String) async throws -> CGSize {
        try await Shots.write(root.fixedSize().font(.sans(14)).foregroundStyle(Tok.text), size: nil, frame: name)
    }

    /// The accessibility tree Shots.write saved with the light shot.
    private func tree(_ frame: String) throws -> String {
        let file = ParityDemo.shotsDirectory.appending(path: "light/\(frame).ax.json")
        // JSON writes "/" as "\/" (a group path holds "/").
        return try String(contentsOf: file, encoding: .utf8).replacingOccurrences(of: #"\/"#, with: "/")
    }

    /// The presenter the tests use; the app's is put back after.
    private func presenter() -> Seen {
        let seen = Seen()
        BrowserUnlocks.present = { seen.ids.append($0?.id) }
        return seen
    }

    private func restore() {
        BrowserUnlocks.close()
        BrowserUnlocks.present = { BrowserUnlockPanel.present($0) }
    }

    @Test("E7-S4 e7-s4-update-question, e7-s4-group-question, e7-s4-vault-picker: offscreen, light and dark, 460 wide")
    func questionFrames() async throws {
        let window = MainWindowModel(session: Session())
        let update = try await shot(BrowserQuestionDialog(window: window, ask: Self.update), "e7-s4-update-question")
        let group = try await shot(BrowserQuestionDialog(window: window, ask: Self.group), "e7-s4-group-question")
        let pick = try await shot(BrowserPickDialog(window: window, ask: Self.pick), "e7-s4-vault-picker")
        #expect(update.width == 460 && group.width == 460 && pick.width == 460)
        for word in [Self.update.text, "Not Now", "Update"] {
            #expect(try tree("e7-s4-update-question").contains(word), "\(word)")
        }
        for word in [Self.group.text, "Cancel", "Create"] {
            #expect(try tree("e7-s4-group-question").contains(word), "\(word)")
        }
        for word in [Self.pick.title, "Personal", "Work", "Family", "Cancel", "Save Here"] {
            #expect(try tree("e7-s4-vault-picker").contains(word), "\(word)")
        }
    }

    @Test("INT-02.11, F-06 e7-s4-unlock-panel: W-17 panel in APP-06 words as its frame, MI02-04, no switcher, 446 wide")
    func unlockFrame() async throws {
        let session = try ParityDemo.session()
        let id = try session.open(path: try ParityDemo.path(0, folder: "e7s4-unlock-frame"))
        defer { try? session.close(vault: id) }
        let window = MainWindowModel(session: session)
        _ = presenter()
        defer { restore() }
        BrowserUnlocks.show(Self.unlock(id: 41, vault: id), window: window)
        let panel = try #require(BrowserUnlocks.shown)
        let size = try await shot(BrowserUnlockPanel.view(panel), "e7-s4-unlock-panel")
        #expect(size.width == 446)
        let text = try tree("e7-s4-unlock-panel")
        // F-06: the frame (proposals.html, section e7-s4, over W-17's card)
        // and the panel show the same words, APP-06's: UL-TITLE, UL-PW,
        // UL-KEY.
        let board = try String(
            contentsOf: ParityDemo.root.appending(path: "design/option-a/proposals.html"), encoding: .utf8)
        let start = try #require(board.range(of: "// ---------- E7-S4 Browser requests (proposed) ----------"))
        let end = try #require(board.range(of: "// ---------- end E7-S4 proposal additions ----------"))
        let frame = String(board[start.upperBound..<end.lowerBound])
        let words = [
            "Firefox asks to use this vault.", "Unlock Personal", "Password", "Show password", "Key file",
            "No key file", "Browse…", "Security key", "Not used", "Use a security key", "Cancel", "Unlock",
            "Use Touch ID",
        ]
        for word in words {
            #expect(text.contains(word), "the panel lacks \(word)")
            #expect(board.contains(word), "the frame lacks \(word)")
        }
        // The frame's own changes of W-17's card, and none of its old words
        // in the panel.
        for change in [
            "'<h1>Unlock Personal</h1>'", "'placeholder=\"Password\"'", "<small>No key file</small>",
            "Browse…</button>", "'<button class=\"btn xl\">Cancel</button>'",
        ] {
            #expect(frame.contains(change), "\(change)")
        }
        for old in ["is locked", "Vault password", "Choose…", "\"None\"", "Switch vault", "Other vaults"] {
            #expect(!text.contains(old), "\(old)")
        }
    }

    @Test("INT-02.11, APP-06.27: one panel per question; Cancel, a lock of everything or the question ending closes it")
    func unlockPanelCloses() throws {
        let session = try ParityDemo.session()
        let id = try session.open(path: try ParityDemo.path(0, folder: "e7s4-unlock-close"))
        defer { try? session.close(vault: id) }
        let window = MainWindowModel(session: session)
        let seen = presenter()
        defer { restore() }
        let ask = Self.unlock(id: 21, vault: id)
        BrowserUnlocks.show(ask, window: window)
        BrowserUnlocks.show(ask, window: window)
        #expect(seen.ids == [21], "the same question shows once")
        let panel = try #require(BrowserUnlocks.shown)
        #expect(panel.purpose == "Firefox asks to use this vault." && panel.form.vault.id == id)
        // Cancel answers and closes it; what was typed goes.
        panel.form.password = "typed"
        panel.cancel()
        #expect(BrowserUnlocks.shown == nil && seen.ids == [21, nil] && panel.form.password.isEmpty)
        // Every lock-everything event closes it as a cancel (APP-06.27): the
        // event alone, as the main window's lockAll posts it before its
        // refresh (a refresh would also close a question Rust no longer has).
        BrowserUnlocks.show(Self.unlock(id: 22, vault: id), window: window)
        NotificationCenter.default.post(name: .appLockedEverything, object: session)
        #expect(BrowserUnlocks.shown == nil && seen.ids == [21, nil, 22, nil])
        // Rust's question ended (answered, its session gone): a refresh
        // closes it.
        BrowserUnlocks.show(Self.unlock(id: 23, vault: id), window: window)
        window.refreshBrowser()
        #expect(BrowserUnlocks.shown == nil && seen.ids == [21, nil, 22, nil, 23, nil])
        // A vault that is not open: no panel; Rust gets the cancel.
        BrowserUnlocks.show(Self.unlock(id: 24, vault: 9_999), window: window)
        #expect(BrowserUnlocks.shown == nil && seen.ids.count == 6)
    }

    @Test("INT-02.11: the panel's form unlocks the shown vault, then the panel closes")
    func unlockPanelUnlocks() async throws {
        let session = try ParityDemo.session()
        let id = try session.open(path: try ParityDemo.path(0, folder: "e7s4-unlock-open"))
        defer { try? session.close(vault: id) }
        let window = MainWindowModel(session: session)
        let seen = presenter()
        defer { restore() }
        BrowserUnlocks.show(Self.unlock(id: 31, vault: id), window: window)
        let panel = try #require(BrowserUnlocks.shown)
        panel.form.password = ParityDemo.vaults[0].2
        panel.form.unlock()
        for _ in 0..<1200 where BrowserUnlocks.shown != nil { try await Task.sleep(for: .milliseconds(25)) }
        #expect(BrowserUnlocks.shown == nil && seen.ids == [31, nil])
        #expect(session.vaults().first { $0.id == id }?.locked == false)
    }

    @Test("F-02 INT-02.25, INT-02.26, INT-02.27: each question shows over the window; each button sends its answer")
    func questionAnswers() async throws {
        let session = AnswerSession()
        let window = MainWindowModel(session: session)
        let screen = Screen(window)
        // The picker over the shown vault Work, the second row.
        var pick = Self.pick
        pick.vault = 2
        let cases = [
            (Self.update, Self.update.text, [("Not Now", "question 11 false"), ("Update", "question 11 true")]),
            (Self.group, Self.group.text, [("Cancel", "question 12 false"), ("Create", "question 12 true")]),
            (pick, Self.pick.title, [("Cancel", "pick 13 nil"), ("Save Here", "pick 13 2")]),
        ]
        for (ask, heading, buttons) in cases {
            for (button, sent) in buttons {
                window.browserAsk = ask
                await screen.settle()
                #expect(screen.node(heading) != nil, "\(heading)")
                try await screen.press(button)
                #expect(window.browserAsk == nil, "\(button) closes it")
                #expect(session.answers.last == sent, "\(button) sent \(session.answers.last ?? "nothing")")
            }
        }
        #expect(session.answers.count == 6)
        // The unlock question never shows over the window.
        window.browserAsk = nil
        window.refreshBrowser()
        #expect(window.browserAsk == nil)
    }

    @Test("INT-02.25, INT-02.18: MI02-07 with a title Rust hides draws the mask and reads “hidden”")
    func hiddenTitle() async throws {
        var ask = Self.update
        ask.text = "Update the sign-in “●●●●●●” for github.com with what Firefox sent?"
        ask.hidden = true
        let window = MainWindowModel(session: Session())
        let screen = Screen(window)
        window.browserAsk = ask
        await screen.settle()
        #expect(screen.node("Update the sign-in “hidden” for github.com with what Firefox sent?") != nil)
        try await screen.press("Not Now")
        #expect(window.browserAsk == nil)
    }
}

/// F-02: a session that records the bridge dialogs' answers instead of
/// sending them to Rust (the generated class and its methods are open).
nonisolated final class AnswerSession: Session, @unchecked Sendable {
    private let lock = NSLock()
    private var sent: [String] = []

    var answers: [String] { lock.withLock { sent } }

    override func answerBrowserQuestion(id: UInt64, yes: Bool) {
        lock.withLock { sent.append("question \(id) \(yes)") }
    }

    override func answerBrowserPick(id: UInt64, vault: UInt64?) {
        lock.withLock { sent.append("pick \(id) \(vault.map { String($0) } ?? "nil")") }
    }
}

/// F-01 (INT-01.35, APP-02.16): the browser bridge's lock of the shown vault
/// is an automatic trigger: it saves first by the settings, else keeps a
/// recovery copy, then locks.
extension ParitySavingTests {
    @Test("F-01 INT-01.35, APP-02.16: the bridge's lock saves with save.on_lock on, else keeps a recovery copy")
    func bridgeLockSavesFirst() async throws {
        for onLock in [true, false] {
            let folder = onLock ? "e7s4-lock-saves" : "e7s4-lock-copy"
            // Personal shown, Work unlocked too: the lock is the shown vault's only.
            let model = try ParityDemo.window(folder, unlocked: [0, 1])
            let main = try #require(model.main)
            let path = file(folder)
            let settings = (path as NSString).deletingLastPathComponent + "/settings"
            try? FileManager.default.removeItem(atPath: settings)
            defer { try? FileManager.default.removeItem(atPath: settings) }
            model.session.settings().useFolder(folder: settings)
            try setSaving(model.session, autosave: false, onLock: onLock)
            try add(main.session, main.vault.id, "Demo Shop")
            main.afterChange(select: nil)
            // FIL-02.14: as every lock request, it revokes the file operation.
            let (_, source) = try FileDemo.folder(folder + "-file")
            let restore = FileDemo.panels([source])
            defer { restore() }
            model.openFiles(encrypt: true)
            let flow = try #require(model.files)
            model.lockAutomatically(main.vault.id)
            #expect(flow.revoked && model.files == nil, "the file operation is revoked")
            #expect(model.vaults.first { $0.id == main.vault.id }?.locked == true, "\(onLock)")
            #expect(model.vaults.filter { !$0.locked }.count == 1, "Work stays unlocked")
            #expect(try onDisk(path).contains("Demo Shop") == onLock, "saved: \(onLock)")
            let copies = (try? FileManager.default.contentsOfDirectory(atPath: settings + "/recovery")) ?? []
            #expect(copies.count == (onLock ? 0 : 1), "recovery copies \(copies) with save.on_lock \(onLock)")
            model.lockAll()
        }
    }
}
