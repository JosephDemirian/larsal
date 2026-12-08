import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E7-S5's Larsal prompts for passkeys: the verify panel (APP-06.31), the exclude notice (MI04-02), the
/// overwrite question (MI04-01), and a passkey request's vault picker and group question (R3-5), each in the
/// passkey panel through a presenter and a fake window service the tests replace, so none shows and none takes
/// focus (AGENTS.md rule 10; INT-04 T48, R2-2, R3-2); the `.passkey`
/// import (INT-04.47, INT-04.48) with a file chooser the tests replace, its files under the run's instance
/// folder (LD-346), in spec-int04/. The proposed frames of design/option-a/proposals.html (section e7-s5) are
/// drawn offscreen, light and dark, each PNG named by its frame id (not compared by a tool, LD-479). Demo
/// vaults only.
@MainActor
@Suite(.serialized)
struct PasskeyPromptTests {
    init() { ParityDemo.setUp() }

    /// What the presenter and the window service saw, in order.
    final class Seen {
        var events: [String] = []
    }

    static let signIn = "Firefox wants to sign in to example.com with a passkey from “Personal”."
    static let wrong = "Wrong password, key file or security key. Check them and try again."

    static func verify(id: UInt64, vault: UInt64, line: String? = nil, busy: Bool = false) -> BrowserQuestion {
        BrowserQuestion(
            id: id, vault: vault, kind: "verify", title: "", text: signIn, name: "", words: "", rows: [],
            remember: nil, line: line, hidden: false, vaults: [], busy: busy)
    }

    static func question(id: UInt64, vault: UInt64 = 1, kind: String, text: String) -> BrowserQuestion {
        BrowserQuestion(
            id: id, vault: vault, kind: kind, title: "", text: text, name: "", words: "", rows: [], remember: nil,
            line: nil, hidden: false, vaults: [])
    }

    func shot(_ root: some View, _ name: String) async throws -> CGSize {
        try await Shots.write(root.fixedSize().font(.sans(14)).foregroundStyle(Tok.text), size: nil, frame: name)
    }

    func tree(_ frame: String) throws -> String {
        let file = ParityDemo.shotsDirectory.appending(path: "light/\(frame).ax.json")
        return try String(contentsOf: file, encoding: .utf8)
    }

    /// The fake presenter and window service; the app's are put back after.
    func fakes() -> Seen {
        let seen = Seen()
        BrowserVerifies.present = { seen.events.append($0.map { "present \($0.id)" } ?? "hide") }
        BrowserVerifies.raise = {
            seen.events.append("raise")
            return { seen.events.append("restore") }
        }
        return seen
    }

    func restore() {
        BrowserVerifies.close()
        BrowserVerifies.present = { BrowserVerifyPanel.present($0) }
        BrowserVerifies.raise = { PasskeyFront.system(.shared).raise() }
    }

    /// A window over a session whose dialog line the test sets, with
    /// Personal open and unlocked.
    struct Opened {
        let session: VerifySession
        let window: MainWindowModel
        let id: UInt64
    }

    func unlocked(_ folder: String) throws -> Opened {
        let session = VerifySession()
        let id = try session.open(path: try ParityDemo.path(0, folder: folder))
        #expect(try session.unlock(vault: id, password: ParityDemo.vaults[0].2, keyFile: nil) == .unlocked)
        return Opened(session: session, window: MainWindowModel(session: session), id: id)
    }

    @Test("APP-06.31, APP-06 T72 e7-s5-verify-panel, -wrong, -busy, -touch: M06-41, the purpose line, UL-PW, M06-35")
    func verifyFrames() async throws {
        let opened = try unlocked("e7s5-verify-frame")
        let (session, id) = (opened.session, opened.id)
        defer { try? session.close(vault: id) }
        let vault = try #require(session.vaults().first { $0.id == id })
        let states = [
            ("e7-s5-verify-panel", Self.verify(id: 1, vault: id)),
            ("e7-s5-verify-panel-wrong", Self.verify(id: 1, vault: id, line: Self.wrong)),
            ("e7-s5-verify-panel-busy", Self.verify(id: 1, vault: id, busy: true)),
            ("e7-s5-verify-panel-touch", Self.verify(id: 1, vault: id, busy: true)),
        ]
        defer { BrowserVerifies.keyWaits = { securityKeyWaits() } }
        for (frame, ask) in states {
            // APP-06 T72: a security key waits for a touch while Rust checks.
            let touch = frame == "e7-s5-verify-panel-touch"
            BrowserVerifies.keyWaits = { touch }
            let model = BrowserVerify(id: 1, session: session, vault: vault, ask: ask)
            let size = try await shot(BrowserVerifyPanel.view(model), frame)
            #expect(size.width == 446)
            let text = try tree(frame)
            for word in ["Confirm it's you", Self.signIn, "Password", "Show password", "Cancel", "Confirm"] {
                #expect(text.contains(word), "\(frame) lacks \(word)")
            }
            // APP-06.31: no key file row, no security key row, no Touch ID,
            // no blank-password link, never "Unlocking…".
            for word in ["Key file", "Security key", "Touch ID", "blank password", "Unlock"] {
                #expect(!text.contains(word), "\(frame) shows \(word)")
            }
            #expect(text.contains(Self.wrong) == (ask.line != nil), "\(frame)")
            #expect(text.contains("Waiting for a touch on the security key…") == touch, "\(frame)")
            #expect(model.busy == ask.busy)
        }
    }

    @Test("INT-04 T48, INT-04.28: the panel alone, never over the window; afterwards the earlier state comes back")
    func verifyPanelWindowService() throws {
        let opened = try unlocked("e7s5-verify-t48")
        let (session, window, id) = (opened.session, opened.window, opened.id)
        defer { try? session.close(vault: id) }
        let seen = fakes()
        defer { restore() }
        session.current = Self.verify(id: 51, vault: id)
        window.refreshBrowser()
        #expect(seen.events == ["raise", "present 51"])
        #expect(window.browserAsk == nil, "never over the main window")
        let panel = try #require(BrowserVerifies.shown)
        // Confirm hands the typed text to Rust once and clears the field.
        panel.password = "typed"
        panel.confirm()
        #expect(session.sent == ["verify 51 5"] && panel.password.isEmpty && panel.busy)
        panel.confirm()
        #expect(session.sent.count == 1, "busy: no second answer")
        // Rust checks (busy), then asks again with M06-06: the same panel.
        session.current = Self.verify(id: 51, vault: id, busy: true)
        window.refreshBrowser()
        session.current = Self.verify(id: 51, vault: id, line: Self.wrong)
        window.refreshBrowser()
        #expect(!panel.busy && panel.error == Self.wrong && seen.events.count == 2)
        // A pass: Rust's question ends; the panel goes, the browser is back.
        session.current = nil
        window.refreshBrowser()
        #expect(seen.events == ["raise", "present 51", "hide", "restore"])
        #expect(BrowserVerifies.shown == nil)
    }

    @Test("APP-06 T69, APP-06.31 closing: Cancel, a lock of everything, the time limit; UL-PW empty each time")
    func verifyPanelCloses() throws {
        let opened = try unlocked("e7s5-verify-close")
        let (session, window, id) = (opened.session, opened.window, opened.id)
        defer { try? session.close(vault: id) }
        let seen = fakes()
        defer { restore() }
        session.current = Self.verify(id: 52, vault: id)
        window.refreshBrowser()
        let panel = try #require(BrowserVerifies.shown)
        panel.password = "typed"
        panel.cancel()
        #expect(session.sent == ["verify 52 nil"] && panel.password.isEmpty && BrowserVerifies.shown == nil)
        // Rust's question may show a moment longer: no second panel; the
        // earlier state comes back when the request's turn ends (R3-2).
        window.refreshBrowser()
        #expect(seen.events == ["raise", "present 52", "hide"])
        session.current = Self.verify(id: 53, vault: id)
        window.refreshBrowser()
        let locked = try #require(BrowserVerifies.shown)
        locked.password = "typed"
        NotificationCenter.default.post(name: .appLockedEverything, object: session)
        #expect(session.sent == ["verify 52 nil", "verify 53 nil"] && BrowserVerifies.shown == nil)
        #expect(locked.password.isEmpty, "T69: UL-PW empty after the lock")
        // T69: the request's time limit ends in Rust: its question goes;
        // the panel closes with UL-PW empty and nothing sent (no check).
        session.current = Self.verify(id: 55, vault: id)
        window.refreshBrowser()
        let timed = try #require(BrowserVerifies.shown)
        timed.password = "typed"
        session.current = nil
        window.refreshBrowser()
        #expect(timed.password.isEmpty && BrowserVerifies.shown == nil)
        #expect(session.sent == ["verify 52 nil", "verify 53 nil"], "nothing sent at the time limit")
        // A vault that is not open and unlocked: no panel; Rust gets the cancel.
        session.current = Self.verify(id: 54, vault: 9_999)
        window.refreshBrowser()
        #expect(session.sent.last == "verify 54 nil" && BrowserVerifies.shown == nil)
    }

    @Test("INT-04.21, INT-04.6 e7-s5-exclude-notice, e7-s5-overwrite-question: in the panel, each button's answer")
    func noticeAndOverwrite() async throws {
        let opened = try unlocked("e7s5-notice")
        let (session, window, id) = (opened.session, opened.window, opened.id)
        defer { try? session.close(vault: id) }
        let seen = fakes()
        defer { restore() }
        let vault = try #require(session.vaults().first { $0.id == id })
        let notice = Self.question(id: 61, vault: id, kind: "notice", text: Self.notice)
        let overwrite = Self.question(id: 62, vault: id, kind: "overwrite", text: Self.overwrite)
        for (frame, ask) in [("e7-s5-exclude-notice", notice), ("e7-s5-overwrite-question", overwrite)] {
            let model = BrowserVerify(id: ask.id, session: session, vault: vault, ask: ask)
            _ = try await shot(BrowserVerifyPanel.view(model), frame)
            #expect(try tree(frame).contains(ask.text))
        }
        #expect(!(try tree("e7-s5-exclude-notice").contains("Cancel")), "OK alone")
        #expect(try tree("e7-s5-overwrite-question").contains("Replace"))
        // Each button pressed in the panel's view; never over the main window.
        let cancel = Self.question(id: 65, vault: id, kind: "overwrite", text: Self.overwrite)
        #expect(try await press("OK", at: notice, session, window) == "question 61 true")
        #expect(try await press("Replace", at: overwrite, session, window) == "question 62 true")
        #expect(try await press("Cancel", at: cancel, session, window) == "question 65 false")
        // Escape at MI04-02 is a cancel.
        session.current = Self.question(id: 63, vault: id, kind: "notice", text: Self.notice)
        window.refreshBrowser()
        try #require(BrowserVerifies.shown).cancel()
        #expect(session.sent.last == "question 63 false")
        // Replace, then the same request's verify panel (one id per request):
        // Rust's MI04-01 a moment longer opens nothing; its panel does.
        session.current = Self.question(id: 64, vault: id, kind: "overwrite", text: Self.overwrite)
        window.refreshBrowser()
        try #require(BrowserVerifies.shown).answer(true)
        window.refreshBrowser()
        #expect(session.sent.last == "question 64 true" && BrowserVerifies.shown == nil)
        session.current = Self.verify(id: 64, vault: id)
        window.refreshBrowser()
        #expect(BrowserVerifies.shown?.kind == "verify" && BrowserVerifies.shown?.id == 64)
        session.current = nil
        window.refreshBrowser()
        // R3-2: one raise per request; request 64's two prompts raise once.
        #expect(seen.events.filter { $0 == "raise" }.count == 5 && seen.events.last == "restore")
    }

    @Test("INT-04 T67, INT-04.46: the Entry menu's Remove Passkey asks MI04-34; Remove adds no history item")
    func removeFromEntryMenu() async throws {
        let (window, main) = try MenuBarTests.unlocked("e7s5-remove-passkey", select: "GitHub")
        defer { window.lockAll() }
        let line = await MenuBarTests.read("Entry", window).line("Remove Passkey")
        #expect(line?.enabled == true)
        let entry = try #require(main.detail)
        let site = try #require(entry.passkey?.site)
        // What the menu item runs.
        main.askRemovePasskey(entry.id, site: site)
        #expect(main.dialog == .removePasskey(site: "github.com"))
        let screen = Screen(window)
        await screen.settle()
        try await screen.press("Remove Passkey")
        let after = try main.session.entry(vault: main.vault.id, entry: entry.id)
        #expect(after.passkey == nil && after.history == entry.history && main.dialog == nil)
        main.select(entry.id)
        #expect(await MenuBarTests.read("Entry", window).line("Remove Passkey") == nil, "no passkey: no item")
    }
}

/// INT-04.47 and INT-04.48 through the import's closures: the chooser gives
/// the test's own files, the messages and the dialog are recorded.
@MainActor
@Suite(.serialized)
struct PasskeyImportTests {
    init() { ParityDemo.setUp() }

    /// T73's file (INT-04.49): P1 of INT-04's V, demo key K1.
    static let file = [
        #"{"credentialId":"oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8","privateKey":"#,
        #""-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\n"#,
        #"GtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\n"#,
        #"QrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n-----END PRIVATE KEY-----\n","#,
        #""relyingParty":"example.com","url":"https://example.com","userHandle":"ZGVtby11c2VyLTE","#,
        #""username":"alice"}"#,
    ].joined()

    final class Seen {
        var alerts: [String] = []
        var shown: [Bool] = []
    }

    /// The run's own folder: spec-int04/ in the instance folder (LD-346).
    private func folder(_ name: String) throws -> URL {
        let place = ParityDemo.temporaryDirectory.appending(path: "spec-int04/\(name)")
        try? FileManager.default.removeItem(at: place)
        try FileManager.default.createDirectory(at: place, withIntermediateDirectories: true)
        return place
    }

    private func fakes(_ path: String?) -> Seen {
        let seen = Seen()
        PasskeyImports.choose = { path }
        PasskeyImports.alert = { seen.alerts.append($0) }
        PasskeyImports.present = { seen.shown.append($0 != nil) }
        return seen
    }

    private func shot(_ model: PasskeyImport, _ frame: String) async throws -> String {
        _ = try await Shots.write(PasskeyPlacementView(model: model).fixedSize(), size: nil, frame: frame)
        let file = ParityDemo.shotsDirectory.appending(path: "light/\(frame).ax.json")
        return try String(contentsOf: file, encoding: .utf8)
    }

    private func restore() {
        PasskeyImports.close()
        PasskeyImports.choose = { PasskeyImportPanel.chooseFile() }
        PasskeyImports.alert = { PasskeyImportPanel.alert($0) }
        PasskeyImports.present = { PasskeyImportPanel.present($0) }
    }

    @Test("INT-04 T70, T68: the size is checked first; a refused file names itself; Cancel does nothing")
    func refused() throws {
        let window = try ParityDemo.window("e7s5-import-refused")
        let main = try #require(window.main)
        let place = try folder("refused")
        defer { try? FileManager.default.removeItem(at: place) }
        let big = place.appending(path: "big.passkey")
        try Data(repeating: UInt8(ascii: "x"), count: 2 << 20).write(to: big)
        let short = place.appending(path: "a.passkey")
        let members = #"{"relyingParty":"example.com","url":"https://example.com","username":"dan"}"#
        try Data(members.utf8).write(to: short)
        defer { restore() }
        let cases = [
            (big, "big.passkey is too big to be a passkey file."),
            (short, "a.passkey is incomplete. Missing: credentialId, userHandle, privateKey"),
        ]
        for (url, message) in cases {
            let seen = fakes(url.path(percentEncoded: false))
            PasskeyImports.start(session: main.session, vault: main.vault.id)
            #expect(seen.alerts == [message] && seen.shown.isEmpty)
        }
        let seen = fakes(nil)
        PasskeyImports.start(session: main.session, vault: main.vault.id)
        #expect(seen.alerts.isEmpty && seen.shown.isEmpty && PasskeyImports.shown == nil)
    }

    @Test("INT-04 T71, T72 e7-s5-placement-vault, e7-s5-placement-entry: MI04-16 and MI04-17, or into the entry")
    func placement() async throws {
        let window = try ParityDemo.window("e7s5-import-place")
        let main = try #require(window.main)
        let place = try folder("place")
        defer { try? FileManager.default.removeItem(at: place) }
        let file = place.appending(path: "p1.passkey")
        try Data(Self.file.utf8).write(to: file)
        defer { restore() }
        let seen = fakes(file.path(percentEncoded: false))
        PasskeyImports.start(session: main.session, vault: main.vault.id)
        let model = try #require(PasskeyImports.shown)
        #expect(seen.shown == [true] && seen.alerts.isEmpty)
        #expect(model.site == "Site: example.com" && model.account == "Account: alice")
        #expect(model.group.isEmpty && model.target.isEmpty && model.entries.isEmpty)
        #expect(!model.groups.contains { $0.name.contains("Recycle Bin") })
        // Whole quoted values: each role is AXGroup, so a bare word would match it.
        let vaultLevel = try await shot(model, "e7-s5-placement-vault")
        let words = [
            "Import Passkey", "Site: example.com", "Account: alice", "Vault", "Group", "Entry", "Import",
            "Imported Passkeys (created if needed)", "Save as a new entry",
        ]
        for word in words {
            #expect(vaultLevel.contains("\"\(word)\""), "\(word)")
        }
        model.importNow()
        #expect(PasskeyImports.shown == nil && seen.shown == [true, false])
        let places = try main.session.passkeyPlaces(vault: main.vault.id, group: nil)
        let imported = try #require(places.groups.first { $0.name == "Imported Passkeys" })
        let inside = try main.session.passkeyPlaces(vault: main.vault.id, group: imported.id)
        #expect(inside.entries.map(\.name) == ["example.com (Passkey)"])
        // The entry level: into the selected entry, no lists (MI04-15).
        let entry = try #require(inside.entries.first)
        PasskeyImports.start(session: main.session, vault: main.vault.id, entry: entry.id)
        let level = try #require(PasskeyImports.shown)
        #expect(level.groups.isEmpty && level.place == .entry(id: entry.id))
        let entryLevel = try await shot(level, "e7-s5-placement-entry")
        #expect(entryLevel.contains(#""This passkey will be added to the selected entry.""#))
        #expect(!entryLevel.contains(#""Group""#) && !entryLevel.contains(#""Entry""#), "no lists at the entry level")
        level.importNow()
        #expect(PasskeyImports.shown == nil)
    }
}
