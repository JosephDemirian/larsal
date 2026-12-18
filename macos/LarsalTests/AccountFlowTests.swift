import AppKit
import LarsalCore
import OSLog
import PDFKit
import SwiftUI
import Testing

/// E17-S4's Mac: E16-S9's rig (its own folder and settings, the software
/// test-seam device key, LD-317 (2), and Larsal's server in this process on
/// 127.0.0.1) with the server added as They match does and no account yet.
@MainActor
final class AccountRig {
    static let password = "demo-account-pass-17"
    let rig: SyncRig
    var session: Session { rig.session }
    var address: String { rig.server.address() }

    init(_ name: String, server: DemoServer? = nil) throws {
        rig = try SyncRig("e17s4-" + name, server: server)
        rig.sync.start()
        try session.syncAddServer(address: rig.server.address(), fingerprint: rig.server.fingerprint())
    }

    /// The account password fields with `password` typed (LD-546).
    static func typed(_ password: String = password) throws -> AccountTyped {
        let typed = AccountTyped()
        _ = try typed.setPassword(text: password)
        _ = try typed.setRepeat(text: password)
        return typed
    }

    /// The new Mac's code or kit field with `text` typed: in Rust's slot (R2-3).
    static func slot(_ slot: AccountSlot, _ text: String) -> AccountTyped {
        let typed = AccountTyped()
        _ = typed.setSlot(slot: slot, text: text)
        return typed
    }

    /// Create Account through the bridge: the Recovery Kit, then Done on it (R3-1).
    func made() async throws -> SyncKit {
        let (session, address, typed) = (session, address, try Self.typed())
        let made = await Task.detached { session.syncCreateAccount(address: address, typed: typed) }.value
        guard case .kit(let kit) = made else { throw Refused(shown: "\(made)") }
        try session.syncKitDone(address: address)
        return kit
    }

    struct Refused: Error {
        let shown: String
    }

    /// The settings window's model on Settings › Sync.
    func settings() -> LarsalSettingsModel {
        let model = settingsModel(session)
        model.go(.sync)
        return model
    }

    /// Add a Mac over the bridge, this Mac approving `new`: both compare and
    /// press Codes match, and `new` types the account password.
    func approve(_ new: AccountRig) throws {
        guard case .code(let code, _) = session.syncAddMac(address: address) else {
            Issue.record("Add a Mac gives the code")
            return
        }
        _ = new.session.syncJoinAccount(address: address, typed: Self.slot(.code, code))
        for _ in 0..<6 {
            _ = session.syncApprovalPoll(address: address)
            _ = new.session.syncApprovalPoll(address: address)
        }
        _ = new.session.syncApprovalAnswer(address: address, codesMatch: true)
        _ = session.syncApprovalAnswer(address: address, codesMatch: true)
        _ = new.session.syncApprovalPoll(address: address)
        let done = new.session.syncFinishAccount(address: address, typed: try Self.typed())
        #expect(done == .done, "the new Mac holds the keys")
    }
}

/// The sheets as the user meets them: hosted in a never-ordered offscreen
/// window (rule 10), pressed through accessibility as a click or VoiceOver does.
@MainActor
enum AccountUI {
    static func host(_ view: some View, _ size: CGSize = CGSize(width: 640, height: 640)) -> NSView {
        QrDemo.placed(NSHostingView(rootView: AnyView(view.font(.sans(14)).foregroundStyle(Tok.text))), size: size)
    }

    static func render(_ host: NSView) async throws {
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(150))
        host.layoutSubtreeIfNeeded()
    }

    static func press(_ host: NSView, _ name: String, at place: SourceLocation = #_sourceLocation) async throws {
        try await render(host)
        let button = try #require(QrDemo.named(host, name).first, "\(name) is on screen", sourceLocation: place)
        #expect(button.accessibilityPerformPress?() == true, sourceLocation: place)
    }

    /// Waits for `done`: the bridge's calls run off the main thread (Argon2id
    /// among them). At most 3,000 looks, 10 ms apart, for a loaded Mac; the
    /// test reads the state, never the time.
    static func settle(_ done: () -> Bool) async throws {
        for _ in 0..<3_000 where !done() { try await Task.sleep(for: .milliseconds(10)) }
    }

    static func find(_ root: NSView, _ text: String) -> NoCopyTextField? {
        if let field = root as? NoCopyTextField, field.stringValue == text { return field }
        for child in root.subviews { if let hit = find(child, text) { return hit } }
        return nil
    }

    /// Whether any stored property of `value`, five levels deep, holds `text`.
    static func holds(_ value: Any, _ text: String) -> Bool {
        func walk(_ value: Any, _ depth: Int) -> Bool {
            if let string = value as? String, string.contains(text) { return true }
            guard depth < 6 else { return false }
            return Mirror(reflecting: value).children.contains { walk($0.value, depth + 1) }
        }
        return walk(value, 0)
    }

    /// LD-220, rule 10: the value shows in Larsal's no-copy field, which
    /// takes no focus or selection, ⌘C takes nothing out, its editor refuses
    /// Copy, and Rust wrote no pasteboard.
    static func expectNoCopy(_ host: NSView, _ text: String, _ session: Session) async throws {
        try await render(host)
        let written = pasteboardsWritten()
        let field = try #require(find(host, text), "the value's no-copy field")
        #expect(!field.isEditable && !field.isSelectable && !field.acceptsFirstResponder)
        _ = field.window?.makeFirstResponder(field)
        #expect(field.window?.firstResponder !== field && field.currentEditor() == nil, "never focused or selected")
        #expect(field.menu == nil, "no menu: no Copy, no Services")
        let board = NSPasteboard(name: .init("larsal-test-\(UUID().uuidString)"))
        defer { board.releaseGlobally() }
        let before = board.changeCount
        let key = try #require(
            NSEvent.keyEvent(
                with: .keyDown, location: .zero, modifierFlags: .command, timestamp: 0,
                windowNumber: field.window?.windowNumber ?? 0, context: nil, characters: "c",
                charactersIgnoringModifiers: "c", isARepeat: false, keyCode: 8))
        #expect(!field.performKeyEquivalent(with: key))
        #expect(host.window?.performKeyEquivalent(with: key) == false, "no Copy item or key on the sheet")
        let editor = try #require(field.cell?.fieldEditor(for: field) as? NoCopyEditor)
        editor.string = text
        editor.selectAll(nil)
        #expect(!editor.writeSelection(to: board, types: [.string]))
        editor.string = ""
        #expect(board.changeCount == before && board.string(forType: .string) == nil)
        #expect(pasteboardsWritten() == written, "Rust wrote no pasteboard")
        PasteboardProof.expectOnlyPrivate(session, copied: false)
    }

    /// LD-220, Swift rule 4: the store of this process's log reads (a marker
    /// line is there) and no line since `start` holds any of `secrets`.
    static func expectNotLogged(_ secrets: [String], since start: Date) async throws {
        // A literal: the store shows it; an interpolated value would read <private>.
        Logger.app.notice("e17s4 log check")
        var lines: [String] = []
        for _ in 0..<100 {
            let store = try OSLogStore(scope: .currentProcessIdentifier)
            lines = try store.getEntries(at: store.position(date: start)).map(\.composedMessage)
            if lines.contains(where: { $0.contains("e17s4 log check") }) { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(lines.contains { $0.contains("e17s4 log check") }, "this process's log reads")
        for secret in secrets where !secret.isEmpty {
            #expect(!lines.contains { $0.contains(secret) }, "a secret in the log")
        }
    }

    /// LD-220: no file under `dir` (the Mac's settings and state, its vault,
    /// the server's folder) holds any of `secrets`.
    static func expectNotWritten(_ secrets: [String], under dir: URL) throws {
        let all = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: [.isRegularFileKey])
        let urls = (all?.allObjects ?? []).compactMap { $0 as? URL }
        let files = urls.filter { (try? $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true }
        #expect(!files.isEmpty, "the folder is read")
        for file in files {
            guard let data = try? Data(contentsOf: file) else { continue }
            for secret in secrets where !secret.isEmpty {
                #expect(data.range(of: Data(secret.utf8)) == nil, "\(file.lastPathComponent) holds a secret")
            }
        }
    }
}

@MainActor
@Suite(.serialized)
struct AccountFlowTests {
    init() {
        ParityDemo.setUp()
    }

    @Test("SYN-06.2, M07-20, LD-546 (E17-S4): the sign-up's fields reach Rust at each keystroke; Swift keeps no copy")
    func signUpFields() async throws {
        let mac = try AccountRig("fields")
        let sheet = AccountModel(session: mac.session, address: mac.address)
        let host = AccountUI.host(AccountSheet(model: sheet))
        // e16-s8-account: Create an account is the first choice.
        try await AccountUI.press(host, "Continue")
        #expect(sheet.step == .signUp)
        sheet.passwordTyped("short")
        #expect(!sheet.check.longEnough && sheet.passwordLength == 5)
        sheet.passwordTyped(AccountRig.password)
        sheet.repeatTyped(AccountRig.password + "x")
        #expect(sheet.check.longEnough && !sheet.check.matches)
        try await AccountUI.render(host)
        #expect(QrDemo.texts(host).contains("The two passwords are different."), "M07-20")
        sheet.repeatTyped(AccountRig.password)
        #expect(sheet.check.matches && sheet.check.rating != nil)
        #expect(!AccountUI.holds(sheet, AccountRig.password), "LD-546: the password is in no Swift String")
        sheet.toggleShow()
        #expect(sheet.shown == AccountRig.password, "Show: the one value the user asked for")
        sheet.toggleShow()
        #expect(sheet.shown == nil && !AccountUI.holds(sheet, AccountRig.password), "Hide drops it")
        sheet.cancel()
        #expect(sheet.typed.password().isEmpty, "Cancel clears Rust's fields")
    }

    @Test("SYN-06.7, SYN-06 T06, LD-220 (E17-S4): Create Account shows the Recovery Kit once, with no Copy")
    func kitShownOnce() async throws {
        let start = Date()
        let mac = try AccountRig("signup")
        let settings = mac.settings()
        let sheet = AccountPageModel.accountSheet(settings, mac.address, approving: false)
        settings.account = sheet
        sheet.step = .signUp
        sheet.passwordTyped(AccountRig.password)
        sheet.repeatTyped(AccountRig.password)
        let host = AccountUI.host(AccountSheet(model: sheet))
        try await AccountUI.press(host, "Create Account")
        try await AccountUI.settle { sheet.step == .kit }
        let kit = try #require(sheet.kit, "MSG-ACCOUNT-KIT")
        #expect(kit.server == mac.address && kit.fingerprint == mac.rig.server.fingerprint())
        #expect(kit.secret.split(separator: " ").count == 13 && sheet.passwordLength == 0)
        try await AccountUI.expectNoCopy(host, AccountWords.lines(kit.secret, 7), mac.session)
        try await AccountUI.expectNoCopy(host, kit.account, mac.session)
        #expect(SyncSheets.escape(settings) && settings.account === sheet, "Escape leaves the kit up until Done")
        try await AccountUI.press(host, "Done")
        #expect(settings.account == nil && sheet.kit == nil && !AccountUI.holds(sheet, kit.secret))
        // No route shows it again: its sheet is empty, and Create Account is refused.
        sheet.step = .kit
        try await AccountUI.render(host)
        #expect(AccountUI.find(host, AccountWords.lines(kit.secret, 7)) == nil)
        let again = AccountPageModel.accountSheet(settings, mac.address, approving: false)
        again.passwordTyped(AccountRig.password)
        again.repeatTyped(AccountRig.password)
        await again.create()
        // R2-5: by its card's id.
        let refused = SyncMessage(id: "MSG-ACCOUNT-ALREADY", text: "This Mac already has an account on this server.")
        #expect(again.kit == nil && again.step == .message(refused))
        // The secret as shown, bare, and as the kit's text prints it.
        let secrets = [" ", "", "-"].map { kit.secret.replacing(" ", with: $0) } + [AccountRig.password]
        try await AccountUI.expectNotLogged(secrets, since: start)
        try AccountUI.expectNotWritten(secrets, under: mac.rig.dir)
    }

    @Test("SYN-06.7, ruling (4) (E17-S4): Print and Save as PDF save the kit's page in the test's folder")
    func printAndSaveAsPdf() async throws {
        let mac = try AccountRig("pdf")
        let sheet = AccountModel(session: mac.session, address: mac.address)
        sheet.kit = try await mac.made()
        sheet.step = .kit
        let kit = try #require(sheet.kit)
        let saved = mac.rig.dir.appending(path: "Larsal Recovery Kit.pdf")
        let printed = mac.rig.dir.appending(path: "printed.pdf")
        var refused: [String] = []
        defer {
            KitOutput.savePanel = { _ in nil }
            KitOutput.saveJobTo = nil
            KitOutput.run = { _ in false }
        }
        KitOutput.savePanel = { _ in saved }
        KitOutput.saveJobTo = printed
        // The seam runs a job only when it saves into the test's own file with no panel: never a printer.
        KitOutput.run = { operation in
            let info = operation.printInfo
            let url = info.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] as? URL
            guard info.jobDisposition == .save, url == printed, !operation.showsPrintPanel else {
                refused.append("\(info.jobDisposition.rawValue) \(url?.path ?? "no file")")
                return false
            }
            return operation.run()
        }
        let host = AccountUI.host(AccountSheet(model: sheet), CGSize(width: 640, height: 720))
        try await AccountUI.press(host, "Save as PDF")
        try await AccountUI.press(host, "Print")
        #expect(refused.isEmpty, "\(refused)")
        let lines = kit.text.split(separator: "\n").map { $0.filter { !$0.isWhitespace } }
        for file in [saved, printed] {
            let read = try #require(PDFDocument(url: file)?.string, "PDFKit reads \(file.lastPathComponent)")
            let text = read.filter { !$0.isWhitespace }
            for line in lines { #expect(text.contains(line), "\(file.lastPathComponent): \(line.prefix(12))") }
        }
        let mode = try FileManager.default.attributesOfItem(atPath: saved.path)[.posixPermissions] as? Int
        #expect(mode == 0o600, "Save as PDF: mode 0600")
        // Never over an existing file: the second save is refused and the file stays.
        let before = try Data(contentsOf: saved)
        try await AccountUI.press(host, "Save as PDF")
        #expect(sheet.saveProblem == KitOutput.KitError.exists.words)
        #expect(try Data(contentsOf: saved) == before)
        sheet.leaveKit()
    }
}
