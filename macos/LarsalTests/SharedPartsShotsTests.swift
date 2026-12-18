import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E5-S12 (R6): states no Option A frame draws, where the shared parts' line
/// boxes and buttons show. Each is drawn offscreen, light and dark, as
/// larsal-shots/<theme>/<state>.png with its tree, before and after a change
/// to the shared parts. Demo vaults only; no window is ever shown (AGENTS.md
/// rule 10).
enum SharedPartsState: String, CaseIterable, CustomTestStringConvertible {
    case sharingPath = "e5-s12-sharing-two-line-path"
    case help = "e5-s12-help-three-lines"
    case dialog = "e5-s12-dialog-three-lines"
    case longTitle = "e5-s12-detail-long-title"
    case expiresOff = "e5-s12-organize-expires-off"
    case expiresOn = "e5-s12-organize-expires-on"

    var testDescription: String { rawValue }

    /// A share file whose Full path takes two lines on the Sharing page.
    static let longPath = [
        "/Users/alex/Library/Mobile Documents/com~apple~CloudDocs/Family/",
        "Shared vaults for the whole family/Household and streaming accounts.larsalvault",
    ].joined()
    /// A Help of three lines.
    static let helpLines = [
        "The file Larsal writes for this group, with its own password.",
        "People you share with open it from a group of their own vault.",
        "Choose a folder they can reach, such as a synced one.",
    ].joined(separator: "\n")
    /// A sheet's message of three lines.
    static let dialogLines = [
        "3 entries are deleted for good:",
        "Twitter (old account), MySpace and",
        "Old router. You cannot undo this.",
    ].joined(separator: "\n")
    /// A title the detail sets in more than one line.
    static let renamed = "GitHub account of the release team at Morgan Labs"
}

@MainActor
@Suite(.serialized)
struct SharedPartsShotsTests {
    init() { ParityDemo.setUp() }

    static let size = CGSize(width: 1320, height: 820)

    @Test("E5-S12 R6 state, offscreen, light and dark", arguments: SharedPartsState.allCases)
    func frame(_ state: SharedPartsState) async throws {
        switch state {
        case .sharingPath: try await sharing()
        case .help: try await write(Self.help, size: nil, state)
        case .dialog: try await write(Self.dialog, size: nil, state)
        case .longTitle: try await longTitle()
        case .expiresOff, .expiresOn: try await organize(state)
        }
    }

    /// `w-15-sharing-sync` with a path whose Full path takes two lines.
    private func sharing() async throws {
        let window = try ShareDemo.window("e5-s12-sharing")
        defer { window.lockAll() }
        let main = try #require(window.main)
        try ParityDemo.rate(window)
        let home = try ShareDemo.group(main, "Household")
        main.choose(.group(home))
        main.editGroup(home)
        let editor = try #require(main.sharing.editor)
        editor.change(.path(path: SharedPartsState.longPath))
        main.sharing.banner = nil
        let root = MainWindow(model: window).frame(width: Self.size.width, height: Self.size.height)
        try await write(root, size: Self.size, .sharingPath)
    }

    /// A field with a Help of three lines under it.
    private static var help: some View {
        FieldCell(label: "Path") {
            InputBox {
                Glyph(name: "folder-simple").foregroundStyle(Tok.muted)
                PlainField(prompt: "Choose a file, or type a path", text: .constant(""), mono: true, label: "Path")
            }
        } help: {
            Help(text: SharedPartsState.helpLines)
        }
        .frame(width: 420)
        .padding(20)
        .background(Tok.surface)
    }

    /// A sheet whose message takes three lines.
    private static var dialog: some View {
        DialogCard(tint: "red", glyph: "trash", title: "Empty the Recycle Bin?", text: SharedPartsState.dialogLines) {
            SheetButton(title: "Cancel", cancel: true) {}
            SheetButton(title: "Empty Recycle Bin", kind: .danger) {}
        }
        .fixedSize()
    }

    /// The main window with GitHub renamed to a long title, selected.
    private func longTitle() async throws {
        let window = try Self.renamed("e5-s12-title")
        defer { window.lockAll() }
        try ParityDemo.rate(window)
        let root = MainWindow(model: window).frame(width: Self.size.width, height: Self.size.height)
        try await write(root, size: Self.size, .longTitle)
    }

    /// The demo window in `folder` with GitHub renamed to
    /// `SharedPartsState.renamed` and selected, never saved.
    static func renamed(_ folder: String) throws -> MainWindowModel {
        let window = try ParityDemo.window(folder)
        let main = try #require(window.main)
        main.autosave = false
        let (session, vault) = (main.session, main.vault.id)
        let github = try ShareDemo.row(main, "GitHub")
        _ = try session.beginEdit(vault: vault, entry: github)
        try session.setText(vault: vault, field: .title, value: SharedPartsState.renamed)
        _ = try session.commitEdit(vault: vault)
        main.afterChange(select: github)
        return window
    }

    @Test("R5: a detail title that wraps is set in 24-point lines, as .rhead h2 18/24")
    func longTitleLines() async throws {
        let window = try Self.renamed("e5-s12-title-lines")
        defer { window.lockAll() }
        let screen = Screen(window)
        await screen.settle()
        let title = try #require(screen.node(SharedPartsState.renamed, role: "AXHeading"))
        // n lines of IBM Plex 18 (23 points each) and lineBox's 1 between
        // them: 24 n - 1; its half points above and below lie outside.
        let height = screen.box(title).height
        #expect(height > 24 && (height + 1).truncatingRemainder(dividingBy: 24) == 0, "title \(height) pt")
    }

    /// GitHub's editor, tall enough for its Organize section, Expires off
    /// (the mockup's state) or on.
    private func organize(_ state: SharedPartsState) async throws {
        let window = try ParityDemo.window("e5-s12-organize")
        defer { window.lockAll() }
        let main = try #require(window.main)
        try ParityDemo.rate(window)
        main.edit(try ShareDemo.row(main, "GitHub"))
        let editor = try #require(main.editor)
        if state == .expiresOn {
            editor.run { try main.session.setExpiry(vault: main.vault.id, on: true, at: 1_800_869_400) }
        }
        #expect(editor.view.expires == (state == .expiresOn))
        for _ in 0..<100 where editor.rating == nil { try await Task.sleep(for: .milliseconds(20)) }
        editor.tick()
        let size = CGSize(width: 1320, height: 1040)
        let root = MainWindow(model: window).frame(width: size.width, height: size.height)
        try await write(root, size: size, state)
        main.closeEditor()
    }

    private func write(_ view: some View, size: CGSize?, _ state: SharedPartsState) async throws {
        let root = view.font(.sans(14)).foregroundStyle(Tok.text)
        let drawn = try await Shots.write(root, size: size, frame: state.rawValue)
        #expect(drawn.width > 300, "\(state.rawValue)")
    }
}
