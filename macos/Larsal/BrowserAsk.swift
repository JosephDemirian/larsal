import AppKit
import LarsalCore
import SwiftUI

/// The bridge's dialogs (INT-02.15): the Connect dialog (INT-02.4), the
/// site access prompt (INT-02.18), the unlock panel (INT-02.11), the update
/// question (MI02-07), the group question (MI02-08) and the vault picker
/// (MI02-09); for passkeys (INT-04) the verify panel (APP-06.31), the
/// exclude notice (MI04-02) and the overwrite question (MI04-01), and the
/// picker and group question when a passkey request asks them, each in the
/// passkey panel (BrowserVerify.swift, INT-04.28). Rust holds the line and every word; titles and user names are
/// plain text (AT-E01), never a protected value or a password: one Rust
/// hides comes empty with its mark, or as the mask, and reads "hidden".
extension MainWindowModel {
    /// Reads the questions of Larsal's SSH agent and of the bridge.
    func refreshAsks() {
        refreshSsh()
        refreshBrowser()
    }

    /// Reads the bridge's dialog: a new one shows, an ended one (answered,
    /// timed out, its vault locked, its session gone) closes. The unlock
    /// panel shows alone, as Auto-Type's does (APP-06.27); every prompt of a
    /// passkey request (Rust's turn: the verify panel, MI04-02, MI04-01, the
    /// vault picker and the group question) alone in the passkey panel,
    /// raised once for the request and restored once after its last prompt
    /// by INT-04.28's window service (APP-06.31, R2-2, R3-1, R3-2, R3-5);
    /// the others over the window.
    func refreshBrowser() {
        let question = session.browserQuestion()
        let turn = session.browserPasskeyTurn()
        let unlock = question?.kind == "unlock"
        // Rust says it with the question, in the same read (R3-5).
        let passkey = question?.passkey == true
        BrowserUnlocks.show(unlock ? question : nil, window: self)
        BrowserVerifies.show(passkey ? question : nil, turn: turn, window: self)
        let ask = unlock || passkey ? nil : question
        if ask?.id != browserAsk?.id {
            browserAsk = ask
        }
    }

    /// The Connect dialog's answer: a name is Connect, `nil` is Deny.
    func answerBrowserConnect(_ name: String?) {
        guard let ask = browserAsk else { return }
        session.answerBrowserConnect(id: ask.id, name: name)
        browserAsk = nil
    }

    /// The site access prompt's answer (INT-02.18).
    func answerBrowserAccess(allow: Bool, checked: [Bool], remember: Bool) {
        guard let ask = browserAsk else { return }
        session.answerBrowserAccess(id: ask.id, allow: allow, checked: checked, remember: remember)
        browserAsk = nil
    }

    /// MI02-07's Update, MI02-08's Create, MI04-01's Replace or MI04-02's
    /// OK (`yes`); Not Now, Cancel or Escape otherwise (INT-02.25,
    /// INT-02.26, INT-04.6, INT-04.21).
    func answerBrowserQuestion(_ yes: Bool) {
        guard let ask = browserAsk else { return }
        session.answerBrowserQuestion(id: ask.id, yes: yes)
        browserAsk = nil
    }

    /// The vault picker's Save Here with `vault`; `nil` is Cancel or Escape
    /// (INT-02.27).
    func answerBrowserPick(_ vault: UInt64?) {
        guard let ask = browserAsk else { return }
        session.answerBrowserPick(id: ask.id, vault: vault)
        browserAsk = nil
    }
}

/// Frame `dialogs-connect-a-browser`: the vault's text, the Name field,
/// MI02-01's four words (W-07: Option A does not draw them yet), Deny and
/// the primary Connect, disabled while the name is not valid; a taken name
/// shows MI02-02 under the field.
struct BrowserConnectDialog: View {
    let window: MainWindowModel
    let ask: BrowserQuestion
    @State private var name: String

    init(window: MainWindowModel, ask: BrowserQuestion) {
        self.window = window
        self.ask = ask
        _name = State(initialValue: ask.name)
    }

    var body: some View {
        let problem = window.session.browserNameProblem(vault: ask.vault, name: name)
        DialogCard(tint: "teal", glyph: "plugs-connected", title: ask.title, text: ask.text) {
            DialogBody {
                Lab(title: "Name")
                InputBox { PlainField(prompt: "", text: $name, label: "Name") }
                if let problem, !problem.isEmpty {
                    Help(text: problem).foregroundStyle(Tok.negative)
                }
                if !ask.words.isEmpty {
                    Text(verbatim: ask.words)
                        .font(.sans(13))
                        .foregroundStyle(Tok.muted)
                        .padding(.top, 8)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } foot: {
            SheetButton(title: "Deny", cancel: true) { window.answerBrowserConnect(nil) }
            SheetButton(title: "Connect", kind: .primary) { window.answerBrowserConnect(name) }
                .disabled(problem != nil)
        }
    }
}

/// Frame `dialogs-browser-asks-for-an-entry`: the line of INT-02.19 (W-07:
/// Option A does not draw it yet), one row per entry in a panel, each
/// checked, "Remember for ‹P›" (unchecked; hidden for HTTP sign-in and
/// INT-02.19), Deny and the primary Allow Selected, disabled while no row
/// is checked. Escape is Deny. `checked` and `remember` set another first
/// state (Option A's frame).
struct BrowserAccessDialog: View {
    let window: MainWindowModel
    let ask: BrowserQuestion
    @State private var checked: [Bool]
    @State private var remember: Bool

    init(window: MainWindowModel, ask: BrowserQuestion, checked: [Bool]? = nil, remember: Bool = false) {
        self.window = window
        self.ask = ask
        _checked = State(initialValue: checked ?? Array(repeating: true, count: ask.rows.count))
        _remember = State(initialValue: remember)
    }

    var body: some View {
        DialogCard(tint: "teal", glyph: "globe-simple", title: ask.title, text: ask.text) {
            DialogBody {
                if let line = ask.line {
                    Text(verbatim: line)
                        .font(.sans(13))
                        .foregroundStyle(Tok.warning)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 8)
                }
                // `.panel` (4 by 12 inside) of `.chkrow`s, a rule between them.
                VStack(spacing: 0) {
                    ForEach(Array(ask.rows.enumerated()), id: \.offset) { index, row in
                        BrowserAccessRow(row: row, isOn: $checked[index])
                            .padding(.top, index > 0 ? 1 : 0)
                            .overlay(alignment: .top) {
                                if index > 0 { Rectangle().fill(Tok.rule).frame(height: 1) }
                            }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 4)
                .padding(1)
                .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
                if let label = ask.remember {
                    CheckRow(title: label, isOn: $remember)
                }
            }
        } foot: {
            SheetButton(title: "Deny", cancel: true) {
                window.answerBrowserAccess(allow: false, checked: checked, remember: remember)
            }
            SheetButton(title: "Allow Selected", kind: .primary) {
                window.answerBrowserAccess(allow: true, checked: checked, remember: remember)
            }
            .disabled(!checked.contains(true))
        }
    }
}

/// One entry of the site access prompt (Option A's row): the check box, the
/// entry's 24-point logo, its title and its user name. A value Rust hides
/// (INT-02.18, MOD-01.7) shows the mask, read "hidden" (APP-01.23); a user
/// name follows S-VIEW-06 as everywhere (LD-219 (1)).
struct BrowserAccessRow: View {
    let row: BrowserQuestionRow
    @Binding var isOn: Bool
    @Environment(\.maskUserNames) private var mask

    var body: some View {
        Button {
            isOn.toggle()
        } label: {
            HStack(spacing: 10) {
                CheckMark(isOn: isOn)
                EntryLogo(title: row.title, host: row.host, icon: row.icon, custom: row.customIcon, size: .tiny)
                VStack(alignment: .leading, spacing: 0) {
                    (row.titleHidden ? Masked.line() : Text(verbatim: row.title))
                        .font(.sans(14, .medium))
                        .frame(minHeight: 20, alignment: .leading)
                    if row.usernameHidden || !row.username.isEmpty {
                        Group {
                            if row.usernameHidden { Masked.line() } else { MaskedUser(user: row.username) }
                        }
                        .font(.sans(12))
                        .foregroundStyle(Tok.muted)
                        .frame(height: 16)
                    }
                }
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(Bare())
        .accessibilityLabel(Text(verbatim: Self.spoken(row, mask: mask)))
        .accessibilityValue(Text(verbatim: isOn ? "on" : "off"))
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    /// The title and the user name as VoiceOver reads them; `mask`: S-VIEW-06.
    static func spoken(_ row: BrowserQuestionRow, mask: Bool) -> String {
        let title = row.titleHidden ? Masked.spoken : row.title
        let user = row.usernameHidden || (mask && !row.username.isEmpty) ? Masked.spoken : row.username
        return [title, user].filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

/// Frames `e7-s4-update-question` and `e7-s4-group-question` (proposed):
/// MI02-07 with Not Now and the primary Update, or MI02-08 with Cancel and
/// the primary Create; frames `e7-s5-exclude-notice` and
/// `e7-s5-overwrite-question` (proposed): MI04-02 with OK, MI04-01 with
/// Replace and the default Cancel, in the passkey panel. Rust's one sentence, never a password. A title Rust
/// hides (INT-02.18) comes as the mask and reads "hidden".
struct BrowserQuestionDialog: View {
    let ask: BrowserQuestion
    /// Update, Create, Replace or OK (`true`); Not Now or Cancel (`false`).
    let answer: (Bool) -> Void

    init(ask: BrowserQuestion, answer: @escaping (Bool) -> Void) {
        self.ask = ask
        self.answer = answer
    }

    /// Over the main window (INT-02.15).
    init(window: MainWindowModel, ask: BrowserQuestion) {
        self.init(ask: ask) { window.answerBrowserQuestion($0) }
    }

    var body: some View {
        // DialogCard reads its `user` in the title "hidden" while user names
        // are masked: here the mask Rust put in place of the title.
        DialogCard(tint: "teal", glyph: glyph, title: ask.text, user: ask.hidden ? Masked.text : nil) {
            EmptyView()
        } foot: {
            switch ask.kind {
            case "notice":
                // MI04-02: OK alone, the default; Escape is a cancel.
                SheetButton(title: "OK", kind: .primary) { answer(true) }
            case "overwrite":
                // MI04-01: Replace (MI04-11) and Cancel, Cancel the default.
                SheetButton(title: "Replace") { answer(true) }
                SheetButton(title: "Cancel", kind: .primary) { answer(false) }
            default:
                let update = ask.kind == "update"
                SheetButton(title: update ? "Not Now" : "Cancel", cancel: true) {
                    answer(false)
                }
                SheetButton(title: update ? "Update" : "Create", kind: .primary) {
                    answer(true)
                }
            }
        }
        .environment(\.maskUserNames, ask.hidden)
    }

    private var glyph: String {
        switch ask.kind {
        case "update": "arrows-clockwise"
        case "notice": "info"
        case "overwrite": "key"
        default: "folder-simple"
        }
    }
}

/// Frame `e7-s4-vault-picker` (proposed): MI02-09 over one choice per usable
/// vault, the shown vault chosen at first (INT-02.27; Rust's `vault`), Cancel
/// and the primary Save Here; for a passkey MI04-19, in the passkey panel
/// (INT-04.20, R3-5).
struct BrowserPickDialog: View {
    let ask: BrowserQuestion
    /// Save Here with the chosen vault; `nil` is Cancel.
    let answer: (UInt64?) -> Void
    @State private var chosen: UInt64

    init(ask: BrowserQuestion, answer: @escaping (UInt64?) -> Void) {
        self.ask = ask
        self.answer = answer
        _chosen = State(initialValue: ask.vault)
    }

    /// Over the main window (INT-02.15).
    init(window: MainWindowModel, ask: BrowserQuestion) {
        self.init(ask: ask) { window.answerBrowserPick($0) }
    }

    var body: some View {
        DialogCard(tint: "teal", glyph: "keyhole", title: ask.title) {
            DialogBody {
                VStack(spacing: 8) {
                    ForEach(ask.vaults, id: \.id) { row in
                        Choice(isOn: chosen == row.id, title: row.name) { chosen = row.id }
                    }
                }
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true) { answer(nil) }
            SheetButton(title: "Save Here", kind: .primary) { answer(chosen) }
        }
    }
}

/// The bridge's dialog over the whole window, as SSH key use shows.
struct BrowserAskSheet: View {
    let window: MainWindowModel
    let ask: BrowserQuestion

    var body: some View {
        ZStack(alignment: .top) {
            Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
            Group {
                switch ask.kind {
                case "connect": BrowserConnectDialog(window: window, ask: ask)
                case "access": BrowserAccessDialog(window: window, ask: ask)
                case "pick": BrowserPickDialog(window: window, ask: ask)
                default: BrowserQuestionDialog(window: window, ask: ask)
                }
            }
            .id(ask.id)
            .padding(.top, 52)
        }
        .onExitCommand {
            switch ask.kind {
            case "connect": window.answerBrowserConnect(nil)
            case "access": window.answerBrowserAccess(allow: false, checked: [], remember: false)
            case "pick": window.answerBrowserPick(nil)
            default: window.answerBrowserQuestion(false)
            }
        }
    }
}
