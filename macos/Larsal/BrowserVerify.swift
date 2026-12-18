import AppKit
import LarsalCore
import SwiftUI

/// Larsal's passkey prompts in their own panel (INT-04.28, R2-2a, R3-5): the unlock panel in its verify use
/// (APP-06.31, INT-04.56; proposed frame `e7-s5-verify-panel`), the exclude notice MI04-02 and the overwrite question
/// MI04-01 (frames `e7-s5-exclude-notice`, `e7-s5-overwrite-question`), and E7-S4's vault picker (MI04-19) and group
/// question when a passkey request asks them. The verify use only hands the typed text to Rust:
/// Rust checks it against the vault's reference header, and only that check verifies the user; nothing here can
/// say the user passed. Rust's one question id holds for the whole request: a wrong password comes back with
/// M06-06 in the same panel; while Rust checks, the panel stays with its form disabled.
@MainActor
@Observable
final class BrowserVerify {
    /// Rust's question id, for the answer.
    let id: UInt64
    let session: Session
    let vault: VaultInfo
    /// Rust's question as it first showed: its kind is "verify", "notice"
    /// (MI04-02), "overwrite" (MI04-01), "pick" (MI04-19) or "group".
    let ask: BrowserQuestion
    var kind: String { ask.kind }
    /// MI04-39 or MI04-40, in Rust's words.
    let purpose: String
    /// UL-ERR: M06-05, M06-06 or a security key's message, from Rust.
    private(set) var error: String?
    /// Rust checks the typed password: the form is disabled and the button
    /// keeps the word M06-42 (APP-06.31).
    private(set) var busy = false
    /// M06-35: a security key waits for a touch while Rust checks.
    private(set) var touchWaits = false
    /// UL-PW. Typing clears the error (APP-06.20).
    var password = "" {
        didSet { if !password.isEmpty { error = nil } }
    }
    var reveal = false

    init(id: UInt64, session: Session, vault: VaultInfo, ask: BrowserQuestion) {
        self.id = id
        self.session = session
        self.vault = vault
        self.ask = ask
        purpose = ask.text
        update(ask)
    }

    /// Rust's question again: the busy state, or the error after a try.
    func update(_ ask: BrowserQuestion) {
        busy = ask.busy
        error = ask.line
        touchWaits = ask.busy && BrowserVerifies.keyWaits()
    }

    /// M06-42 or Return in UL-PW: the typed text goes to Rust once and the
    /// field clears (APP-06.5); an empty field goes too, and Rust answers
    /// with M06-05 without a check.
    func confirm() {
        guard !busy else { return }
        let typed = password
        password = ""
        reveal = false
        error = nil
        busy = true
        session.answerBrowserVerify(id: id, password: typed)
    }

    /// Cancel, Escape or the panel's close.
    func cancel() {
        BrowserVerifies.cancel(id)
    }

    /// MI04-02's OK, MI04-01's Replace or the group question's Create
    /// (`true`), MI04-01's or the group question's Cancel (`false`); Escape
    /// is a cancel (INT-04.21, INT-04.6, INT-04.24).
    func answer(_ yes: Bool) {
        BrowserVerifies.answer(id, yes: yes)
    }

    /// The vault picker's Save Here with `vault`; `nil` is its Cancel
    /// (INT-04.20).
    func pick(_ vault: UInt64?) {
        BrowserVerifies.pick(id, vault: vault)
    }
}

/// The passkey panel on screen, if any, its presenter and its window
/// service.
@MainActor
enum BrowserVerifies {
    /// Shows the panel, or hides it with `nil`. Tests replace it; the app's
    /// never shows in a hidden launch (AGENTS.md rule 10).
    static var present: (BrowserVerify?) -> Void = { BrowserVerifyPanel.present($0) }
    /// INT-04.28: called once per request, as its first prompt shows (R3-2);
    /// what it returns runs once, when Rust's turn for the request ends
    /// after its last prompt, and gives back Larsal's earlier state. Tests
    /// replace it with a fake window service (INT-04 T48, R2-2).
    static var raise: () -> () -> Void = { PasskeyFront.system(.shared).raise() }
    /// M06-35: whether a security key challenge waits for a touch now
    /// (Rust's flag). Tests replace it (APP-06 T72).
    static var keyWaits: () -> Bool = { securityKeyWaits() }
    private(set) static var shown: BrowserVerify?
    /// The prompt answered or cancelled here (the request's id and the
    /// prompt's kind): its question may still show in Rust for a moment and
    /// never opens the panel again; the request's next prompt (the verify
    /// panel after MI04-01's Replace, the same id) does.
    private static var ended: (id: UInt64, kind: String)?
    /// The request raised for, its session, and what gives its earlier
    /// state back (R3-2).
    private struct Raised {
        let id: UInt64
        let session: Session
        let back: () -> Void
    }
    private static var raised: Raised?
    private static var locks: NSObjectProtocol?

    /// `ask`: a prompt of a passkey request (`verify`, `notice`,
    /// `overwrite`, `pick` or `group`), or `nil` when none shows; `turn`:
    /// the request whose turn Rust holds. When neither names the request
    /// raised for, its last prompt ended: Larsal's earlier state comes
    /// back, once. Only the request's own session says so: another
    /// window's read of its dialogs leaves the request alone.
    static func show(_ ask: BrowserQuestion?, turn: UInt64?, window: MainWindowModel) {
        if let raised, raised.session === window.session, raised.id != turn, raised.id != ask?.id {
            self.raised = nil
            close()
            raised.back()
        }
        guard let ask else {
            if shown?.session === window.session { close() }
            return
        }
        if let ended, ended.id == ask.id, ended.kind == ask.kind { return }
        if let panel = shown, panel.id == ask.id, panel.kind == ask.kind {
            panel.update(ask)
            return
        }
        close()
        let session = window.session
        guard let vault = session.vaults().first(where: { $0.id == ask.vault && !$0.locked }) else {
            switch ask.kind {
            case "verify": session.answerBrowserVerify(id: ask.id, password: nil)
            case "pick": session.answerBrowserPick(id: ask.id, vault: nil)
            default: session.answerBrowserQuestion(id: ask.id, yes: false)
            }
            return
        }
        let panel = BrowserVerify(id: ask.id, session: session, vault: vault, ask: ask)
        shown = panel
        let id = ask.id
        let center = NotificationCenter.default
        locks = center.addObserver(forName: .appLockedEverything, object: session, queue: nil) { _ in
            MainActor.assumeIsolated { cancel(id) }
        }
        // R3-2: raised once for the request, as its first prompt shows.
        if raised == nil { raised = Raised(id: id, session: session, back: raise()) }
        present(panel)
    }

    /// Cancel, Escape, a close or a lock of everything (APP-06.27): Rust
    /// gets the cancel; a panel that is busy closes, and Rust's answer to
    /// the request follows its check.
    static func cancel(_ id: UInt64) {
        guard let panel = shown, panel.id == id else { return }
        switch panel.kind {
        case "verify":
            ended = (id, panel.kind)
            panel.session.answerBrowserVerify(id: id, password: nil)
            close()
        case "pick": pick(id, vault: nil)
        default: answer(id, yes: false)
        }
    }

    /// MI04-02's, MI04-01's or the group question's answer: Rust gets it
    /// and the panel goes.
    static func answer(_ id: UInt64, yes: Bool) {
        guard let panel = shown, panel.id == id, !["verify", "pick"].contains(panel.kind) else { return }
        ended = (id, panel.kind)
        panel.session.answerBrowserQuestion(id: id, yes: yes)
        close()
    }

    /// The vault picker's answer: Rust gets it and the panel goes.
    static func pick(_ id: UInt64, vault: UInt64?) {
        guard let panel = shown, panel.id == id, panel.kind == "pick" else { return }
        ended = (id, panel.kind)
        panel.session.answerBrowserPick(id: id, vault: vault)
        close()
    }

    /// The panel goes with whatever was typed in it (APP-06.5). Larsal's
    /// earlier state comes back only after the request's last prompt (R3-2).
    static func close() {
        guard let panel = shown else { return }
        shown = nil
        if let locks { NotificationCenter.default.removeObserver(locks) }
        locks = nil
        panel.password = ""
        panel.reveal = false
        present(nil)
    }
}

/// The passkey panel's window, as the bridge's unlock panel's (W-17):
/// centred on the active screen, alone at the floating level (INT-04.28);
/// never in a hidden launch.
enum BrowserVerifyPanel {
    private static var shown: AutoTypePanel?

    /// The panel's content: the verify use (proposed frame
    /// `e7-s5-verify-panel`), or MI04-02, MI04-01, E7-S4's vault picker or
    /// group question alone (frames `e7-s5-exclude-notice`,
    /// `e7-s5-overwrite-question`, `e7-s4-vault-picker`,
    /// `e7-s4-group-question`; R3-5).
    @MainActor
    @ViewBuilder
    static func view(_ model: BrowserVerify) -> some View {
        if model.kind == "verify" {
            BrowserVerifyView(model: model)
                .frame(width: 446)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            Group {
                if model.kind == "pick" {
                    BrowserPickDialog(ask: model.ask, answer: model.pick)
                } else {
                    BrowserQuestionDialog(ask: model.ask, answer: model.answer)
                }
            }
            .padding(16)
            .background(Tok.ground)
            .fixedSize()
            .onExitCommand { model.cancel() }
        }
    }

    /// `BrowserVerifies`' presenter: shows `model`, or hides with `nil`.
    @MainActor
    static func present(_ model: BrowserVerify?) {
        shown?.orderOut(nil)
        shown = nil
        guard let model, !launchHidden() else { return }
        let host = NSHostingView(rootView: view(model))
        let panel = AutoTypePanel(
            contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered,
            defer: false)
        panel.contentView = host
        panel.title = model.kind == "verify" ? "Confirm it's you" : "Larsal"
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        // APP-10.1: protected before it shows, unless capture is allowed.
        ScreenProtection.shared.adopt(panel)
        panel.center()
        // Larsal became active once for the request (PasskeyFront.raise, R3-2,
        // R3-3): only the panel comes to the front.
        panel.makeKeyAndOrderFront(nil)
        shown = panel
    }
}

/// APP-06.31's look: the purpose line, the vault tile, M06-41 in UL-TITLE's
/// place, the vault's path, UL-PW with its error line, and Cancel left of
/// M06-42. No key file row, no security key row, no Touch ID, no switcher,
/// no blank-password link.
struct BrowserVerifyView: View {
    @Bindable var model: BrowserVerify
    @FocusState private var focused: Bool
    @State private var shownFocus = false

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 0) {
                Text(verbatim: model.purpose)
                    .font(.sans(13))
                    .foregroundStyle(Tok.muted)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 16)
                Tile(color: model.vault.tileColor, glyph: model.vault.tileGlyph, size: 64)
                Text(verbatim: "Confirm it's you")
                    .font(.sans(22, .semibold))
                    .frame(height: 28)
                    .padding(.top, 18)
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: model.vault.path)
                    .font(.sans(13))
                    .foregroundStyle(Tok.muted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(height: 20)
                    .padding(.top, 4)
                // R2-4: while Rust checks, the form is disabled and drawn at
                // .55, as the proposal frame `e7-s5-verify-panel-busy`; its
                // buttons are not dimmed again.
                form.disabled(model.busy).dimmed(model.busy)
            }
            .frame(width: 380)
            .padding(.horizontal, 25)
            .padding(.top, 23)
            .padding(.bottom, 23)
            .background(Tok.surface, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Tok.border))
            .padding(8)
        }
        .background(Tok.ground)
        .foregroundStyle(Tok.text)
        .onAppear { focusPassword() }
        .onChange(of: model.error) { _, now in
            // APP-06.31: after a try the focus is in UL-PW.
            if now != nil { focusPassword() }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 0) {
                Text(verbatim: "Password").font(.sans(13, .medium)).frame(height: 18).padding(.bottom, 6)
                passwordField.capsLockNote(focused: passwordFocused, error: model.error != nil)
                if model.busy && model.touchWaits {
                    // M06-35 (APP-06.15): grey, in UL-ERR's place.
                    Text(verbatim: "Waiting for a touch on the security key…")
                        .font(.sans(13)).foregroundStyle(Tok.muted).padding(.top, 8)
                        .accessibilityAddTraits(.updatesFrequently)
                } else if let error = model.error {
                    HStack(alignment: .top, spacing: 6) {
                        Glyph(name: "warning-circle").padding(.top, 1)
                        Text(verbatim: error).lineBox(13, 18).fixedSize(horizontal: false, vertical: true)
                            .accessibilityAddTraits(.updatesFrequently)
                    }
                    .font(.sans(13))
                    .foregroundStyle(Tok.negative)
                    .padding(.top, 8)
                }
            }
            HStack(spacing: 8) {
                Button("Cancel") { model.cancel() }.buttonStyle(Btn(size: .huge)).keyboardShortcut(.cancelAction)
                // M06-42 in UL-GO's place; it keeps its word while Rust checks.
                Button {
                    model.confirm()
                } label: {
                    Text(verbatim: "Confirm")
                }
                .buttonStyle(Btn(kind: .primary, size: .huge, wide: true))
            }
        }
        .padding(.top, 24)
    }

    /// UL-PW: a secure field (APP-06.5, APP-10.9), with Show.
    private var passwordField: some View {
        let bad = model.error != nil
        let lit = passwordFocused
        return HStack(spacing: 8) {
            Glyph(name: "key").foregroundStyle(Tok.muted)
            if model.reveal {
                ShownPasswordField(text: $model.password, focused: $shownFocus) { model.confirm() }
            } else {
                SecureField("", text: $model.password, prompt: Text(verbatim: "Password").foregroundStyle(Tok.muted))
                    .textFieldStyle(.plain)
                    .font(.sans(15))
                    .autocorrectionDisabled()
                    .focused($focused)
                    .onSubmit { model.confirm() }
                    .accessibilityLabel(Text(verbatim: "Password"))
            }
            IconButton(
                glyph: model.reveal ? "eye-slash" : "eye", label: model.reveal ? "Hide password" : "Show password"
            ) {
                let had = passwordFocused
                model.reveal.toggle()
                if had { focusPassword() }
            }
            .keyboardShortcut("h", modifiers: .control)
        }
        .padding(.leading, 12)
        .padding(.trailing, 6)
        .frame(height: 44)
        .background(Tok.field, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(bad ? Tok.negative : lit ? Tok.accent : Tok.control))
        .background(
            RoundedRectangle(cornerRadius: 13).fill(bad ? Tok.negBg : lit ? Tok.accentSoft : .clear).padding(-3)
        )
    }

    private var passwordFocused: Bool { model.reveal ? shownFocus : focused }

    private func focusPassword() {
        focused = !model.reveal
        shownFocus = model.reveal
    }
}
