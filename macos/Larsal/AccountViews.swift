import AppKit
import LarsalCore
import SwiftUI

/// E17-S4's words beside the cards' (proposed-cards.md has the new ones).
enum AccountWords {
    /// A value in two lines: the first `count` groups, then the rest (mockup `s8lines`).
    static func lines(_ text: String, _ count: Int) -> String {
        let groups = text.split(separator: " ")
        guard groups.count > count else { return text }
        return groups.prefix(count).joined(separator: " ") + "\n" + groups.dropFirst(count).joined(separator: " ")
    }

    /// MSG-ACCOUNT-ADD-MAC's last sentence, counted down from the bridge's
    /// time left: the card's words at 15 minutes, then the minutes left.
    static func minutes(_ leftMs: UInt64) -> String {
        let minutes = max(1, Int((leftMs + 59_999) / 60_000))
        if minutes >= 15 { return "It works for 15 minutes." }
        return minutes == 1 ? "It works for 1 more minute." : "It works for \(minutes) more minutes."
    }
}

/// The account sheets over Settings (mockup `.scrim`), with Add a server's.
struct SyncSheets: View {
    let model: LarsalSettingsModel

    var body: some View {
        if let add = model.addServer {
            ZStack(alignment: .top) {
                Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
                AddServerCard(model: add) { model.addServer = nil }.padding(.top, 52)
            }
        } else if let account = model.account {
            ZStack(alignment: .top) {
                Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
                AccountSheet(model: account).padding(.top, 52)
            }
        } else if let page = model.accountPage, let server = model.session.syncServers().first, page.asks {
            ZStack(alignment: .top) {
                Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
                Group {
                    if let confirm = page.confirm {
                        AccountConfirmCard(page: page, address: server, confirm: confirm)
                    } else if let notice = page.notice {
                        NoticeCard(text: notice) { page.notice = nil }
                    }
                }
                .padding(.top, 52)
            }
        }
    }

    /// Escape: Add a server closes; an account sheet cancels (a request ends on
    /// both Macs), but not on the kit or while Create Account runs (R3-1); `true` when taken.
    static func escape(_ model: LarsalSettingsModel) -> Bool {
        if model.addServer != nil {
            model.addServer = nil
            return true
        }
        if let page = model.accountPage, page.asks {
            page.confirm = nil
            page.notice = nil
            return true
        }
        guard let account = model.account else { return false }
        if case .message = account.step { account.messageDone() } else { account.cancel() }
        return true
    }

    /// The settings window closes: the sheet is left (SYN-05.5, R3-1, R3-3).
    static func closed(_ model: LarsalSettingsModel) {
        model.account?.leave()
    }
}

/// One account sheet, by the request's step (frames e16-s8-account to e16-s8-compare-mac).
struct AccountSheet: View {
    @Bindable var model: AccountModel

    var body: some View {
        Group {
            switch model.step {
            case .choice: AccountChoiceCard(model: model)
            case .signUp: SignUpCard(model: model)
            case .kit: KitCard(model: model)
            case .code: NewMacCodeCard(model: model)
            case .kitEntry: KitEntryCard(model: model)
            case .addMac: AddMacCard(model: model)
            case .waiting: WaitingCard(model: model)
            case .compare(let digits): CompareCard(model: model, digits: digits)
            case .unlock: AccountUnlockCard(model: model)
            case .message(let message): SyncAlertCard(message: message) { model.messageDone($0) }
            }
        }
        // R2-3, R3-1: a lock of everything or a quit leaves the sheet at once, always.
        .onReceive(model.center.publisher(for: .appLockedEverything, object: model.session)) { _ in model.leave() }
        .onReceive(model.center.publisher(for: NSApplication.willTerminateNotification)) { _ in model.leave() }
        .task(id: model.polling) {
            // About once a second while the other Mac can change the request.
            while model.polling && model.polls && !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { return }
                await model.poll()
            }
        }
    }
}

/// e16-s8-account (mockup `accountDlg`).
struct AccountChoiceCard: View {
    @Bindable var model: AccountModel

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "user-circle", title: "Your account on \(SyncWords.shown(model.address))",
            text: "An account needs no email address."
        ) {
            DialogBody {
                VStack(spacing: 8) {
                    Choice(
                        isOn: model.choice == .create, title: "Create an account",
                        note: "For your first Mac on this server. Larsal makes a Recovery Kit for it."
                    ) { model.choice = .create }
                    Choice(
                        isOn: model.choice == .join, title: "Add this Mac to your account",
                        note: "Type the code that Add a Mac shows on one of your other Macs."
                    ) { model.choice = .join }
                    Choice(
                        isOn: model.choice == .kit, title: "Use your Recovery Kit",
                        note: "When none of your other Macs is at hand."
                    ) { model.choice = .kit }
                }
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true, action: model.cancel)
            SheetButton(title: "Continue", kind: .primary, action: model.proceed)
        }
    }
}

/// e16-s8-sign-up (mockup `signUpDlg`): the wizard's fields, in Rust from the
/// first keystroke (LD-546).
struct SignUpCard: View {
    @Bindable var model: AccountModel
    @State private var passwordFocused = false
    @State private var repeatFocused = false

    var body: some View {
        let rating = model.check.rating
        let mismatch = model.repeatLength > 0 && !model.check.matches
        DialogCard(
            tint: "cyan", glyph: "user-circle", title: "Create an account",
            text: "You type the account password on each new Mac. It never leaves your Macs, and nobody can reset it."
        ) {
            DialogBody {
                Lab(title: "Account password", small: rating.map { "· \($0.level), about \($0.bits) bits" })
                BigInput(focused: passwordFocused, bad: false) {
                    SecretField(
                        shown: model.shown, dots: model.passwordLength, label: "Account password", turn: model.turn,
                        focused: $passwordFocused, typed: model.passwordTyped)
                    IconButton(
                        glyph: model.shown == nil ? "eye" : "eye-slash",
                        label: model.shown == nil ? "Show password" : "Hide password", action: model.toggleShow
                    )
                    .keyboardShortcut("h", modifiers: .control)
                    IconButton(glyph: "password", label: "Generate", action: model.generate)
                }
                .capsLockNote(focused: passwordFocused)
                Meter(rating: rating).padding(.top, 8)
                Help(text: "At least 8 characters.")
                Lab(title: "Repeat it").padding(.top, 16)
                BigInput(focused: repeatFocused, bad: mismatch) {
                    SecretField(
                        shown: nil, dots: model.repeatLength, label: "Repeat it", turn: model.turn,
                        focused: $repeatFocused, typed: model.repeatTyped)
                    if model.check.matches {
                        Glyph(name: "check-circle", size: 18, fill: true).foregroundStyle(Tok.positive)
                            .padding(.trailing, 6)
                            .accessibilityLabel(Text(verbatim: "The passwords match"))
                    }
                }
                if mismatch {
                    // M07-20's words, as the wizard's pair.
                    Text(verbatim: "The two passwords are different.")
                        .font(.sans(12)).foregroundStyle(Tok.negative).frame(height: 16).padding(.top, 6)
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }
        } foot: {
            // R3-1: Cancel is off while Create Account runs, as Create Account is.
            SheetButton(title: "Cancel", cancel: true, action: model.cancel).disabled(model.busy)
            SheetButton(title: "Create Account", kind: .primary) { Task { await model.create() } }
                .disabled(model.busy || !(model.check.longEnough && model.check.matches))
        }
        .onAppear { passwordFocused = true }
    }
}

/// The big code (mockup `s8big`): the detail pane's one-time code size.
struct BigCode: View {
    let text: String

    var body: some View {
        FixedText(text: text, mono: true, size: 28, line: 34, weight: .medium, kern: 1.12, center: true)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
    }
}

/// e16-s8-add-mac (mockup `addMacDlg`): MSG-ACCOUNT-ADD-MAC on the Mac that
/// approves, counted down from the bridge's time left.
struct AddMacCard: View {
    let model: AccountModel

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "desktop", title: "Add a Mac",
            text: "On the new Mac, add this server and type this code:"
        ) {
            DialogBody {
                if let code = model.code {
                    BigCode(text: AccountWords.lines(code, 4))
                    Text(verbatim: AccountWords.minutes(model.leftMs))
                        .foregroundStyle(Tok.muted).lineBox(14, 20).padding(.top, 10).padding(.bottom, 16)
                        .accessibilityAddTraits(.updatesFrequently)
                }
                Panel(rows: [
                    AnyView(Fld(label: "Server") { Text(verbatim: SyncWords.shown(model.address)).font(.mono(14)) }),
                    AnyView(
                        Fld(label: "Certificate") {
                            Text(verbatim: AccountWords.lines(model.fingerprint, 4)).font(.mono(14)).lineBox(14, 20)
                                .fixedSize(horizontal: false, vertical: true)
                        }),
                ])
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true, action: model.cancel)
        }
    }
}

/// e16-s8-new-mac-code (mockup `newMacDlg`): the code goes to Rust as it is
/// typed (R2-3).
struct NewMacCodeCard: View {
    let model: AccountModel
    /// The frame's demo code in the field; the app's field starts empty.
    var start = ""

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "desktop", title: "Add this Mac to your account",
            text: "Type the code that Add a Mac shows on your other Mac."
        ) {
            DialogBody {
                Lab(title: "Code")
                InputBox {
                    Glyph(name: "key").foregroundStyle(Tok.muted)
                    TypedField(label: "Code", start: start, typed: model.codeTyped).disabled(model.busy)
                }
                Help(text: "It works once, for 15 minutes.")
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true, action: model.cancel)
            SheetButton(title: "Continue", kind: .primary) { Task { await model.join() } }
                .disabled(model.busy || !model.hasCode)
        }
    }
}

/// Use your Recovery Kit: the kit typed (no frame; proposed words), to Rust
/// as it is typed (R2-3).
struct KitEntryCard: View {
    let model: AccountModel

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "identification-card", title: "Use your Recovery Kit",
            text: "Type the six lines of your Recovery Kit as they are printed."
        ) {
            DialogBody {
                Lab(title: "Recovery Kit")
                TypedKit(label: "Recovery Kit", typed: model.kitTyped)
                    .disabled(model.busy)
                    .padding(8).frame(height: 132)
                    .background(Tok.field, in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Tok.control))
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true, action: model.cancel)
            SheetButton(title: "Continue", kind: .primary) { Task { await model.recover() } }
                .disabled(model.busy || !model.hasKit)
        }
    }
}

/// e16-s8-compare-mac (mockup `cmpDlg`): MSG-CODE-COMPARE. Codes differ and
/// Codes match, neither the default: Return does nothing (SYN-05 T07);
/// Escape and closing the sheet end the request on both Macs.
struct CompareCard: View {
    let model: AccountModel
    let digits: String

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "shield-check",
            title: model.approving ? "Approve the new Mac" : "Add this Mac to your account",
            text: "Check that the other screen shows the same code:"
        ) {
            DialogBody { BigCode(text: digits) }
        } foot: {
            SheetButton(title: "Codes differ") { Task { await model.answer(match: false) } }
            SheetButton(title: "Codes match") { Task { await model.answer(match: true) } }
        }
    }
}

/// e16-s8-account-unlock (mockup `acctCard`): the unlock screen's form for
/// the account password, in Rust from the first keystroke (LD-546).
struct AccountUnlockCard: View {
    @Bindable var model: AccountModel
    @State private var focused = false
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        VStack(spacing: 0) {
            Text(verbatim: "Larsal needs your account password to finish adding this Mac.")
                .font(.sans(13)).foregroundStyle(Tok.muted).padding(.bottom, 16)
                .fixedSize(horizontal: false, vertical: true)
            Tile(color: Tok.tileColor("cyan"), glyph: "user-circle", size: 64)
            Text(verbatim: "Your account").font(.sans(22, .semibold)).frame(height: 28).padding(.top, 18)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: SyncWords.shown(model.address)).font(.sans(13)).foregroundStyle(Tok.muted)
                .frame(height: 20).padding(.top, 4)
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 0) {
                    Lab(title: "Account password")
                    BigInput(focused: focused, bad: false) {
                        Glyph(name: "key").foregroundStyle(Tok.muted)
                        if let shown = model.shown {
                            SecretField(
                                shown: shown, label: "Account password", turn: model.turn, focused: $focused,
                                typed: model.passwordTyped)
                        } else {
                            MaskedPasswordField(
                                dots: 0, focused: $focused, label: "Account password", empty: "Account password",
                                typed: model.passwordTyped
                            )
                            .id(model.turn)
                        }
                        IconButton(
                            glyph: model.shown == nil ? "eye" : "eye-slash",
                            label: model.shown == nil ? "Show password" : "Hide password", action: model.toggleShow
                        )
                        .keyboardShortcut("h", modifiers: .control)
                    }
                }
                HStack(spacing: 8) {
                    Button("Cancel", action: model.cancel).buttonStyle(Btn(size: .huge, wide: true))
                        .keyboardShortcut(.cancelAction)
                    Button("Unlock") { Task { await model.unlock() } }
                        .buttonStyle(Btn(kind: .primary, size: .huge, wide: true))
                        .keyboardShortcut(.defaultAction)
                        // R2-5: off under 8 characters, as Create Account.
                        .disabled(model.busy || !model.check.longEnough)
                }
            }
            .padding(.top, 24)
        }
        .frame(width: 380)
        .padding(.horizontal, 25)
        .padding(.vertical, 23)
        .background(Tok.dialog, in: RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .background {
            let dark = scheme == .dark
            BoxShadow(radius: 12, drop: dark ? 16 : 12, blur: dark ? 40 : 32, alpha: dark ? 0.6 : 0.16)
            RoundedRectangle(cornerRadius: 13)
                .strokeBorder(dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06))
                .padding(-1)
        }
        .onAppear { focused = true }
    }
}
