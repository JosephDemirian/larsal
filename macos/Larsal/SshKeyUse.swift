import AppKit
import LarsalCore
import SwiftUI

/// The question of Larsal's SSH agent while it shows (INT-06.E24.19): its
/// words from Rust, never a key or the data to sign (AGENTS rule 4).
struct SshAsk: Equatable {
    let question: SshQuestion
    /// When it showed: the one-second guard counts from here.
    let shown: Date
    /// The allow chosen, waiting for the vault password (ruling (3)); `nil` while the buttons show.
    var verifying: SshChoice?
    /// The focused button: Deny, the default, until Tab moves it.
    var focus = SshChoice.deny
    /// Keys held from before the guard opened, until each is released.
    var blocked: Set<UInt16> = []
    /// The focused allow whose Space went down with the guard open.
    var pressing: SshChoice?

    /// INT-06.E24.19's guard: one second after showing, no key held from before.
    func open(at now: Date) -> Bool { now.timeIntervalSince(shown) >= 1 && blocked.isEmpty }

    /// The button after (or before) `choice` in Tab order, round the ends.
    func next(after choice: SshChoice, back: Bool) -> SshChoice {
        let order = choices.map(\.choice)
        let index = order.firstIndex(of: choice) ?? 0
        return order[(index + (back ? order.count - 1 : 1)) % order.count]
    }

    /// The buttons in the frames' order, Deny first: Allow Until Lock only where Rust offers it (an
    /// ordinary key, a known purpose, a direct connection).
    var choices: [SshPromptButton] {
        switch question.kind {
        case .approval:
            [.init(choice: .deny, title: "Deny"), .init(choice: .allowOnce, title: "Allow Once")]
                + (question.untilLock ? [.init(choice: .allowUntilLock, title: "Allow Until Lock")] : [])
        case .unverified: [.init(choice: .deny, title: "Deny")]
        case .once, .forwarded, .unknown:
            [.init(choice: .deny, title: "Deny"), .init(choice: .allowOnce, title: "Verify and Allow Once")]
        }
    }
}

/// One button of the question.
struct SshPromptButton: Equatable {
    let choice: SshChoice
    let title: String
}

extension MainWindowModel {
    /// Reads Larsal's agent: a new question shows from now; an ended one (answered, its deadline
    /// passed, its client left, its vault locked, a revoke) closes; the ssh-unknown notice shows until closed.
    func refreshSsh() {
        let question = session.sshQuestion()
        if question?.id != sshAsk?.question.id {
            sshAsk = question.map { SshAsk(question: $0, shown: Clock.now()) }
        }
        let notice = session.sshNotice()
        if notice?.id != sshNotice?.id {
            sshNotice = notice
        }
    }

    /// A click, the accessibility press as VoiceOver performs it, or Space's key-up (`sshKey`):
    /// Deny answers at once; an allow with the guard open asks for the vault password next.
    func chooseSsh(_ choice: SshChoice, at now: Date = Clock.now()) {
        guard var ask = sshAsk, ask.verifying == nil else { return }
        guard choice != .deny else { return denySsh() }
        guard ask.open(at: now) else { return }
        ask.verifying = choice
        sshAsk = ask
    }

    /// The window's keys while the buttons show (`SshKeys`); `true`: taken. INT-06.E24.19: "Deny
    /// initially focused/default; Escape denies immediately. No incoming Return/Space used to approve;
    /// allow only deliberate focused activation after key-up and at least 1 second." Return, Enter
    /// and Escape deny; Tab moves the ring; Space on an allow allows on its key-up, the guard open at
    /// key-down and key-up. A repeat never acts and, as a key-down with the guard shut, keeps it shut
    /// until released. Command keys go on to the menus.
    func sshKey(_ event: NSEvent, at now: Date = Clock.now()) -> Bool {
        guard var ask = sshAsk, ask.verifying == nil, [.keyDown, .keyUp].contains(event.type),
            !event.modifierFlags.contains(.command)
        else { return false }
        let key = event.keyCode
        let space = key == 49 && event.modifierFlags.isDisjoint(with: [.shift, .control, .option])
        if event.type == .keyUp {
            ask.blocked.remove(key)
            let allow = space && ask.pressing == ask.focus
            ask.pressing = nil
            sshAsk = ask
            if allow { chooseSsh(ask.focus, at: now) }
            return true
        }
        let open = ask.open(at: now)
        ask.pressing = nil
        if event.isARepeat || !open { ask.blocked.insert(key) }
        let fresh = !event.isARepeat
        if fresh && ([36, 76, 53].contains(key) || (space && ask.focus == .deny)) {  // Return, Enter, Escape
            denySsh()
            return true
        }
        if fresh && key == 48 { ask.focus = ask.next(after: ask.focus, back: event.modifierFlags.contains(.shift)) }
        if fresh && space && open { ask.pressing = ask.focus }
        sshAsk = ask
        return true
    }

    /// The password step's allow (E24-S3b ruling (3)): Rust checks the vault
    /// password the field sent it (`sshPasswordTyped`) through the unlock's
    /// key derivation, off the main thread, and signs only on a match; a
    /// wrong one is Deny. The question closes either way.
    func verifySsh() {
        guard let ask = sshAsk, let choice = ask.verifying else { return }
        sshAsk = nil
        let session = self.session
        let id = ask.question.id
        Task.detached { _ = session.answerSshQuestion(id: id, choice: choice, password: nil) }
    }

    /// Deny, Escape, or the password step's Cancel.
    func denySsh() {
        guard let ask = sshAsk else { return }
        sshAsk = nil
        _ = session.answerSshQuestion(id: ask.question.id, choice: .deny, password: nil)
    }

    /// The ssh-unknown notice's button.
    func closeSshNotice() {
        guard let notice = sshNotice else { return }
        sshNotice = nil
        session.closeSshNotice(id: notice.id)
    }
}

/// `e24Note`: a `.help` line 14 below what is above it.
private struct SshPromptNote: View {
    let text: String
    var top: CGFloat = 14

    var body: some View {
        Text(verbatim: text).font(.sans(12)).foregroundStyle(Tok.muted).lineBox(12, 16)
            .fixedSize(horizontal: false, vertical: true).padding(.top, top)
    }
}

/// `e24Panel`: `.panel` with `padding: 14px 16px`.
private struct SshPromptPanel<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
    }
}

/// Frames `e24-s1-ssh-approval`, `-ssh-once` and `-ssh-forwarded` (and an unknown purpose): the
/// question, its panel, the full fingerprint, the verified code, a Git digest, its note and its
/// buttons, the ring on the focused one as the frames draw it (`sshKey` moves and presses it; no
/// AppKit focus or key equivalent reaches an allow). An allow asks for the vault password next.
struct SshKeyUseDialog: View {
    let window: MainWindowModel
    let ask: SshAsk
    @State private var typing = false

    var body: some View {
        let question = ask.question
        DialogCard(
            tint: "teal", glyph: Self.glyph(question.kind), title: question.heading, text: question.text, width: 600
        ) {
            DialogBody {
                panel(question)
                SshPromptNote(text: question.fingerprint)
                SshPromptNote(text: "Verified code: \(question.code)")
                if let digest = question.digest {
                    SshPromptNote(text: "Git message digest · \(digest)")
                }
                SshPromptNote(text: question.note)
                if ask.verifying != nil {
                    VStack(alignment: .leading, spacing: 0) {
                        Lab(title: "Vault password")
                        InputBox(focused: typing) {
                            SecretField(shown: nil, label: "Vault password", turn: 0, focused: $typing) { text in
                                window.session.sshPasswordTyped(id: question.id, text: text)
                            }
                        }
                        Help(text: "Larsal checks it for this request and keeps no copy.")
                    }
                    .padding(.top, 14)
                }
            }
        } foot: {
            if let verifying = ask.verifying {
                SheetButton(title: "Cancel", cancel: true) { window.denySsh() }
                Button(verifying == .allowUntilLock ? "Allow Until Lock" : "Allow Once") { window.verifySsh() }
                    .buttonStyle(Btn(kind: .primary, size: .large))
            } else {
                ForEach(ask.choices, id: \.title) { button in
                    let primary = button.choice != .deny && button == ask.choices.last
                    Button(button.title) { window.chooseSsh(button.choice) }
                        .buttonStyle(Btn(kind: primary ? .primary : .plain, size: .large))
                        .focusable(false)
                        .overlay {
                            // `outline: 2px solid var(--accent); outline-offset: 2px` round 8-point corners
                            if ask.focus == button.choice {
                                RoundedRectangle(cornerRadius: 12).strokeBorder(Tok.accent, lineWidth: 2).padding(-4)
                            }
                        }
                }
            }
        }
    }

    static func glyph(_ kind: SshQuestionKind) -> String {
        switch kind {
        case .forwarded: "arrows-left-right"
        case .unverified: "warning-circle"
        case .approval, .once, .unknown: "shield-check"
        }
    }

    /// `ssh-approval`: labelled Purpose and Destination; the others: their
    /// lines as Rust words them.
    @ViewBuilder private func panel(_ question: SshQuestion) -> some View {
        SshPromptPanel {
            if question.kind == .approval || question.kind == .unknown {
                ForEach(Array(question.panel.enumerated()), id: \.offset) { index, line in
                    let parts = line.split(separator: ":", maxSplits: 1).map(String.init)
                    Text(verbatim: parts.first ?? line).font(.sans(14, .semibold))
                        .padding(.top, index > 0 ? 10 : 0)
                    Text(verbatim: (parts.count > 1 ? parts[1] : "").trimmingCharacters(in: .whitespaces))
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 4)
                }
            } else {
                ForEach(Array(question.panel.enumerated()), id: \.offset) { _, line in
                    Text(verbatim: line).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

/// The question over the whole window, whatever it shows: the window dims
/// and the sheet drops below the top bar, as a vault's dialogs do.
struct SshKeyUseSheet: View {
    let window: MainWindowModel
    let ask: SshAsk

    var body: some View {
        ZStack(alignment: .top) {
            Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
            SshKeyUseDialog(window: window, ask: ask).padding(.top, 52)
        }
        .background(SshKeys(window: window))
        .onExitCommand { window.denySsh() }
    }
}

/// The window's keys go to the question while it shows (`sshKey`), none to the views under it.
struct SshKeys: NSViewRepresentable {
    let window: MainWindowModel

    func makeNSView(context: Context) -> Taker { Taker() }

    func updateNSView(_ taker: Taker, context: Context) { taker.model = window }

    final class Taker: NSView {
        var model: MainWindowModel?
        private(set) var monitor: Any?

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .keyUp]) { [weak self] event in
                self?.take(event) == true ? nil : event
            }
        }

        /// Whether the question takes `event`, one of this window's keys.
        func take(_ event: NSEvent) -> Bool {
            guard let window, let model, event.windowNumber == window.windowNumber else { return false }
            return model.sshKey(event)
        }
    }
}

/// Frame `e24-s1-ssh-unknown` (INT-06.E24.09, INT-06.E24.29): Larsal did not
/// sign, because macOS could not verify the program asking.
struct SshNoticeDialog: View {
    let window: MainWindowModel
    let notice: SshQuestion

    var body: some View {
        DialogCard(tint: "teal", glyph: "warning-circle", title: notice.heading, text: notice.text, width: 600) {
            DialogBody { SshPromptNote(text: notice.note, top: 0) }
        } foot: {
            SheetButton(title: "Deny", cancel: true) { window.closeSshNotice() }
        }
    }
}

struct SshNoticeSheet: View {
    let window: MainWindowModel
    let notice: SshQuestion

    var body: some View {
        ZStack(alignment: .top) {
            Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
            SshNoticeDialog(window: window, notice: notice).padding(.top, 52)
        }
        .onExitCommand { window.closeSshNotice() }
    }
}

/// Frame `e24-s1-ssh-revocation` (INT-06.E24.10, INT-06.E24.16): the program
/// approvals of the unlocked vaults, public data only, each with Revoke, and
/// Revoke All. They live in Rust's memory only.
struct SshApprovalsDialog: View {
    let model: LarsalSettingsModel
    let grants: [SshGrant]

    var body: some View {
        DialogCard(
            tint: "teal", glyph: "shield-check", title: "Program approvals",
            text: "Temporary approvals in this unlocked vault.", width: 600
        ) {
            DialogBody {
                if grants.isEmpty {
                    SshPromptNote(text: "No program has an approval now.", top: 0)
                }
                ForEach(Array(grants.enumerated()), id: \.element.id) { index, grant in
                    SshPromptPanel {
                        Text(verbatim: "\(grant.program) · \(grant.title)").font(.sans(14, .semibold))
                        Text(verbatim: "\(grant.purpose) · \(grant.duration)").padding(.top, 4)
                        Text(verbatim: grant.fingerprint).font(.sans(12)).foregroundStyle(Tok.muted).padding(.top, 4)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(verbatim: "Verified program instance · memory only").font(.sans(12))
                            .foregroundStyle(Tok.muted).padding(.top, 4)
                    }
                    .padding(.top, index > 0 ? 14 : 0)
                    HStack(spacing: 8) {
                        Button("Revoke") { model.revokeApproval(grant.id) }.buttonStyle(Btn(size: .large))
                        if index == grants.count - 1 {
                            Button("Revoke All") { model.revokeAllApprovals() }.buttonStyle(Btn(size: .large))
                        }
                    }
                    .padding(.top, 14)
                }
                SshPromptNote(
                    text: "Revoke stops pending use too. Lock, program restart and key changes remove these approvals.")
            }
        } foot: {
            SheetButton(title: "Done", kind: .primary) { model.approvals = nil }
        }
    }
}

struct SshApprovalsSheet: View {
    let model: LarsalSettingsModel
    let grants: [SshGrant]

    var body: some View {
        ZStack(alignment: .top) {
            Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
            SshApprovalsDialog(model: model, grants: grants).padding(.top, 52)
        }
    }
}

/// E24-S3b ruling (2): sleep and a user switch end every program approval in
/// Rust at once, whatever the lock settings say; a quit ends them in
/// `AppDelegate.applicationWillTerminate`.
final class SshEvents {
    // Touched in init and deinit only.
    nonisolated(unsafe) private var tokens: [any NSObjectProtocol] = []
    private let center: NotificationCenter

    init(session: Session, center: NotificationCenter = NSWorkspace.shared.notificationCenter) {
        self.center = center
        let sleep = NSWorkspace.willSleepNotification
        let away = NSWorkspace.sessionDidResignActiveNotification
        tokens = [
            center.addObserver(forName: sleep, object: nil, queue: nil) { _ in session.sshEvent(event: .sleep) },
            center.addObserver(forName: away, object: nil, queue: nil) { _ in session.sshEvent(event: .userSwitch) },
        ]
    }

    deinit {
        for token in tokens { center.removeObserver(token) }
    }
}
