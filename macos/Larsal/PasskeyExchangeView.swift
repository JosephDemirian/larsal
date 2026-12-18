import AppKit
import LarsalCore
import SwiftUI

/// How a transfer ended.
enum ExchangeEnd: Equatable {
    /// Saved in the vault (INT-04.E24.18).
    case imported(ImportDone)
    /// Handed to the other app; its own result is the receiver's (INT-04.E24.19).
    case sent(Int)
    /// The OS call failed after the custody boundary: the result is unknown (INT-04.E24.21).
    case uncertain
    /// The chooser was cancelled before the custody boundary: nothing left Larsal (INT-04.E24.21, .25).
    case cancelled
}

/// The frames' words (design/option-a/proposals.html `E24_FRAMES`); the long notes on several lines.
enum ExchangeWords {
    static let moveNote = """
        Requires macOS 26 or later. The receiving provider can use and retain transferred credentials.
        """
    static let reviewNote = """
        The system will identify the receiving app. A changed recipient or selection needs a new review. \
        The source copies remain.
        """
    static let importNote = """
        A credential ID with a different key stops the whole selected import. \
        Existing entries are never overwritten.
        """
    static let progressNote = """
        After credentials reach the other app, Cancel or locking Larsal cannot recall them. \
        Check the receiving app if the result is uncertain.
        """
    static let savedNote = "Check sign-in at each site. Copies may still exist in the source provider."
    static let errorNote = """
        The selected data is invalid, conflicts with an existing credential, or uses unsupported state. \
        Review the source and try again.
        """
    static let unavailableNote = """
        This state transfers nothing. Protected import and export remain required on supported systems; \
        there is no readable private-key file fallback.
        """
    /// R4-2: what an export sends besides the key, named before consent (the review frame keeps the mockup's words).
    static let sentNote = """
        Each passkey goes with its user name and display name as stored. A title the vault hides goes as \
        ‹RP ID› (Passkey).
        """

    static func plural(_ count: Int, _ word: String) -> String { "\(count) \(word)\(count == 1 ? "" : "s")" }
}

/// `e24Button(text, primary, focus)`: the ring is the frames' `outline` on the default button.
struct ExchangeButton: View {
    let title: String
    var primary = false
    var ring = false
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .buttonStyle(Btn(kind: primary ? .primary : .plain, size: .large))
            .overlay {
                if ring { RoundedRectangle(cornerRadius: 12).strokeBorder(Tok.accent, lineWidth: 2).padding(-4) }
            }
    }
}

/// A passkey's line, "‹lead› · ‹account›‹more›": the account as the mask while Mask User Names is on, read
/// "hidden" (R4-7, LD-219 (1)); an empty one stays empty.
struct ExchangeLine: View {
    let lead: String
    let account: String
    var more = ""
    @Environment(\.maskUserNames) private var mask

    var body: some View {
        if mask && !account.isEmpty {
            Masked.line(site: lead, more: more)
        } else {
            Text(verbatim: "\(lead) · \(account)\(more)")
        }
    }
}

/// R4-8: a review's panel. Up to 12 lines it is as the frames draw it; a longer one scrolls in a box of 300
/// points, so the sheet's buttons stay on the screen.
struct ExchangeList<Content: View>: View {
    let lines: Int
    @ViewBuilder let content: Content

    var body: some View {
        if lines <= 12 {
            SshPromptPanel { content }
        } else {
            ScrollView {
                SshPromptPanel { LazyVStack(alignment: .leading, spacing: 0) { content } }
            }
            .frame(height: 300)
        }
    }
}

/// `dlg('--teal', icon, title, text, body, foot, 'wide')` at the frames' 600 points.
struct ExchangeCard<Content: View, Foot: View>: View {
    let glyph: String
    let title: String
    let text: String
    @ViewBuilder let content: Content
    @ViewBuilder let foot: Foot

    var body: some View {
        DialogCard(tint: "teal", glyph: glyph, title: title, text: text, width: 600) {
            DialogBody { content }
        } foot: {
            foot
        }
    }
}

/// The frames `e24-s1-exchange`, `-exchange-review`, `-exchange-duplicates`, `-exchange-progress`,
/// `-exchange-complete`, `-exchange-error` and `-exchange-unavailable`, and the verify step between a review and
/// its transfer. Cancel is the default (INT-04.E24.14): the ring is on it, and Return presses it.
struct PasskeyExchangeView: View {
    @Bindable var model: PasskeyExchange
    @State private var typing = false

    var body: some View {
        Group {
            switch model.step {
            case .start: start
            case .review(let review): exportReview(review)
            case .verify: verify
            case .importReview(let review): importReview(review)
            case .progress: progress
            case .complete(let end): complete(end)
            case .error: error
            case .unavailable: unavailable
            }
        }
        .background {
            Button("") { model.returnKey() }.keyboardShortcut(.defaultAction).opacity(0).accessibilityHidden(true)
        }
        .environment(\.maskUserNames, model.maskUserNames)
    }

    private func stop(_ title: String = "Cancel") -> some View {
        ExchangeButton(title: title, ring: true) { PasskeyExchanges.close() }.keyboardShortcut(.cancelAction)
    }

    private var done: some View {
        ExchangeButton(title: "Done", primary: true, ring: true) { PasskeyExchanges.close() }
            .keyboardShortcut(.cancelAction)
    }

    private func account(_ row: ExchangeRow) -> some View {
        SshPromptPanel {
            ExchangeLine(lead: row.title, account: row.account).font(.sans(14, .semibold))
            Text(verbatim: "\(row.site) · \(row.place)").font(.sans(12)).foregroundStyle(Tok.muted).padding(.top, 6)
        }
    }

    private var start: some View {
        ExchangeCard(
            glyph: "arrows-left-right", title: "Move passkeys",
            text: "Exchange selected passkeys with another credential provider."
        ) {
            if let row = model.first { account(row) }
            HStack(spacing: 8) {
                ExchangeButton(title: "Import from Another Provider…") { model.waitForImport() }
                ExchangeButton(title: "Export Selected Passkeys…", primary: true) { model.reviewExport() }
                    .disabled(model.first == nil)
            }
            .padding(.top, model.first == nil ? 0 : 14)
            SshPromptNote(text: ExchangeWords.moveNote)
        } foot: {
            done
        }
    }

    private func exportReview(_ review: ExportReview) -> some View {
        let count = ExchangeWords.plural(review.ready.count, "selected passkey")
        let excluded = review.deviceBound.count + review.notExportable.count
        let lines = 1 + review.ready.count + excluded + (review.notSelected.isEmpty ? 0 : 1 + review.notSelected.count)
        return ExchangeCard(
            glyph: "arrows-left-right", title: "Review passkey transfer",
            text: "Transfer \(count) to the app you choose next."
        ) {
            ExchangeList(lines: lines) {
                Text(verbatim: "Selected").font(.sans(14, .semibold))
                ForEach(review.ready, id: \.entry) {
                    ExchangeLine(lead: $0.site, account: $0.account).padding(.top, 4)
                }
                // INT-04.E24.19: each exclusion named before consent.
                ForEach(review.deviceBound, id: \.entry) {
                    ExchangeLine(lead: $0.site, account: $0.account, more: " · device-bound, not transferred")
                        .padding(.top, 4)
                }
                ForEach(review.notExportable, id: \.entry) {
                    ExchangeLine(lead: $0.site, account: $0.account, more: " · cannot be exported, not transferred")
                        .padding(.top, 4)
                }
                if !review.notSelected.isEmpty {
                    Text(verbatim: "Not selected").font(.sans(14, .semibold)).padding(.top, 10)
                    ForEach(review.notSelected, id: \.entry) {
                        Text(verbatim: "\($0.site) · no credential transferred").font(.sans(12))
                            .foregroundStyle(Tok.muted).padding(.top, 4)
                    }
                }
            }
            SshPromptNote(text: ExchangeWords.reviewNote)
        } foot: {
            stop()
            ExchangeButton(title: "Verify and Choose Provider…", primary: true) { model.askVerification() }
                .disabled(review.ready.isEmpty)
        }
    }

    private var verify: some View {
        ExchangeCard(
            glyph: "shield-check", title: "Confirm it's you",
            text: "Enter the password of \(model.vaultName) for this transfer."
        ) {
            VStack(alignment: .leading, spacing: 0) {
                Lab(title: "Vault password")
                InputBox(focused: typing) {
                    SecretField(shown: nil, label: "Vault password", turn: 0, focused: $typing) { model.password = $0 }
                }
                if let problem = model.problem {
                    Text(verbatim: problem).font(.sans(12)).foregroundStyle(Tok.negative).padding(.top, 6)
                }
            }
            if case .verify(false) = model.step {
                SshPromptNote(text: ExchangeWords.sentNote)
            }
        } foot: {
            stop()
            ExchangeButton(title: "Confirm", primary: true) { Task { await model.confirm() } }
                .disabled(model.working)
        }
    }

    private func importReview(_ review: ImportReview) -> some View {
        let count = ExchangeWords.plural(Int(review.new), "new passkey")
        let lines = 4 + (review.held.isEmpty ? 0 : 1 + review.held.count)
        return ExchangeCard(glyph: "files", title: "Review import", text: "Choose the destination for \(count).") {
            VStack(alignment: .leading, spacing: 0) {
                Lab(title: "Save in")
                ChoicePicker(
                    title: "Save in", items: model.places.map { ($0.id, $0.name) }, selected: model.place, enabled: true
                ) { model.place = $0 }
            }
            .padding(.top, 14)
            ExchangeList(lines: lines) {
                Text(verbatim: "\(count) · ready for review")
                if review.duplicates > 0 {
                    let kept = review.duplicates == 1 ? "1 exact duplicate" : "\(review.duplicates) exact duplicates"
                    Text(verbatim: "\(kept) · existing entry kept").padding(.top, 4)
                }
                if review.others > 0 {
                    let others = ExchangeWords.plural(Int(review.others), "other credential")
                    Text(verbatim: "\(others) · not imported").padding(.top, 4)
                }
                if review.unsupported > 0 {
                    let blocked = ExchangeWords.plural(Int(review.unsupported), "passkey")
                    Text(verbatim: "\(blocked) with unsupported state · not imported").padding(.top, 4)
                }
                // R4-1 (a): each new passkey whose account name stays in the passkey only, named before Confirm.
                if !review.held.isEmpty {
                    let held = ExchangeWords.plural(review.held.count, "passkey")
                    Text(verbatim: "\(held) · user name left empty, the account name kept in the passkey only")
                        .padding(.top, 4)
                    ForEach(Array(review.held.enumerated()), id: \.offset) {
                        Text(verbatim: $0.element).font(.sans(12)).foregroundStyle(Tok.muted).padding(.top, 2)
                    }
                }
            }
            SshPromptNote(text: ExchangeWords.importNote)
        } foot: {
            stop()
            ExchangeButton(title: "Verify and Import", primary: true) { model.askVerification() }
                .disabled(review.new == 0)
        }
    }

    private var progress: some View {
        ExchangeCard(glyph: "clock", title: "Waiting for the other app", text: "The system is handling the transfer.") {
            SshPromptPanel {
                // The frame's progress bar: its label, and its drawn words as the value.
                Text(verbatim: "Transfer in progress · finish time unknown")
                    .accessibilityLabel(Text(verbatim: "Waiting for credential transfer"))
                    .accessibilityValue(Text(verbatim: "Transfer in progress · finish time unknown"))
                    .accessibilityAddTraits(.updatesFrequently)
            }
            SshPromptNote(text: ExchangeWords.progressNote)
        } foot: {
            stop("Cancel Transfer")
        }
    }

    @ViewBuilder
    private func complete(_ end: ExchangeEnd) -> some View {
        switch end {
        case .imported(let saved):
            let count = ExchangeWords.plural(Int(saved.imported), "passkey")
            let kept = ExchangeWords.plural(Int(saved.duplicates), "duplicate")
            let text = "\(count) imported into \(saved.place)."
            ExchangeCard(glyph: "check-circle", title: "Passkeys saved", text: text) {
                if let row = saved.first { account(row) }
                SshPromptNote(text: (saved.duplicates == 0 ? "" : "\(kept) kept unchanged. ") + ExchangeWords.savedNote)
            } foot: {
                done
            }
        case .sent(let count):
            let sent = ExchangeWords.plural(count, "passkey")
            ExchangeCard(glyph: "check-circle", title: "Passkeys sent", text: "\(sent) handed to the app you chose.") {
                SshPromptNote(text: "Check sign-in in the receiving app. The source copies remain.", top: 0)
            } foot: {
                done
            }
        case .uncertain:
            // INT-04.E24.25's fixed words; no frame draws this state.
            ExchangeCard(
                glyph: "warning-circle", title: "Transfer may have reached the other app. Check there.",
                text: "The source copies remain."
            ) {
                SshPromptNote(text: ExchangeWords.progressNote, top: 0)
            } foot: {
                done
            }
        case .cancelled:
            ExchangeCard(
                glyph: "warning-circle", title: "Transfer cancelled before handoff",
                text: "No passkey was transferred."
            ) {
                EmptyView()
            } foot: {
                done
            }
        }
    }

    private var error: some View {
        ExchangeCard(
            glyph: "warning-circle", title: "These credentials could not be imported", text: "Nothing was saved."
        ) {
            SshPromptNote(text: ExchangeWords.errorNote, top: 0)
        } foot: {
            stop()
            ExchangeButton(title: "Review Selection…", primary: true) { model.reviewAgain() }
        }
    }

    private var unavailable: some View {
        ExchangeCard(
            glyph: "warning-circle", title: "Credential exchange unavailable",
            text: "Credential exchange requires macOS 26 or later."
        ) {
            SshPromptNote(text: ExchangeWords.unavailableNote, top: 0)
        } foot: {
            done
        }
    }
}

/// The sheet's panel. Never in a hidden launch.
enum PasskeyExchangePanel {
    private static var shown: AutoTypePanel?

    /// The OS chooser's anchor.
    @MainActor static var window: NSWindow? { shown }

    @MainActor
    static func present(_ model: PasskeyExchange?) {
        shown?.orderOut(nil)
        shown = nil
        guard let model, !launchHidden() else { return }
        let host = NSHostingView(rootView: PasskeyExchangeView(model: model).fixedSize())
        let panel = AutoTypePanel(
            contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered,
            defer: false)
        panel.contentView = host
        panel.title = "Move Passkeys"
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        ScreenProtection.shared.adopt(panel)
        panel.center()
        panel.makeKeyAndOrderFront(nil)
        shown = panel
    }
}
