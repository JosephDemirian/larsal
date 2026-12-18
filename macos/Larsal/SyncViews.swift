import LarsalCore
import SwiftUI

// E16-S9's sync screens (E16-S8 frames in design/option-a/proposals.html):
// the status line under "Saved at", the alerts of a run, Settings › Sync and
// Add a server with the fingerprint compare. Every word is SYN-01's or
// SYN-03's, with its message id; the few words no card has are proposed.

/// One status line (mockup `S8ST`, SYN-03.13).
struct SyncLine: Equatable {
    enum Tone: Equatable { case positive, muted, warning, negative }

    let glyph: String
    let tone: Tone
    let text: String
    /// Sync now shows, except while a run is open.
    let syncNow: Bool
    /// C1-15: Choose File... shows in place of Sync now while the file is
    /// unavailable (MSG-SYNC-FILE-UNAVAILABLE): the way back.
    let chooseFile: Bool

    init(glyph: String, tone: Tone, text: String, syncNow: Bool = true, chooseFile: Bool = false) {
        self.glyph = glyph
        self.tone = tone
        self.text = text
        self.syncNow = syncNow
        self.chooseFile = chooseFile
    }

    /// `refused`: Rust's words for the last Choose File... it refused (C1-15),
    /// shown while the file is still unavailable.
    init(_ state: SyncState, refused: String? = nil) {
        switch state.status {
        case .synced:
            let time = state.syncedAt.map { " at " + Formats.time(Int64($0 / 1_000)) } ?? ""
            self.init(glyph: "cloud-check", tone: .positive, text: "Synced" + time)
        case .syncing: self.init(glyph: "arrows-clockwise", tone: .muted, text: "Syncing…", syncNow: false)
        case .offline: self.init(glyph: "cloud-slash", tone: .muted, text: "Offline")
        case .needsPassword: self.init(glyph: "key", tone: .warning, text: "Needs password")
        case .replacedPassword: self.init(glyph: "warning", tone: .warning, text: "Uses a replaced password")
        case .signedOut: self.init(glyph: "sign-out", tone: .warning, text: "Signed out")
        case .error:
            // The last failure's own message, MSG-SYNC-ERROR among them, in
            // Rust's words only (C1-09): no second form here. MSG-SYNC-BUSY in
            // the warning colour (SYN-03.6).
            let last = state.messages.last
            let busy = last?.id == "MSG-SYNC-BUSY"
            let unavailable = last?.id == "MSG-SYNC-FILE-UNAVAILABLE"
            self.init(
                glyph: busy ? "warning" : "warning-circle", tone: busy ? .warning : .negative,
                text: (unavailable ? refused : nil) ?? last?.text ?? "Error", syncNow: !unavailable,
                chooseFile: unavailable)
        }
    }

    var color: Color {
        switch tone {
        case .positive: Tok.positive
        case .muted: Tok.muted
        case .warning: Tok.warning
        case .negative: Tok.negative
        }
    }
}

enum SyncWords {
    /// An address as the frames show it: `127.0.0.1:8443`.
    static func shown(_ address: String) -> String {
        address.hasPrefix("https://") ? String(address.dropFirst("https://".count)) : address
    }

    /// The fingerprint in two lines of four groups (mockup `s8fp`).
    static func lines(_ fingerprint: String) -> String {
        let groups = fingerprint.split(separator: " ")
        return groups.prefix(4).joined(separator: " ") + "\n" + groups.dropFirst(4).joined(separator: " ")
    }
}

/// The status line under "Saved at" in the sidebar (`.saved`, SYN-03.13).
struct SyncStatusLine: View {
    let line: SyncLine
    /// Needs password: the line opens MSG-SYNC-OTHER-KEY's sheet again (SYN-03.8, C1-02).
    var open: (() -> Void)?
    /// C1-15: Choose File... of File unavailable.
    var choose: (() -> Void)?
    let syncNow: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Glyph(name: line.glyph, size: 13).foregroundStyle(line.color).padding(.top, 2)
            // C1-09 (a): wrapped lines keep frame e16-s8-status-states's
            // 20-point line box (`.saved` inherits the page's 14px/20px).
            // Sync now and Choose File... take the same box, so they stay
            // level with the first line, as in frame e16-s8-main-status.
            if let open {
                Button(action: open) {
                    Text(verbatim: line.text).num().lineBox(12, 20).frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .buttonStyle(Bare())
                .accessibilityHint(Text(verbatim: "Enter the password the server's copy opens with"))
            } else {
                Text(verbatim: line.text).num().lineBox(12, 20).frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if line.syncNow {
                LinkButton(title: "Sync now", action: syncNow).lineBox(12, 20).fixedSize()
            }
            if line.chooseFile, let choose {
                LinkButton(title: "Choose File\u{2026}", action: choose).lineBox(12, 20).fixedSize()
            }
        }
        .font(.sans(12))
        .foregroundStyle(Tok.muted)
        .frame(minHeight: 20)
        .padding(.horizontal, 8)
        .padding(.top, 8)
        .accessibilityElement(children: .contain)
    }
}

/// A run's alert (SYN-03's messages): red, or orange for a warning, with the
/// card's buttons.
struct SyncAlertCard: View {
    let message: SyncMessage
    /// The answer: the title of the button chosen.
    let answer: (_ button: String) -> Void

    static let warnings: Set<String> = [
        "MSG-SYNC-WENT-BACK", "MSG-SYNC-WEAKER", "MSG-SYNC-NO-WRITE", "MSG-SYNC-GONE", "MSG-SYNC-OLD-KEY",
    ]

    /// SYN-03's Buttons column: Cancel and Sign In for MSG-SYNC-SIGNED-OUT,
    /// Merge anyway and Skip for MSG-SYNC-OLD-KEY (SYN-03.9), OK for every
    /// other alert; the last is the default.
    static func buttons(_ id: String) -> [String] {
        switch id {
        case "MSG-SYNC-SIGNED-OUT": ["Cancel", "Sign In"]
        case "MSG-SYNC-OLD-KEY": ["Merge anyway", "Skip"]
        default: ["OK"]
        }
    }

    var body: some View {
        let warning = Self.warnings.contains(message.id) || message.id == "MSG-SYNC-SIGNED-OUT"
        let buttons = Self.buttons(message.id)
        DialogCard(
            tint: warning ? "orange" : "red",
            glyph: message.id == "MSG-SYNC-SIGNED-OUT" ? "sign-out" : warning ? "warning" : "warning-circle",
            title: message.text
        ) {
            ForEach(buttons, id: \.self) { title in
                SheetButton(title: title, kind: title == buttons.last ? .primary : .plain, cancel: title == "Cancel") {
                    answer(title)
                }
            }
        }
    }
}

// MARK: Settings › Sync

/// Settings › Sync (mockup `syncEmpty`; the server row of `syncPage`).
struct LarsalSettingsSyncPage: View {
    let model: LarsalSettingsModel

    var body: some View {
        let servers = model.syncServers
        if servers.isEmpty {
            LarsalSettingsGroup {
                LarsalSettingsRow(
                    "Sync with your own server",
                    "Keeps your vaults the same on your Macs through a Larsal server you run. The server stores "
                        + "them encrypted and cannot open them."
                ) {
                    Button("Add Server…") { model.addServer = AccountPageModel.addServer(model) }
                        .buttonStyle(Btn(size: .small))
                }
            }
        } else {
            // E17-S4: the server with its certificate, and the account (frame e16-s8-devices).
            SyncAccountPage(model: model, servers: servers)
        }
    }
}

extension LarsalSettingsModel {
    /// The servers, read again when a sync sheet comes or goes: a sheet adds
    /// the server (They match; the kit, R2-6).
    var syncServers: [String] {
        _ = (addServer, account)
        return session.syncServers()
    }
}

/// Add a server (MSG-SYNC-FINGERPRINT, SYN-01.2, LD-273 (8)): one handshake
/// reads the certificate and sends nothing; only They match pins it and
/// sends the first request (`GET /v1/health`), then the account (SYN-04.2).
@Observable
final class AddServerModel {
    enum Step: Equatable {
        case address
        case compare(String)
        case failed(String)
        /// C1-11: the sign-up after the pin failed, with its words; Sign Up
        /// Again tries it over the same pin.
        case signUpFailed(String)
    }

    let session: Session
    var address = "" {
        didSet {
            guard address != oldValue else { return }
            readFor = nil
            if case .compare = step { step = .address }
        }
    }
    var step = Step.address
    private(set) var busy = false
    /// C1-11: the address the shown code was read for; They match pins only
    /// that code, for that address.
    private(set) var readFor: String?
    /// C1-11: the server this sheet pinned, until its sign-up ends.
    private(set) var pinned: String?
    /// E17-S4: after the pin, the account sheet for this origin (frame
    /// e16-s8-account) in place of the device sign-up; `nil` keeps `match()`.
    @ObservationIgnored var account: ((String) -> Void)?
    /// E17-S4 (R2-6): Use your Recovery Kit on the first card; `nil` shows none.
    @ObservationIgnored var kit: (() -> Void)?
    /// The certificate's read (MSG-SYNC-FINGERPRINT); tests watch it.
    @ObservationIgnored var fingerprint: @Sendable (Session, String) async throws -> String = { session, address in
        try session.syncFingerprint(address: address)
    }

    init(session: Session) { self.session = session }

    /// The address as Rust takes it, `https://host:port`.
    var origin: String {
        let typed = address.trimmingCharacters(in: .whitespaces)
        return typed.contains("://") ? typed : "https://" + typed
    }

    /// Continue: the certificate's fingerprint; no request is sent. C1-11: an
    /// address changed while it is read drops the code read.
    func read() async {
        busy = true
        defer { busy = false }
        let session = session
        let origin = origin
        let fingerprint = fingerprint
        do {
            let code = try await Task.detached { try await fingerprint(session, origin) }.value
            guard origin == self.origin else {
                step = .address
                return
            }
            readFor = origin
            step = .compare(code)
        } catch {
            step = .failed(message(error))
        }
    }

    /// They match: pins the code the user compared, never the one the server
    /// shows now, then signs up. `true` when the server and the account are added.
    func match() async -> Bool {
        guard await pin() else { return false }
        return await signUp()
    }

    /// They match's pin (C1-11): only the code read for the address shown.
    func pin() async -> Bool {
        guard case .compare(let code) = step, let origin = readFor, origin == self.origin else { return false }
        busy = true
        defer { busy = false }
        let session = session
        do {
            try await Task.detached { try session.syncAddServer(address: origin, fingerprint: code) }.value
            pinned = origin
            return true
        } catch {
            step = .failed(message(error))
            return false
        }
    }

    /// The sign-up over the pin (SYN-04.2). C1-11: a failure shows its words
    /// and offers the sign-up again over the same pin, with no second read.
    func signUp() async -> Bool {
        guard let origin = pinned else { return false }
        busy = true
        defer { busy = false }
        let session = session
        do {
            try await Task.detached { try session.syncSignUp(address: origin) }.value
            pinned = nil
            return true
        } catch {
            step = .signUpFailed(message(error))
            return false
        }
    }

    /// C1-11: Cancel after a failed sign-up removes the server this sheet
    /// added (`syncRemoveServer`), so nothing is left half added.
    func cancel() {
        guard let origin = pinned else { return }
        try? session.syncRemoveServer(address: origin)
        pinned = nil
    }
}

/// The sheet (mockup `addServerDlg`, wide). Before the compare: the address
/// and Continue (proposed words; the frame draws the compare).
struct AddServerCard: View {
    @Bindable var model: AddServerModel
    let close: () -> Void

    var body: some View {
        if case .failed(let text) = model.step {
            NoticeCard(text: text, done: close)
        } else if case .signUpFailed(let text) = model.step {
            // C1-11: the sign-up again over the same pin; Cancel removes the
            // server this sheet added.
            DialogCard(tint: "red", glyph: "warning-circle", title: text) {
                SheetButton(title: "Cancel", cancel: true) {
                    model.cancel()
                    close()
                }
                SheetButton(title: "Sign Up Again", kind: .primary) { Task { if await model.signUp() { close() } } }
                    .disabled(model.busy)
            }
        } else {
            let fingerprint: String? = if case .compare(let shown) = model.step { shown } else { nil }
            DialogCard(
                tint: "cyan", glyph: "hard-drives", title: "Add a server",
                text: fingerprint == nil
                    ? "Type the address that your Larsal server printed."
                    : "Larsal connected once to read the server's certificate. It sent nothing.",
                wide: true
            ) {
                DialogBody {
                    Lab(title: "Address")
                    InputBox {
                        Glyph(name: "globe-simple").foregroundStyle(Tok.muted)
                        PlainField(prompt: "127.0.0.1:8443", text: $model.address, mono: true, label: "Address")
                    }
                    if fingerprint == nil, let kit = model.kit {
                        // R2-6 (SYN-06.12): the kit names the server and its certificate (no frame, W-21).
                        LinkButton(title: "Use your Recovery Kit", action: kit).padding(.top, 10)
                    }
                    if let fingerprint {
                        Text(verbatim: "Check that this code matches the code the server printed:")
                            .padding(.top, 16).padding(.bottom, 8)
                        Text(verbatim: SyncWords.lines(fingerprint))
                            .font(.mono(15)).lineSpacing(3).num()
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: .infinity)
                            .padding(.horizontal, 12).padding(.vertical, 10)
                            .background(Tok.raised, in: RoundedRectangle(cornerRadius: 8))
                            .accessibilityLabel(Text(verbatim: fingerprint))
                    }
                }
            } foot: {
                SheetButton(title: "Cancel", cancel: true, action: close)
                if fingerprint == nil {
                    SheetButton(title: "Continue", kind: .primary) { Task { await model.read() } }
                        .disabled(model.busy || model.address.isEmpty)
                } else {
                    SheetButton(title: "They match", kind: .primary) {
                        Task {
                            if let account = model.account {
                                if await model.pin() {
                                    close()
                                    account(model.origin)
                                }
                            } else if await model.match() {
                                close()
                            }
                        }
                    }
                    .disabled(model.busy)
                }
            }
        }
    }
}
