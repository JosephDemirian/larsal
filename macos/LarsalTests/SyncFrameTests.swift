import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E16-S8's frames that E16-S9 builds (design/option-a/proposals.html,
/// section e16-s8), offscreen, light and dark (LD-268: the frames stay as
/// drawn; a difference is a finding).
enum SyncFrame: String, CaseIterable, CustomTestStringConvertible {
    case addServer = "e16-s8-add-server"
    case mainStatus = "e16-s8-main-status"
    case statusStates = "e16-s8-status-states"
    case vaultSync = "e16-s8-vault-sync"
    case keptForSync = "e16-s8-kept-for-sync"
    case linkedUnlock = "e16-s8-linked-unlock"
    case messages = "e16-s8-messages-sync"

    var testDescription: String { rawValue }
}

/// The frames' demo values (mockup `S8`).
@MainActor
enum SyncFrameDemo {
    static let fingerprint = "DFB34452 EF5B417F BF9C9034 800F9B5D 667A9BD1 ED5C4E49 56BE8366 2E484745"
    static let now = Date(timeIntervalSince1970: 1_793_093_400)
    /// "Synced at 10:28" in this Mac's time zone, on the day of `now`.
    static let syncedAt: UInt64 = {
        let day = Calendar.current.startOfDay(for: now).timeIntervalSince1970
        return UInt64((day + 10 * 3_600 + 28 * 60) * 1_000)
    }()

    static func state(_ vault: UInt64, _ status: SyncStatus, _ messages: [SyncMessage] = []) -> SyncState {
        SyncState(
            vault: vault, server: "https://127.0.0.1:8443", status: status,
            syncedAt: status == .synced ? syncedAt : nil, messages: messages, askKey: false, run: 0, alert: false)
    }

    /// One alert of the mockup's `syncMsgs`: its label, the label's small
    /// words (the message id first) and the card's words.
    struct Word {
        let label: String
        let small: String
        let text: String

        var id: String { String(small.prefix { $0 != " " }) }
    }

    /// `syncMsgs`'s two sheets.
    static let words: [[Word]] = [
        [
            Word(
                label: "Certificate changed", small: "MSG-SYNC-CERT-CHANGED · SYN-01.2 · OK",
                text: "The server “127.0.0.1:8443” shows a different certificate. Larsal stopped syncing with it."),
            Word(
                label: "Not a sync server", small: "MSG-SYNC-NOT-SERVER · SYN-01.3 · OK",
                text: "“192.168.0.20:8443” is not a Larsal sync server."),
            Word(
                label: "Other credentials",
                small: "MSG-SYNC-OTHER-KEY · SYN-03.8 · the unlock sheet (APP-06): Open, Cancel",
                text: "The server's copy of “Personal” opens with another password or key. Enter the password or key "
                    + "this copy opens with."),
            Word(
                label: "A replaced password", small: "MSG-SYNC-OLD-KEY · SYN-03.9 · Skip (default), Merge anyway",
                text: "The server's copy of “Personal” uses a password or key that was replaced on this Mac."),
            Word(
                label: "Another vault", small: "MSG-SYNC-OTHER-VAULT · SYN-03.8 · OK",
                text: "The server's copy is a different vault. Nothing was merged or uploaded."),
            Word(
                label: "Rollback", small: "MSG-SYNC-ROLLBACK · SYN-03.7 · OK",
                text: "The server sent an older copy of “Personal” than this Mac has seen. Nothing was merged or "
                    + "uploaded."),
            Word(
                label: "Went back in time", small: "MSG-SYNC-WENT-BACK · SYN-03.7 · OK",
                text: "The server's copy of “Personal” went back in time. Larsal merged it, so nothing newer was lost, "
                    + "and uploaded the result."),
            Word(
                label: "Weaker settings", small: "MSG-SYNC-WEAKER · SYN-03.7 · names the setting, never a value · OK",
                text: "The server's copy of “Personal” used key derivation settings weaker than this Mac has seen."),
        ],
        [
            Word(
                label: "Signed out", small: "MSG-SYNC-SIGNED-OUT · SYN-03.10 · Sign In, Cancel",
                text: "This Mac is signed out of “127.0.0.1:8443”."),
            Word(
                label: "No right to write", small: "MSG-SYNC-NO-WRITE · SYN-03.10 · OK",
                text: "You can't change this vault on the server. Your changes are kept on this Mac."),
            Word(
                label: "Gone from the server", small: "MSG-SYNC-GONE · SYN-03.10 · OK",
                text: "The server no longer has “Personal”. Your copy on this Mac is unchanged."),
            Word(
                label: "Too large", small: "MSG-SYNC-TOO-LARGE · SYN-03.10 · OK",
                text: "“Personal” is too large for the server."),
            // E17-S4: the account rows (LD-972 left them here).
            Word(
                label: "Kit or password wrong", small: "MSG-ACCOUNT-RESTORE-FAILED · SYN-06.11, SYN-06.12 · OK",
                text: "The Recovery Kit or the account password is not right."),
            Word(
                label: "Account keys changed", small: "MSG-ACCOUNT-KEYS-CHANGED · SYN-06.6 · OK",
                text: "The server sent other account keys than this Mac knows. Larsal stopped using this account."),
            Word(
                label: "Compare failed", small: "MSG-CODE-FAILED · SYN-05.3, SHR-03.8 · OK",
                text: "The check did not work. Nothing was shared. Start again on both Macs."),
        ],
    ]
}

/// W-15's sheet (mockup `sheet15`): labelled items on a 20-point panel.
private struct Sheet15: View {
    let width: CGFloat
    let items: [SyncFrameDemo.Word]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(items.indices, id: \.self) { index in
                Lab(title: items[index].label, small: "· " + items[index].small)
                card(items[index]).padding(.bottom, 16)
            }
        }
        .padding([.horizontal, .top], 20)
        .padding(.bottom, 4)
        .frame(width: width, alignment: .leading)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
    }

    /// Each alert as the app shows it; Add a server shows
    /// MSG-SYNC-NOT-SERVER in its own sheet. MSG-SYNC-OTHER-KEY's words head
    /// its own sheet (SyncKeySheet, C1-02); its slot draws the frame's card.
    @ViewBuilder private func card(_ word: SyncFrameDemo.Word) -> some View {
        if word.id == "MSG-SYNC-NOT-SERVER" {
            NoticeCard(text: word.text) {}
        } else if word.id == "MSG-SYNC-OTHER-KEY" {
            DialogCard(tint: "orange", glyph: "key", title: word.text) { EmptyView() }
        } else {
            SyncAlertCard(message: SyncMessage(id: word.id, text: word.text)) { _ in }
        }
    }
}

/// The status line states at the sidebar's width (mockup `statusSheet`).
private struct StatusSheet: View {
    struct Shown {
        let title: String
        let small: String
        let status: SyncStatus
        var messages: [SyncMessage] = []
    }

    static let states: [Shown] = [
        Shown(title: "Synced", small: "· SYN-03.13", status: .synced),
        Shown(title: "Syncing", small: "· no Sync now during a run", status: .syncing),
        Shown(title: "Offline", small: "· network, timeout, 5xx, SYN-03.10", status: .offline),
        Shown(title: "Needs password", small: "· SYN-03.8", status: .needsPassword),
        Shown(title: "Uses a replaced password", small: "· SYN-03.9", status: .replacedPassword),
        Shown(title: "Signed out", small: "· SYN-03.10", status: .signedOut),
        Shown(title: "Error", small: "· MSG-SYNC-ERROR", status: .error, messages: [failed]),
        Shown(title: "After 3 tries", small: "· MSG-SYNC-BUSY, SYN-03.6", status: .error, messages: [busy]),
    ]
    static let failed = SyncMessage(
        id: "MSG-SYNC-ERROR", text: "Sync with “127.0.0.1:8443” failed. Your copy on this Mac is unchanged.")
    static let busy = SyncMessage(
        id: "MSG-SYNC-BUSY", text: "The server's copy kept changing. Larsal will try again at the next sync.")

    var body: some View {
        let columns = Array(repeating: GridItem(.fixed(248), spacing: 16, alignment: .top), count: 5)
        LazyVGrid(columns: columns, spacing: 4) {
            ForEach(Array(Self.states.enumerated()), id: \.offset) { _, item in
                VStack(alignment: .leading, spacing: 0) {
                    Lab(title: item.title, small: item.small).frame(minHeight: 36, alignment: .topLeading)
                    VStack(alignment: .leading, spacing: 0) {
                        HStack(spacing: 6) {
                            Glyph(name: "check-circle", size: 13).foregroundStyle(Tok.positive)
                            Text(verbatim: "Saved at 08:50 · encrypted").num()
                        }
                        .font(.sans(12)).foregroundStyle(Tok.muted).frame(height: 20).padding(.horizontal, 8)
                        .padding(.top, 8)
                        SyncStatusLine(line: SyncLine(SyncFrameDemo.state(1, item.status, item.messages))) {}
                    }
                    .padding(.horizontal, 12).padding(.bottom, 10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Tok.ground, in: RoundedRectangle(cornerRadius: 10))
                    .padding(.bottom, 16)
                }
            }
        }
        .padding([.horizontal, .top], 20)
        .padding(.bottom, 4)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
    }
}

@MainActor
@Suite(.serialized)
struct SyncFrameTests {
    init() {
        ParityDemo.setUp()
        Clock.now = { SyncFrameDemo.now }
    }

    @Test("E16-S8 frame built by E16-S9, offscreen, light and dark", arguments: SyncFrame.allCases)
    func frame(_ frame: SyncFrame) async throws {
        switch frame {
        case .addServer:
            let model = settingsModel()
            model.go(.sync)
            let add = AddServerModel(session: model.session)
            add.address = "127.0.0.1:8443"
            add.step = .compare(SyncFrameDemo.fingerprint)
            model.addServer = add
            try await write(LarsalSettingsView(model: model), CGSize(width: 900, height: 680), frame)
        case .mainStatus:
            let window = try ParityDemo.window("sync-shots")
            let sync = SyncModel(session: window.session, bookmarks: .plain)
            let shown = try #require(window.shown)
            sync.states[shown.id] = SyncFrameDemo.state(shown.id, .synced)
            window.sync = sync
            try await write(MainWindow(model: window), CGSize(width: 1320, height: 820), frame)
            window.lockAll()
        case .statusStates:
            try await write(StatusSheet(), nil, frame)
        case .vaultSync, .keptForSync:
            let rig = try await SyncRig.linked("frame-\(frame == .vaultSync ? "sync" : "kept")")
            let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
            let model = VaultSettingsModel(session: rig.session, vault: info)
            rig.sync.states[rig.vault] = SyncFrameDemo.state(rig.vault, .synced)
            model.sync = rig.sync
            model.page = frame == .vaultSync ? .sync : .security
            await model.settled()
            try await write(VaultSettingsWindow(model: model), CGSize(width: 900, height: 640), frame)
        case .linkedUnlock:
            let rig = try await SyncRig.linked("frame-unlock")
            try rig.session.lock(vault: rig.vault)
            let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
            let unlock = UnlockModel(session: rig.session, vault: info) {}
            #expect(unlock.keptForSync)
            // The mockup's card is 430 wide; the app's unlock panel keeps its
            // 8-point margin around it (UnlockView), so 446.
            try await write(UnlockView(model: unlock, cancel: {}), CGSize(width: 446, height: 520), frame)
        case .messages:
            let sheets = HStack(alignment: .top, spacing: 32) {
                ForEach(SyncFrameDemo.words.indices, id: \.self) { Sheet15(width: 600, items: SyncFrameDemo.words[$0]) }
            }
            .padding(1)
            try await write(sheets, nil, frame)
        }
    }

    @Test("C1-02: MSG-SYNC-OTHER-KEY's sheet, e16-s8-linked-unlock's card with Open, offscreen, light and dark")
    func c1_02_the_key_sheet_offscreen_light_and_dark() async throws {
        let rig = try await SyncRig.linked("frame-key")
        let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
        let words = SyncFrameDemo.words[0].first { $0.id == "MSG-SYNC-OTHER-KEY" }?.text ?? ""
        let sheet = SyncKeySheet(vault: info, message: words, open: { _ in }, cancel: {})
        _ = try await Shots.write(sheet, size: nil, frame: "e16-s9-other-key-sheet")
    }

    @Test("C1-09 (a): the status line's wrapped lines keep frame e16-s8-status-states's 20-point pitch, within 2")
    func c1_09_a_wrapped_status_lines_keep_the_frames_pitch() {
        func height(_ lines: Int) -> CGFloat {
            let text = (1...lines).map { "Line \($0)" }.joined(separator: "\n")
            let line = SyncLine(glyph: "warning-circle", tone: .negative, text: text)
            let view = SyncStatusLine(line: line, syncNow: {}).frame(width: 224)
            return NSHostingView(rootView: view).fittingSize.height
        }
        let pitch = (height(5) - height(2)) / 3
        #expect(abs(pitch - 20) <= 2, "the line pitch is \(pitch) points")
    }

    /// The (R5) native run of 3cc3424 drew Sync now 2.2 points above the
    /// line's text (its shots' accessibility trees: 92.3 against 94.5); the
    /// frame and round 1 have it level with the first line.
    @Test("C1-09 (a): Sync now and Choose File stay level with the status line's first line, offscreen")
    func c1_09_a_the_links_stay_level_with_the_first_line() async throws {
        let lines = [
            SyncLine(glyph: "cloud-check", tone: .positive, text: "Synced at 10:28"),
            SyncLine(glyph: "warning-circle", tone: .negative, text: "Line 1\nLine 2\nLine 3"),
            SyncLine(glyph: "warning-circle", tone: .negative, text: "Gone", syncNow: false, chooseFile: true),
        ]
        for line in lines {
            let host = NSHostingView(rootView: SyncStatusLine(line: line, choose: {}, syncNow: {}).frame(width: 224))
            host.frame = NSRect(origin: .zero, size: host.fittingSize)
            let offscreen = NSWindow(
                contentRect: host.frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless],
                backing: .buffered, defer: false)
            offscreen.contentView = host
            let shots = SnapshotTests()
            _ = try await shots.render(host)
            let tree = try JSONSerialization.jsonObject(with: shots.accessibilityTree(host))
            offscreen.contentView = nil
            let link = line.syncNow ? "Sync now" : "Choose File\u{2026}"
            let text = try #require(Self.top("AXStaticText", "value", line.text, in: tree), "\(line.text)")
            let button = try #require(Self.top("AXButton", "label", link, in: tree), "\(link)")
            #expect(abs(text - button) <= 0.5, "\(line.text): the text's top \(text), \(link)'s top \(button)")
        }
    }

    /// The top (points from the window's top) of the first node with this
    /// role whose `key` holds `words`, in a tree from `accessibilityTree`.
    private static func top(_ role: String, _ key: String, _ words: String, in node: Any) -> Double? {
        guard let node = node as? [String: Any] else { return nil }
        let frame = node["frame"] as? [Double] ?? []
        if node["role"] as? String == role, node[key] as? String == words, frame.count == 4 { return frame[1] }
        return (node["children"] as? [Any] ?? []).lazy.compactMap { top(role, key, words, in: $0) }.first
    }

    private func write(_ view: some View, _ size: CGSize?, _ frame: SyncFrame) async throws {
        let drawn = try await Shots.write(view, size: size, frame: frame.rawValue)
        if let size { #expect(drawn == size) }
    }
}
