import AppKit
import LarsalCore
import SwiftUI
import UniformTypeIdentifiers

/// INT-04.47 and INT-04.48: a `.passkey` file into a vault, from the vault
/// menu's or the Passkeys report's Import (the vault level) or the entry
/// menu's (the entry level). Rust reads and checks the file, the size
/// first, and stores the passkey; the placement dialog (proposed frames
/// `e7-s5-placement-vault` and `e7-s5-placement-entry`) only chooses where.
/// The key, the credential id and the user handle never reach Swift.
@MainActor
@Observable
final class PasskeyImport {
    let session: Session
    let path: String
    /// MI04-07 and MI04-08, in Rust's words.
    let site: String
    let account: String
    /// The entry level: the selected entry's id; `nil` at the vault level.
    let entry: String?
    /// Unlocked vaults by name; the list is usable only with two or more.
    private(set) var vaults: [VaultInfo] = []
    private(set) var vault: UInt64
    /// Every group by full path (Rust's), after MI04-16.
    private(set) var groups: [PlaceRow] = []
    /// The chosen group; `""` is MI04-16.
    private(set) var group = ""
    /// The chosen group's entries (Rust's), after MI04-17.
    private(set) var entries: [PlaceRow] = []
    /// The chosen entry; `""` is MI04-17.
    var target = ""
    /// Import refused: Rust's message.
    private(set) var problem: String?

    init(session: Session, vault: UInt64, path: String, lines: PasskeyFileLines, entry: String?) {
        self.session = session
        self.vault = vault
        self.path = path
        site = lines.site
        account = lines.account
        self.entry = entry
        if entry == nil {
            vaults = session.vaults().filter { !$0.locked }.sorted {
                $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
            }
            refill()
        }
    }

    /// The vault list's choice: its groups, MI04-16 and MI04-17 again; the dialog now ends with that vault.
    func choose(vault: UInt64) {
        self.vault = vault
        group = ""
        refill()
        if PasskeyImports.shown === self { PasskeyImports.watch(self) }
    }

    /// The group list's choice: the entry list is filled again.
    func choose(group: String) {
        self.group = group
        refill()
    }

    private func refill() {
        let places = try? session.passkeyPlaces(vault: vault, group: group.isEmpty ? nil : group)
        groups = places?.groups ?? []
        entries = places?.entries ?? []
        target = ""
    }

    /// Import's choice: into the entry (an existing one, or the entry
    /// level's), else a new entry in the chosen group or, with MI04-16, in
    /// "Imported Passkeys".
    var place: PasskeyPlace {
        if let entry { return .entry(id: entry) }
        if !target.isEmpty { return .entry(id: target) }
        return group.isEmpty ? .imported : .newIn(group: group)
    }

    /// Import: Rust reads and checks the file again and stores the passkey. R4-1 (c): when the file's account name
    /// is a placeholder or a reference, the entry's user name stays empty and Rust's words name the entry.
    func importNow() {
        do {
            let made = try session.importPasskey(vault: vault, path: path, place: place)
            PasskeyImports.close()
            if let held = made.held { PasskeyImports.alert(held) }
        } catch {
            problem = message(error)
        }
    }
}

/// The import's file chooser, its messages and its dialog: each a closure
/// tests replace, so a test never shows an open panel or a window (AGENTS.md
/// rule 10) and takes its files from its own folder.
@MainActor
enum PasskeyImports {
    /// The file chooser (INT-04.47): a path, or `nil` for Cancel.
    static var choose: () -> String? = { PasskeyImportPanel.chooseFile() }
    /// MI04-20 to MI04-24, which name the file.
    static var alert: (String) -> Void = { PasskeyImportPanel.alert($0) }
    /// Shows the placement dialog, or hides it with `nil`.
    static var present: (PasskeyImport?) -> Void = { PasskeyImportPanel.present($0) }
    private(set) static var shown: PasskeyImport?
    /// APP-02.15 step 5: Rust ends the dialog when its vault locks or closes, or on Lock Everything.
    private static var watching: SheetWatch?

    /// Import Passkey… for vault `vault`; `entry`: the entry level's entry.
    static func start(session: Session, vault: UInt64, entry: String? = nil) {
        guard let path = choose() else { return }
        do {
            let lines = try session.readPasskeyFile(path: path)
            close()
            let model = PasskeyImport(session: session, vault: vault, path: path, lines: lines, entry: entry)
            shown = model
            watch(model)
            present(model)
        } catch {
            alert(message(error))
        }
    }

    /// The dialog ends with the vault it shows.
    static func watch(_ model: PasskeyImport) {
        watching = model.session.watchSheet(vault: model.vault, sheet: SheetEnd { close() })
    }

    /// Cancel, Escape, after Import, or a lock or a close of its vault.
    static func close() {
        watching = nil
        guard shown != nil else { return }
        shown = nil
        present(nil)
    }
}

/// The import's windows: the file chooser with MI04-18 and "All files",
/// the message, and the placement dialog's panel. Never in a hidden launch.
enum PasskeyImportPanel {
    private static var shown: AutoTypePanel?
    /// The passkey folder role (APP-01.15) for this run.
    private static var folder: URL?

    @MainActor
    static func chooseFile() -> String? {
        guard !launchHidden() else { return nil }
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        let passkey = UTType(filenameExtension: "passkey") ?? .data
        panel.allowedContentTypes = [passkey]
        let filter = PasskeyFilter(panel: panel, passkey: passkey)
        panel.accessoryView = filter.popup
        panel.isAccessoryViewDisclosed = true
        panel.directoryURL = folder
        let chosen = panel.runModal() == .OK ? panel.url : nil
        withExtendedLifetime(filter) {}
        guard let chosen else { return nil }
        folder = chosen.deletingLastPathComponent()
        return chosen.path
    }

    @MainActor
    static func alert(_ text: String) {
        guard !launchHidden() else { return }
        let box = ScreenProtection.shared.alert()
        box.messageText = text
        box.runModal()
    }

    @MainActor
    static func present(_ model: PasskeyImport?) {
        shown?.orderOut(nil)
        shown = nil
        guard let model, !launchHidden() else { return }
        let host = NSHostingView(rootView: PasskeyPlacementView(model: model).fixedSize())
        let panel = AutoTypePanel(
            contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered,
            defer: false)
        panel.contentView = host
        panel.title = "Import Passkey"
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        ScreenProtection.shared.adopt(panel)
        panel.center()
        panel.makeKeyAndOrderFront(nil)
        shown = panel
    }
}

/// MI04-18 and "All files" under the file chooser.
@MainActor
final class PasskeyFilter: NSObject {
    let popup = NSPopUpButton(frame: .zero, pullsDown: false)
    private weak var panel: NSOpenPanel?
    private let passkey: UTType

    init(panel: NSOpenPanel, passkey: UTType) {
        self.panel = panel
        self.passkey = passkey
        super.init()
        popup.addItems(withTitles: ["Passkey (.passkey)", "All files"])
        popup.target = self
        popup.action = #selector(changed)
        popup.sizeToFit()
    }

    @objc private func changed() {
        panel?.allowedContentTypes = popup.indexOfSelectedItem == 0 ? [passkey] : []
    }
}

/// The placement dialog (INT-04.48): MI04-07 and MI04-08; at the vault
/// level the vault, group and entry lists; at the entry level MI04-15;
/// Cancel and the primary Import.
struct PasskeyPlacementView: View {
    @Bindable var model: PasskeyImport

    var body: some View {
        DialogCard(tint: "teal", glyph: "key", title: "Import Passkey") {
            DialogBody {
                Text(verbatim: model.site).font(.sans(14)).frame(minHeight: 20, alignment: .leading)
                Text(verbatim: model.account).font(.sans(14)).frame(minHeight: 20, alignment: .leading)
                if model.entry != nil {
                    Text(verbatim: "This passkey will be added to the selected entry.")
                        .font(.sans(13)).foregroundStyle(Tok.muted).padding(.top, 12)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    lists.padding(.top, 12)
                }
                if let problem = model.problem {
                    Help(text: problem).foregroundStyle(Tok.negative)
                }
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true) { PasskeyImports.close() }
            SheetButton(title: "Import", kind: .primary) { model.importNow() }
        }
        .frame(width: 460)
        .background(Tok.surface)
        .foregroundStyle(Tok.text)
    }

    private var lists: some View {
        // MI04-16 first in the group list, MI04-17 first in the entry list.
        let vaults = model.vaults.map { ($0.id, $0.name) }
        let groups = [("", "Imported Passkeys (created if needed)")] + model.groups.map { ($0.id, $0.name) }
        let entries = [("", "Save as a new entry")] + model.entries.map { ($0.id, $0.name) }
        return VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 0) {
                Lab(title: "Vault")
                ChoicePicker(
                    title: "Vault", items: vaults, selected: model.vault, enabled: vaults.count > 1,
                    choose: { model.choose(vault: $0) })
            }
            VStack(alignment: .leading, spacing: 0) {
                Lab(title: "Group")
                ChoicePicker(
                    title: "Group", items: groups, selected: model.group, enabled: true,
                    choose: { model.choose(group: $0) })
            }
            VStack(alignment: .leading, spacing: 0) {
                Lab(title: "Entry")
                ChoicePicker(
                    title: "Entry", items: entries, selected: model.target, enabled: !model.group.isEmpty,
                    choose: { model.target = $0 })
            }
        }
    }
}

/// APP-02.15 step 5 for a sheet that shows one vault's rows (the exchange sheet, the Import Passkey dialog): Rust
/// calls it inside the lock or the close of that vault, or Lock Everything, and on the main thread the sheet is
/// gone when the lock returns.
nonisolated final class SheetEnd: VaultSheet {
    private let end: @MainActor @Sendable () -> Void

    init(_ end: @escaping @MainActor @Sendable () -> Void) {
        self.end = end
    }

    func ended() {
        onMain(end)
    }
}

/// INT-04.E24.13's configuration check of the credential provider extension's Info.plist (E24-S4 builds and
/// signs it): exchange on, and the version list exactly `["1.0"]` as strings (a number is refused).
enum ExchangeConfig {
    static func valid(_ info: [String: Any]) -> Bool {
        guard let attributes = (info["NSExtension"] as? [String: Any])?["NSExtensionAttributes"] as? [String: Any],
            let provider = attributes["ASCredentialProviderExtensionCapabilities"] as? [String: Any],
            let versions = provider["SupportedCredentialExchangeVersions"] as? [Any]
        else { return false }
        return provider["SupportsCredentialExchange"] as? Bool == true && versions.count == 1
            && versions.first as? String == "1.0"
    }
}
