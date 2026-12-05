import LarsalCore
import SwiftUI

// Vault Settings › Sync (mockup `vaultSync`) and the Security page's key
// file row of a synced vault (`keptSecurity`, SYN-03.12).

extension VaultSettingsModel {
    /// The server the vault is linked to; `nil` when it is not.
    var syncServer: String? { SyncModel.available ? session.syncServer(vault: vault.id) : nil }
    /// SYN-03.12: the file is linked or keeps a key-file part for sync.
    var keptForSync: Bool { SyncModel.available && session.syncKept(vault: vault.id) }
    /// The status, from the app's tick or as Rust has it now.
    var syncState: SyncState? { sync?.states[vault.id] ?? session.syncState(vault: vault.id) }

    /// Put on Server (SYN-03.1, proposed words): the upload, then the link's bookmark.
    func putOnServer(_ server: String) {
        guard let sync, let file = view?.fullPath else { return }
        syncBusy = true
        Task {
            do {
                try await sync.put(vault.id, file: file, server: server)
            } catch {
                sheet = .notice(message(error))
            }
            syncBusy = false
            reload()
            changed()
        }
    }

    func syncNow() {
        if let sync { sync.syncNow(vault.id) } else { try? session.syncNow(vault: vault.id) }
    }

    /// SYN-03.15 after its confirmation: this Mac's link only.
    func stopSyncing() {
        guard let file = view?.fullPath else { return }
        do {
            if let sync { try sync.stopSyncing(vault.id, file: file) } else { try session.syncStop(vault: vault.id) }
        } catch {
            sheet = .notice(message(error))
        }
        reload()
    }

    /// Save as key file… (SYN-03.12): the part in FMT-18.20's layout, mode
    /// 0400, never over a file; written by Rust, never through Swift.
    func saveKeyFile() {
        guard let path = NewVaultModel.keyFileSavePanel(keyFilePath) else { return }
        do {
            done(try session.syncSavePart(vault: vault.id, path: path.path(percentEncoded: false)))
        } catch {
            sheet = .notice(message(error))
        }
    }
}

/// Vault Settings › Sync.
struct SettingsSync: View {
    let model: VaultSettingsModel

    var body: some View {
        if let server = model.syncServer {
            linked(server, model.syncState.map { SyncLine($0) })
        } else {
            unlinked(model.session.syncServers().first)
        }
    }

    private func linked(_ server: String, _ line: SyncLine?) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            SetGroup(title: "Server") {
                RowBox(rows: [
                    AnyView(
                        DetailRow(title: "Server") {
                            Text(verbatim: SyncWords.shown(server)).font(.mono(12))
                        } control: {
                            EmptyView()
                        }),
                    AnyView(
                        SRow(title: "Status", detail: line?.text ?? "Syncing…") {
                            Button("Sync now", action: model.syncNow).buttonStyle(Btn(size: .small))
                                .disabled(line?.syncNow == false)
                        }),
                ])
            }
            SyncHelp(
                text: "Larsal syncs this vault when you unlock it, 2 seconds after each save, every minute while it "
                    + "is unlocked, and when you pick Sync now.")
            SetGroup { RowBox(rows: [AnyView(stopRow)]) }
                .padding(.top, 24)
        }
    }

    @ViewBuilder private func unlinked(_ server: String?) -> some View {
        if let server {
            VStack(alignment: .leading, spacing: 0) {
                SetGroup(title: "Server") { RowBox(rows: [AnyView(putRow(server))]) }
                SyncHelp(
                    text: "Puts this vault on your server, so your other Macs can sync it. The server keeps it "
                        + "encrypted and cannot open it.")
            }
        } else {
            SetGroup { RowBox(rows: [AnyView(emptyRow)]) }
        }
    }

    private var stopRow: some View {
        SRow(
            title: "Stop syncing",
            detail: "Removes this Mac's link only. The vault keeps its key and its key-file part, and the copy on the "
                + "server stays."
        ) {
            Button("Stop syncing…") { model.sheet = .confirm(.stopSync) }.buttonStyle(Btn(size: .small))
        }
    }

    private func putRow(_ server: String) -> some View {
        DetailRow(title: "Server") {
            Text(verbatim: SyncWords.shown(server)).font(.mono(12))
        } control: {
            Button("Put on Server") { model.putOnServer(server) }.buttonStyle(Btn(size: .small))
                .disabled(model.syncBusy)
        }
    }

    private var emptyRow: some View {
        SRow(
            title: "Sync with your own server",
            detail: "Keeps your vaults the same on your Macs through a Larsal server you run. The server stores "
                + "them encrypted and cannot open them."
        ) {
            Button("Add Server…") { LarsalSettingsWindow.show(session: model.session, page: .sync) }
                .buttonStyle(Btn(size: .small))
        }
    }
}

/// The Security page's key file row of a synced vault: "Kept for sync",
/// with no Change… or Remove (SYN-03.12).
struct KeptForSyncRow: View {
    let model: VaultSettingsModel

    var body: some View {
        SRow(title: "Key file", detail: "Kept for sync") {
            Button("Save as key file…", action: model.saveKeyFile).buttonStyle(Btn(size: .small))
        }
    }
}

/// `p.help` under a group (10 above, 2 in).
struct SyncHelp: View {
    let text: String

    var body: some View {
        Text(verbatim: text)
            .font(.sans(12)).foregroundStyle(Tok.muted).lineBox(12, 16)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 2)
            .padding(.top, 10)
    }
}

// MARK: General and Security words of a synced vault (C1-05, C1-10)

extension VaultSettingsModel {
    /// MOD-12.4, LD-427 (C1-05): the public colour applies to a vault that
    /// is not on a server. A linked vault (its link, not a part kept for sync)
    /// has the controls disabled and the server notice in place of the
    /// "not encrypted" one; after Stop syncing they apply again.
    var publicLooksApply: Bool { syncServer == nil }

    /// The words under Colour and icon (MOD-12.4).
    var publicNotice: String { publicLooksApply ? Self.notEncrypted : Self.onServer }

    /// MOD-12.4's "not encrypted" notice, in the proposal frame's words.
    static let notEncrypted =
        "Not encrypted: the colour and icon are stored outside the encryption so the lock screen can show them. "
        + "Anyone with the vault file can read them."
    /// SYN-03.12 (C1-10): the help under the Credentials rows of a vault whose
    /// key file is kept for sync; a vault that had its own key file went on
    /// the server with it, so the words do not say the part is random.
    static let keptForSyncHelp =
        "The key-file part this vault went on the server with. A password change keeps it. Saved as a key file, "
        + "it opens the vault in other apps with the master password."
    /// MOD-12.4's words for a vault on a server.
    static let onServer =
        "This vault is on a server. The public name, colour and icon do not apply, so the server never reads them."
}

/// MSG-SYNC-OTHER-KEY's sheet (SYN-03.8, C1-02): the card of
/// e16-s8-linked-unlock with Open for Unlock, the message as its purpose line.
/// It takes a password only: the key-file part and any hardware key are this
/// Mac's, so it has no key file or security key control.
struct SyncKeySheet: View {
    let vault: VaultInfo
    let message: String
    let open: (_ password: String) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 0) {
            if !message.isEmpty {
                Text(verbatim: message).font(.sans(13)).foregroundStyle(Tok.muted)
                    .fixedSize(horizontal: false, vertical: true).padding(.bottom, 16)
            }
            Tile(color: vault.tileColor, glyph: vault.tileGlyph, size: 64)
            Text(verbatim: "Open \(vault.name)").font(.sans(22, .semibold)).frame(height: 28).padding(.top, 18)
                .accessibilityAddTraits(.isHeader)
            Text(verbatim: vault.path).font(.sans(13)).foregroundStyle(Tok.muted).lineLimit(1)
                .truncationMode(.middle).frame(height: 20).padding(.top, 4)
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 0) {
                    Text(verbatim: "Password").font(.sans(13, .medium)).frame(height: 18).padding(.bottom, 6)
                    HStack(spacing: 8) {
                        Glyph(name: "key").foregroundStyle(Tok.muted)
                        SecureField(
                            "", text: $password, prompt: Text(verbatim: "Password").foregroundStyle(Tok.muted)
                        )
                        .textFieldStyle(.plain).font(.sans(15)).autocorrectionDisabled()
                        .focused($focused).onSubmit(submit)
                        .accessibilityLabel(Text(verbatim: "Password"))
                    }
                    .padding(.horizontal, 12).frame(height: 44)
                    .background(Tok.field, in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(focused ? Tok.accent : Tok.control))
                }
                HStack(spacing: 10) {
                    Glyph(name: "file-lock")
                    VStack(alignment: .leading, spacing: 0) {
                        Text(verbatim: "Key file").frame(height: 20)
                        Text(verbatim: "Key part kept for sync").font(.sans(12)).foregroundStyle(Tok.muted)
                            .frame(height: 20)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.sans(13))
                .padding(.horizontal, 12).padding(.vertical, 10)
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
                HStack(spacing: 8) {
                    Button("Cancel", action: cancel).buttonStyle(Btn(size: .huge)).keyboardShortcut(.cancelAction)
                    Button("Open", action: submit).buttonStyle(Btn(kind: .primary, size: .huge, wide: true))
                }
            }
            .padding(.top, 24)
        }
        .frame(width: 380)
        .padding(.horizontal, 25).padding(.vertical, 23)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Tok.border))
        .onAppear { focused = true }
    }

    private func submit() {
        let given = password
        password = ""
        open(given)
    }
}
