import AppKit
import LarsalCore
import SwiftUI
import Testing

/// Vault Settings of a synced vault, the unlock of one, and the bookmark
/// rules the app keeps in this process (LD-355, with bookmarks that carry no
/// security scope: xctest has no bookmark entitlement).
@MainActor
@Suite(.serialized)
struct SyncVaultTests {
    init() { ParityDemo.setUp() }

    private func settings(_ rig: SyncRig) throws -> VaultSettingsModel {
        let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
        let model = VaultSettingsModel(session: rig.session, vault: info)
        model.sync = rig.sync
        return model
    }

    @Test("C1-10, SYN-03.12: Kept for sync's help is true for a drawn part and for the vault's own key file")
    func c1_10_kept_for_sync_help_names_the_part_the_vault_went_on_the_server_with() {
        #expect(
            VaultSettingsModel.keptForSyncHelp
                == "The key-file part this vault went on the server with. A password change keeps it. "
                + "Saved as a key file, it opens the vault in other apps with the master password.")
    }

    @Test("SYN-03.12, SYN-03 T23 (Larsal's half): Kept for sync; Save as key file writes 0400, never over a file")
    func syn03_12_t23_kept_for_sync_and_save_as_key_file() async throws {
        let rig = try await SyncRig.linked("kept")
        let model = try settings(rig)
        #expect(model.keptForSync)
        #expect(model.view?.keyFile == "Kept for sync")
        // C1-10: the help names the part the vault went on the server with.
        #expect(VaultSettingsModel.keptForSyncHelp.hasPrefix("The key-file part this vault went on the server with."))
        #expect(!VaultSettingsModel.keptForSyncHelp.contains("random"))
        let key = rig.dir.appending(path: "Personal part.larsalkey")
        NewVaultModel.keyFileSavePanel = { _ in key }
        defer { NewVaultModel.keyFileSavePanel = { _ in nil } }
        model.saveKeyFile()
        #expect(model.sheet == nil, "\(String(describing: model.sheet))")
        let made = try FileManager.default.attributesOfItem(atPath: key.path)
        #expect((made[.posixPermissions] as? NSNumber)?.intValue == 0o400)
        let bytes = try Data(contentsOf: key)
        #expect(String(bytes: bytes, encoding: .utf8)?.contains("<Version>2.0</Version>") == true)
        // Never over a file: a second save is refused and the file stays.
        model.saveKeyFile()
        #expect(model.sheet != nil)
        #expect(try Data(contentsOf: key) == bytes)
        // Another app's view of it: the vault file opens with the master
        // password and this key file, and not with the password alone.
        let other = Session()
        other.settings().useFolder(folder: rig.dir.appending(path: "other-settings").path)
        let alone = try other.open(path: rig.file)
        #expect(try other.unlock(vault: alone, password: "demo-pass-7", keyFile: nil) != .unlocked)
        #expect(try other.unlock(vault: alone, password: "demo-pass-7", keyFile: key.path) == .unlocked)
    }

    @Test("SYN-03.15 T25: Stop syncing removes this Mac's link only; the part stays")
    func syn03_15_t25_stop_syncing() async throws {
        let rig = try await SyncRig.linked("stop")
        let model = try settings(rig)
        #expect(model.syncServer == rig.server.address())
        model.sheet = .confirm(.stopSync)
        model.confirmed(.stopSync)
        #expect(model.syncServer == nil)
        #expect(rig.sync.states[rig.vault] == nil)
        #expect(rig.session.syncBookmarks().isEmpty)
        #expect(model.keptForSync, "the key-file part and its pointer stay")
    }

    @Test("SYN-03.2: a linked vault's unlock reads Key part kept for sync and takes the part")
    func syn03_2_linked_unlock() async throws {
        let rig = try await SyncRig.linked("unlock")
        try rig.session.lock(vault: rig.vault)
        let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
        let unlock = UnlockModel(session: rig.session, vault: info) {}
        #expect(unlock.keptForSync)
        #expect(try rig.session.unlock(vault: rig.vault, password: "demo-pass-7", keyFile: nil) == .unlocked)
    }

    /// The rig's link, changed by `edit`, then a restart: the first session
    /// closes and a new one starts over the same settings and server. C1-14:
    /// at the first session's close its test-seam device key moves into the
    /// test process's keeper (never written), and the new session takes it
    /// when it signs in; the keychain key a real restart keeps is the owner's
    /// Mac QA (W-08).
    private func restart(_ name: String, edit: (SyncRig) throws -> Void) async throws -> SyncRig {
        let server = try await closed(name, edit: edit)
        return try SyncRig(name, settings: SyncRig.folder(name).appending(path: "settings"), server: server)
    }

    /// The first launch: linked, changed, its vault closed. Its rig and
    /// session end when this returns (C1-14); the server stays.
    private func closed(_ name: String, edit: (SyncRig) throws -> Void) async throws -> DemoServer {
        let first = try await SyncRig.linked(name)
        try edit(first)
        try first.session.close(vault: first.vault)
        return first.server
    }

    @Test("SYN-03.3, LD-355, C1-14: after a restart a link runs only once its bookmark resolved, then syncs")
    func syn03_3_ld355_c1_14_restart_runs_after_the_bookmark_resolves() async throws {
        let again = try await restart("restart") { _ in }
        again.session.syncStart()
        again.session.syncRequireBookmarks()
        try again.unlock()
        let before = again.server.requests().count
        try await again.settle(tries: 3) { false }
        #expect(again.state?.messages.last?.id == "MSG-SYNC-FILE-UNAVAILABLE", "\(String(describing: again.state))")
        #expect(again.server.requests().count == before, "nothing sent before the bookmark resolved")
        again.sync.resolve()
        #expect(again.sync.resolutions == [.init(file: again.file, now: again.file, stale: false)])
        try again.session.syncNow(vault: again.vault)
        try await again.settle { again.state?.status == .synced }
        // C1-14: the new session signed in with the key the first one kept,
        // and its run is in the server's request log after the restart.
        #expect(again.state?.status == .synced, "\(String(describing: again.state))")
        let run = Array(again.server.requests().dropFirst(before))
        #expect(run.contains { $0.hasPrefix("POST signin 200 ") }, "\(run)")
        // The copy is unchanged since the link's last run, so the vault GET
        // may answer 304 (If-None-Match) as well as 200: either is the run.
        #expect(run.contains { $0.hasPrefix("GET vault_get 200 ") || $0.hasPrefix("GET vault_get 304 ") }, "\(run)")
        #expect(again.sync.alert == nil)
    }

    @Test("C1-14, SYN-03.5 step 2: other bytes at the path: no PUT, MSG-SYNC-LOCAL-FILE, the link kept")
    func c1_14_other_bytes_at_the_path_never_go_up() async throws {
        let rig = try await SyncRig.linked("other-bytes")
        let link = rig.session.syncBookmarks()
        try Data(contentsOf: ParityDemo.root.appending(path: "testdata/option-a-work.larsalvault"))
            .write(to: URL(fileURLWithPath: rig.file))
        let mark = rig.server.requests().count
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.state?.status == .error }
        let state = try #require(rig.state)
        #expect(state.status == .error && state.messages.last?.id == "MSG-SYNC-LOCAL-FILE", "\(state)")
        let run = Array(rig.server.requests().dropFirst(mark))
        #expect(!run.contains { $0.hasPrefix("PUT ") }, "\(run)")
        #expect(rig.session.syncBookmarks().map(\.file) == link.map(\.file))
        #expect(rig.session.syncBookmarks().map(\.bookmark) == link.map(\.bookmark))
    }

    @Test("SYN-03.3, LD-355: a bookmark that does not resolve leaves its link unavailable; no stored path stands in")
    func syn03_3_ld355_unresolved_bookmark_has_no_path_fallback() async throws {
        let again = try await restart("unresolved") { rig in
            try rig.session.syncKeepBookmark(file: rig.file, now: rig.file, bookmark: Data([1, 2, 3, 4]))
        }
        again.sync.start()
        #expect(again.sync.resolutions == [.init(file: again.file, now: nil, stale: false)])
        try again.unlock()
        let before = again.server.requests().count
        try await again.settle(tries: 5) { false }
        #expect(again.state?.status == .error && again.state?.messages.last?.id == "MSG-SYNC-FILE-UNAVAILABLE")
        #expect(again.server.requests().count == before, "\(again.server.requests())")
        #expect(again.session.syncBookmarks().map(\.file) == [again.file], "the link keeps its file")
    }

    @Test("C1-15, LD-355: File unavailable offers Choose File; another vault's file is refused; the vault's own runs")
    func c1_15_choose_the_file_again() async throws {
        let again = try await restart("choose") { rig in
            try rig.session.syncKeepBookmark(file: rig.file, now: rig.file, bookmark: Data([1, 2, 3, 4]))
        }
        again.sync.start()
        try again.unlock()
        try await again.settle(tries: 5) { false }
        let state = try #require(again.state)
        #expect(state.messages.last?.id == "MSG-SYNC-FILE-UNAVAILABLE", "\(state)")
        #expect(state.messages.last?.text.hasSuffix("Choose the file again to sync it.") == true)
        #expect(SyncLine(state).chooseFile && !SyncLine(state).syncNow)
        let link = again.session.syncBookmarks()
        // Another vault's file: refused with Rust's words; the link stays.
        let work = again.dir.appending(path: "Work.larsalvault")
        try FileManager.default.copyItem(
            at: ParityDemo.root.appending(path: "testdata/option-a-work.larsalvault"), to: work)
        var asked: [String] = []
        again.sync.choosePanel = { file in
            asked.append(file)
            return work
        }
        again.sync.chooseFile(again.vault)
        #expect(asked.compactMap { SyncModel.canonical(URL(fileURLWithPath: $0)) } == [again.file])
        let refused = try #require(again.sync.refusals[again.vault])
        #expect(refused.hasPrefix("That file is not this vault"), "\(refused)")
        #expect(SyncLine(state, refused: refused).text == refused)
        #expect(again.session.syncBookmarks().map(\.file) == link.map(\.file))
        #expect(again.session.syncBookmarks().map(\.bookmark) == link.map(\.bookmark))
        // Cancel: nothing changes.
        again.sync.choosePanel = { _ in nil }
        again.sync.chooseFile(again.vault)
        #expect(again.session.syncBookmarks().map(\.bookmark) == link.map(\.bookmark))
        // The vault's own file: its bookmark is kept and the link runs again.
        again.sync.choosePanel = { URL(fileURLWithPath: $0) }
        again.sync.chooseFile(again.vault)
        #expect(again.sync.refusals[again.vault] == nil)
        #expect(again.session.syncBookmarks().map(\.bookmark) != [Data([1, 2, 3, 4])])
        try await again.settle { again.state?.messages.last?.id != "MSG-SYNC-FILE-UNAVAILABLE" }
        #expect(again.state?.messages.last?.id != "MSG-SYNC-FILE-UNAVAILABLE", "\(String(describing: again.state))")
    }

    @Test("SYN-03.3, LD-355: a moved file's bookmark resolves at its new path; a fresh one moves the link")
    func syn03_3_ld355_a_moved_file_moves_the_link() async throws {
        var old = Data()
        let again = try await restart("moved") { rig in
            old = try #require(rig.session.syncBookmarks().first).bookmark
            try FileManager.default.moveItem(
                atPath: rig.file, toPath: rig.dir.appending(path: "Moved.larsalvault").path)
        }
        again.sync.start()
        let moved = try #require(SyncModel.canonical(again.dir.appending(path: "Moved.larsalvault")))
        #expect(again.sync.resolutions.map(\.now) == [moved])
        let link = try #require(again.session.syncBookmarks().first)
        #expect(link.file == moved)
        #expect(link.bookmark != old, "a fresh bookmark for the moved file")
        try again.unlock(moved)
        let before = again.server.requests().count
        try again.session.syncNow(vault: again.vault)
        // One tick runs it: the state may read Synced already, from the
        // link's last good run, and settle ticks only while it waits.
        await again.sync.tick()
        try await again.settle { again.state?.status == .synced }
        // The run at the new path passed the bookmark gate and synced (C1-14).
        #expect(again.state?.status == .synced, "\(String(describing: again.state))")
        let run = Array(again.server.requests().dropFirst(before))
        #expect(run.contains { $0.hasPrefix("GET vault_get 200 ") || $0.hasPrefix("GET vault_get 304 ") }, "\(run)")
    }
}

/// C1-05: MOD-12.4's public colour on a vault on a server (LD-427).
@MainActor
@Suite(.serialized)
struct SyncPublicLooksTests {
    init() { ParityDemo.setUp() }

    @Test("C1-05, MOD-12.4 T05b (C1R2-F2): a linked vault: the server notice, the swatches disabled in the view")
    func c1_05_mod12_4_t05b_c1r2_f2_a_linked_vault_has_no_public_looks() async throws {
        let rig = try await SyncRig.linked("c105-linked")
        let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
        let model = VaultSettingsModel(session: rig.session, vault: info)
        model.sync = rig.sync
        #expect(model.syncServer == rig.server.address())
        #expect(!model.publicLooksApply)
        #expect(model.publicNotice == VaultSettingsModel.onServer)
        let before = model.view?.colour
        let other = try #require(VaultLooks.swatches.first { $0 != model.swatch })
        model.setColour(other)
        #expect(model.view?.colour == before, "the colour does not change on a linked vault")
        // R4 (C1R2-F2): the view itself, its offscreen accessibility tree: every
        // swatch disabled. The page has only the swatches (no public name or icon).
        let linked = try await Self.swatches(model)
        #expect(linked.keys.sorted() == VaultLooks.swatches.sorted(), "\(linked)")
        #expect(linked.values.allSatisfy { $0 }, "every swatch disabled on a linked vault: \(linked)")
        // Stop syncing: the link goes; the part stays (Kept for sync), and the
        // looks apply again: linked means the link, not the kept part.
        model.sheet = .confirm(.stopSync)
        model.confirmed(.stopSync)
        #expect(model.syncServer == nil && model.keptForSync)
        #expect(model.publicLooksApply)
        #expect(model.publicNotice == VaultSettingsModel.notEncrypted)
        let stopped = try await Self.swatches(model)
        #expect(stopped.keys.sorted() == VaultLooks.swatches.sorted(), "\(stopped)")
        #expect(!stopped.values.contains(true), "every swatch enabled after Stop syncing: \(stopped)")
        model.setColour(other)
        #expect(model.swatch == other)
    }

    /// R4 (C1R2-F2, MOD-12.4): the General page drawn offscreen (rule 10), and
    /// each colour swatch's disabled state as its accessibility tree gives it
    /// (the frames' ax files read the same tree), by the swatch's name.
    private static func swatches(_ model: VaultSettingsModel) async throws -> [String: Bool] {
        model.page = .general
        let host = NSHostingView(rootView: VaultSettingsWindow(model: model).frame(width: 900, height: 640))
        host.frame = NSRect(x: 0, y: 0, width: 900, height: 640)
        let offscreen = NSWindow(
            contentRect: host.frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless],
            backing: .buffered, defer: false)
        offscreen.contentView = host
        let shots = SnapshotTests()
        _ = try await shots.render(host)
        let tree = try JSONSerialization.jsonObject(with: shots.accessibilityTree(host))
        offscreen.contentView = nil
        var found: [String: Bool] = [:]
        func walk(_ node: Any) {
            guard let node = node as? [String: Any] else { return }
            let label = node["label"] as? String ?? ""
            if node["role"] as? String == "AXButton", VaultLooks.swatches.contains(label) {
                found[label] = node["disabled"] as? Bool ?? false
            }
            for child in node["children"] as? [Any] ?? [] { walk(child) }
        }
        walk(tree)
        return found
    }

    @Test("MOD-12.4 T05: a vault not on a server shows the not-encrypted notice and its colour applies")
    func mod12_4_t05_the_not_encrypted_notice() throws {
        let rig = try SyncRig("c105-plain")
        rig.sync.start()
        try rig.unlock()
        let info = try #require(rig.session.vaults().first { $0.id == rig.vault })
        let model = VaultSettingsModel(session: rig.session, vault: info)
        model.sync = rig.sync
        #expect(model.syncServer == nil && model.publicLooksApply)
        #expect(model.publicNotice == VaultSettingsModel.notEncrypted)
        let other = try #require(VaultLooks.swatches.first { $0 != model.swatch })
        model.setColour(other)
        #expect(model.swatch == other)
    }
}
