import AppKit
import LarsalCore
import Testing

/// LD-355's native proof: security-scoped bookmarks made and resolved by
/// Larsal itself (Foundation's bookmark calls under its bookmark
/// entitlement), in hidden launches that this test starts directly, as
/// F-131's (`LARSAL_TEST_HIDDEN`, a private HOME and instance folder, no
/// window ordered in, no focus). The test links the vault in its own process
/// with the demo server; each launch's probe (SyncProbe.swift, debug only)
/// writes what the launch's resolution gave and the access counts, then
/// Larsal quits. Only the started process is stopped, through its handle.
@MainActor
@Suite(.serialized)
struct SyncLaunchTests {
    struct Report: Codable {
        let resolutions: [SyncModel.Resolution]
        let made: Int
        let granted: Int
        let open: Int
    }

    init() { ParityDemo.setUp() }

    private func launch(_ dir: URL, make: Bool = false) async throws -> Report {
        let products = try #require(Bundle.allBundles.first { $0.bundleURL.pathExtension == "xctest" })
            .bundleURL.deletingLastPathComponent()
        let out = dir.appending(path: "probe.json")
        try? FileManager.default.removeItem(at: out)
        let larsal = Process()
        larsal.executableURL = products.appending(path: "Larsal.app/Contents/MacOS/Larsal")
        larsal.arguments = []
        var environment = [
            "LARSAL_TEST_HIDDEN": "1", "LARSAL_TEST_INSTANCE_DIR": dir.path, "HOME": dir.path,
            "TMPDIR": "\(dir.path)/", "CFFIXED_USER_HOME": dir.path, "LARSAL_TEST_SYNC_PROBE": out.path,
        ]
        if make { environment["LARSAL_TEST_SYNC_PROBE_MAKE"] = "1" }
        larsal.environment = environment
        larsal.standardInput = FileHandle.nullDevice
        larsal.standardOutput = FileHandle.nullDevice
        larsal.standardError = FileHandle.nullDevice
        try larsal.run()
        defer { if larsal.isRunning { kill(larsal.processIdentifier, SIGKILL) } }
        for _ in 0..<900 where larsal.isRunning {
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(!larsal.isRunning, "Larsal did not end after its probe")
        #expect(larsal.terminationStatus == 0)
        return try JSONDecoder().decode(Report.self, from: Data(contentsOf: out))
    }

    /// The links as the state file has them now (a fresh session reads it).
    private func links(_ dir: URL) -> [SyncBookmark] {
        let reader = Session()
        reader.settings().useFolder(folder: dir.appending(path: "settings").path)
        return reader.syncBookmarks()
    }

    @Test("SYN-03.3, LD-355: Larsal's own bookmarks: made, resolved after a restart, refreshed after a move")
    func syn03_3_ld355_native_bookmarks_restart_and_move() async throws {
        let rig = try SyncRig("l")
        rig.sync.start()
        try rig.addServer()
        try rig.unlock()
        _ = try rig.session.syncPutVault(vault: rig.vault, address: rig.server.address())
        try rig.session.close(vault: rig.vault)
        #expect(links(rig.dir).map(\.bookmark) == [Data()], "linked with no bookmark yet")
        // The link flow's step: Larsal makes the security-scoped bookmark.
        let first = try await launch(rig.dir, make: true)
        #expect(first.resolutions == [.init(file: rig.file, now: nil, stale: false)], "no bookmark: unavailable")
        #expect(first.made == 1)
        #expect(first.granted == 1 && first.open == 0, "the tick's access, balanced: \(first)")
        let made = try #require(links(rig.dir).first).bookmark
        #expect(!made.isEmpty)
        // A restart: the same bookmark resolves at the same file.
        let again = try await launch(rig.dir)
        #expect(again.resolutions == [.init(file: rig.file, now: rig.file, stale: false)])
        #expect(again.granted == 1 && again.open == 0, "\(again)")
        #expect(links(rig.dir).first?.bookmark == made)
        // A move: macOS resolves the new place and asks for a fresh bookmark.
        let moved = rig.dir.appending(path: "Moved.larsalvault")
        try FileManager.default.moveItem(atPath: rig.file, toPath: moved.path)
        let place = try #require(SyncModel.canonical(moved))
        let after = try await launch(rig.dir)
        #expect(after.resolutions == [.init(file: rig.file, now: place, stale: true)], "\(after)")
        #expect(after.open == 0, "\(after)")
        let link = try #require(links(rig.dir).first)
        #expect(link.file == place && link.bookmark != made, "the link follows with a fresh bookmark")
    }

    @Test("SYN-03.3, LD-355: deleted, replaced and refused bookmarks in Larsal's own launches; no path fallback")
    func syn03_3_ld355_native_bookmarks_deleted_replaced_refused() async throws {
        let rig = try SyncRig("d")
        rig.sync.start()
        try rig.addServer()
        try rig.unlock()
        _ = try rig.session.syncPutVault(vault: rig.vault, address: rig.server.address())
        try rig.session.close(vault: rig.vault)
        _ = try await launch(rig.dir, make: true)
        let kept = try #require(links(rig.dir).first)
        // Deleted: unavailable, the link and its bookmark stay as they were.
        let bytes = try Data(contentsOf: URL(fileURLWithPath: rig.file))
        try FileManager.default.removeItem(atPath: rig.file)
        let gone = try await launch(rig.dir)
        #expect(gone.resolutions == [.init(file: rig.file, now: nil, stale: false)], "\(gone)")
        #expect(gone.granted == 0 && gone.open == 0)
        #expect(links(rig.dir) == [kept])
        // Replaced: another file at the same path. macOS resolves the path;
        // the run's own check refuses other bytes (SYN-03.5 step 2, T31 to T35).
        try Data(contentsOf: ParityDemo.root.appending(path: "testdata/option-a-personal.larsalvault"))
            .write(to: URL(fileURLWithPath: rig.file))
        #expect(try Data(contentsOf: URL(fileURLWithPath: rig.file)) != bytes)
        let replaced = try await launch(rig.dir)
        // C1-14: the one resolution macOS gave on this Mac (NOTES.txt, the probe
        // of 17:11): the bookmark resolves the path to the new file.
        #expect(replaced.resolutions.map(\.file) == [rig.file])
        #expect(replaced.resolutions.first?.now == rig.file, "\(replaced)")
        #expect(replaced.open == 0, "\(replaced)")
        // Refused: a bookmark macOS does not accept (cut short): unavailable.
        try cut(rig.dir)
        let refused = try await launch(rig.dir)
        #expect(refused.resolutions == [.init(file: rig.file, now: nil, stale: false)], "\(refused)")
        #expect(refused.granted == 0 && refused.open == 0)
    }

    /// Cuts the link's bookmark in the state file to its first half.
    private func cut(_ dir: URL) throws {
        let file = dir.appending(path: "settings/sync-state_debug.json")
        let text = try String(contentsOf: file, encoding: .utf8)
        let state = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let links = try #require(state["links"] as? [[String: Any]])
        let hex = try #require(links.first?["bookmark"] as? String)
        let cut = text.replacingOccurrences(of: "\"\(hex)\"", with: "\"\(hex.prefix(hex.count / 4 * 2))\"")
        #expect(cut != text)
        try Data(cut.utf8).write(to: file)
    }
}
