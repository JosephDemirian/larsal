import Foundation
import LarsalCore
import Testing

/// C1-06 (LD-355, SYN-03.2): access revoked, for real: mode 000 on the linked
/// file, then on its folder, always restored. The rig's bookmarks carry no
/// security scope (xctest has no bookmark entitlement); macOS's resolution of
/// them on this Mac is recorded in NOTES.txt (the probe of 17:11).
@MainActor
@Suite(.serialized)
struct SyncAccessTests {
    init() { ParityDemo.setUp() }

    /// A linked rig whose vault sits in its own folder (`vault/`), so the
    /// folder's mode leaves the settings and the server alone.
    private func linkedInFolder(_ name: String) async throws -> (SyncRig, String) {
        let rig = try SyncRig(name)
        let folder = rig.dir.appending(path: "vault")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let moved = folder.appending(path: "Personal.larsalvault")
        try FileManager.default.moveItem(atPath: rig.file, toPath: moved.path)
        let file = try #require(SyncModel.canonical(moved))
        rig.sync.start()
        try rig.addServer()
        try rig.unlock(file)
        try await rig.sync.put(rig.vault, file: file, server: rig.server.address())
        #expect(rig.state?.status == .synced)
        return (rig, file)
    }

    private func mode(_ path: String, _ value: Int) throws {
        try FileManager.default.setAttributes([.posixPermissions: value], ofItemAtPath: path)
    }

    @Test("C1-06, SYN-03.2: the file at mode 000: the read is refused, MSG-SYNC-LOCAL-FILE, the link kept, no PUT")
    func c1_06_the_file_without_access() async throws {
        let (rig, file) = try await linkedInFolder("c106-file")
        let link = rig.session.syncBookmarks()
        let mark = rig.server.requests().count
        try mode(file, 0)
        defer { try? mode(file, 0o600) }
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.state?.status == .error }
        let state = try #require(rig.state)
        #expect(state.status == .error && state.messages.last?.id == "MSG-SYNC-LOCAL-FILE", "\(state)")
        #expect(!rig.server.requests().dropFirst(mark).contains { $0.hasPrefix("PUT ") })
        #expect(rig.session.syncBookmarks().map(\.file) == link.map(\.file))
        #expect(rig.session.syncBookmarks().map(\.bookmark) == link.map(\.bookmark))
        // The mode restored: the next run syncs.
        try mode(file, 0o600)
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.state?.status == .synced }
        #expect(rig.state?.status == .synced, "\(String(describing: rig.state))")
    }

    @Test("C1-06, LD-355: the folder at mode 000: the bookmark does not resolve, File unavailable, nothing sent")
    func c1_06_the_folder_without_access() async throws {
        let (rig, file) = try await linkedInFolder("c106-folder")
        let folder = rig.dir.appending(path: "vault")
        let link = rig.session.syncBookmarks()
        try mode(folder.path, 0)
        defer { try? mode(folder.path, 0o700) }
        // macOS's resolution on this Mac: no such file (NOTES.txt).
        rig.sync.resolve()
        #expect(rig.sync.resolutions == [.init(file: file, now: nil, stale: false)], "\(rig.sync.resolutions)")
        let mark = rig.server.requests().count
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.state?.messages.last?.id == "MSG-SYNC-FILE-UNAVAILABLE" }
        let state = try #require(rig.state)
        #expect(state.status == .error && state.messages.last?.id == "MSG-SYNC-FILE-UNAVAILABLE", "\(state)")
        #expect(rig.server.requests().count == mark, "\(rig.server.requests())")
        #expect(rig.session.syncBookmarks().map(\.bookmark) == link.map(\.bookmark))
        // The mode restored: the bookmark resolves and the next run syncs.
        try mode(folder.path, 0o700)
        rig.sync.resolve()
        #expect(rig.sync.resolutions == [.init(file: file, now: file, stale: false)], "\(rig.sync.resolutions)")
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.state?.status == .synced }
        #expect(rig.state?.status == .synced, "\(String(describing: rig.state))")
    }

    @Test("C1-06, LD-355: a stop only for a start macOS granted, on every path")
    func c1_06_a_stop_only_for_a_granted_start() async throws {
        let (rig, file) = try await linkedInFolder("c106-stop")
        let url = try #require(rig.sync.scoped[file])
        var starts = 0
        var stops = 0
        ScopedAccess.begin = { asked in
            guard asked == url else { return asked.startAccessingSecurityScopedResource() }
            starts += 1
            return false
        }
        ScopedAccess.end = { asked in
            guard asked == url else { return asked.stopAccessingSecurityScopedResource() }
            stops += 1
        }
        defer {
            ScopedAccess.begin = { $0.startAccessingSecurityScopedResource() }
            ScopedAccess.end = { $0.stopAccessingSecurityScopedResource() }
        }
        await rig.sync.tick()
        #expect(starts >= 1, "the tick asked macOS for the file")
        #expect(stops == 0, "no stop for a start macOS refused")
        // ScopedAccess.open counts for every suite on the main actor, and the
        // others tick during this test's awaits: its balance is read here
        // with no await between the two reads.
        let open = ScopedAccess.open
        #expect(ScopedAccess.start([url]).isEmpty, "a start macOS refused is not kept")
        #expect(ScopedAccess.open == open)
    }
}
