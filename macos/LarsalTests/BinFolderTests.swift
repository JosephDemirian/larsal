import LarsalCore
import Testing

/// LD-358's control (LD-331 (3)): two sessions on one folder collide, as the
/// bin tests once did: the first one's late save reaches the second one's
/// fresh demo vault, and its look at the disk reloads one entry of two. The
/// bin tests' own folders (`ParityEditorPagesTests.binFolder`) keep both.
@MainActor
@Suite(.serialized)
struct BinFolderTests {
    init() { ParityDemo.setUp() }

    @Test("LD-358: a bin test's late save never reaches the next bin test's fresh demo vault")
    func lateSaveStaysInItsFolder() throws {
        // A bin test that deletes one entry of the bin for good, and saves late.
        let late = try ParityDemo.window(ParityEditorPagesTests.binFolder("delete"))
        defer { late.lockAll() }
        let lateVault = try #require(late.main).vault.id
        let gone = try #require(try late.session.list(vault: lateVault, view: .bin).rows.first)
        _ = try late.session.deleteEntry(vault: lateVault, entry: gone.id)
        // The next one opens its fresh demo: two entries in the bin.
        let next = try ParityDemo.window(ParityEditorPagesTests.binFolder("empty"))
        defer { next.lockAll() }
        let nextVault = try #require(next.main).vault.id
        #expect(try next.session.list(vault: nextVault, view: .bin).rows.count == 2)
        // The late save, then the next one's look at its file (APP-05.24): still two.
        _ = try late.session.save(vault: lateVault)
        _ = try next.session.checkDisk(vault: nextVault)
        #expect(try next.session.list(vault: nextVault, view: .bin).rows.count == 2)
    }
}
