import AppKit
import LarsalCore
import Testing

/// E16-S9's demo rig: a folder of the test's own, Larsal's server in this
/// process on 127.0.0.1 (DemoServer, LD-317 (4)), a session over its own
/// settings folder with sync started (in a test launch: the software
/// test-seam key and an in-memory part store, never the keychain), and the
/// Personal demo vault unlocked. Bookmarks carry no security scope here
/// (xctest holds no bookmark entitlement); SyncLaunchTests proves the scoped
/// ones in Larsal's own launches.
@MainActor
final class SyncRig {
    let dir: URL
    let server: DemoServer
    let session: Session
    let sync: SyncModel
    let file: String
    private(set) var vault: UInt64 = 0

    /// The rig's folder for `name` (a restart's new rig finds the first's).
    static func folder(_ name: String) -> URL {
        ParityDemo.temporaryDirectory.appending(path: "e16s9-\(name)-\(getpid())")
    }

    init(_ name: String, settings: URL? = nil, server: DemoServer? = nil) throws {
        dir = Self.folder(name)
        if settings == nil {
            try? FileManager.default.removeItem(at: dir)
            try FileManager.default.createDirectory(
                at: dir.appending(path: "settings"), withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
        }
        self.server = try server ?? DemoServer.start(folder: dir.appending(path: "server").path)
        session = Session()
        session.settings().useFolder(folder: (settings ?? dir.appending(path: "settings")).path)
        sync = SyncModel(session: session, bookmarks: .plain)
        let copy = dir.appending(path: "Personal.larsalvault")
        if settings == nil {
            try FileManager.default.copyItem(
                at: ParityDemo.root.appending(path: "testdata/option-a-personal.larsalvault"), to: copy)
        }
        file = SyncModel.canonical(copy) ?? copy.path
    }

    /// Opens and unlocks the vault file at `path` (the rig's own by default).
    func unlock(_ path: String? = nil) throws {
        vault = try session.open(path: path ?? file)
        #expect(try session.unlock(vault: vault, password: "demo-pass-7", keyFile: nil) == .unlocked)
    }

    /// Adds the server as They match does, and the account.
    func addServer() throws {
        try session.syncAddServer(address: server.address(), fingerprint: server.fingerprint())
        try session.syncSignUp(address: server.address())
    }

    /// Started, server added, vault unlocked and put on the server.
    static func linked(_ name: String) async throws -> SyncRig {
        let rig = try SyncRig(name)
        rig.sync.start()
        try rig.addServer()
        try rig.unlock()
        try await rig.sync.put(rig.vault, file: rig.file, server: rig.server.address())
        return rig
    }

    var state: SyncState? { session.syncState(vault: vault) }

    /// Ticks until `done` holds; at most `tries` ticks, a tenth of a second apart.
    func settle(tries: Int = 100, until done: () -> Bool) async throws {
        for _ in 0..<tries where !done() {
            await sync.tick()
            if done() { return }
            try await Task.sleep(for: .milliseconds(100))
        }
    }

    func lines(_ prefix: String) -> [String] { server.requests().filter { $0.hasPrefix(prefix) } }
}

@MainActor
@Suite(.serialized)
struct SyncCoreTests {
    init() { ParityDemo.setUp() }

    @Test("C1-01, SN-05: a core without sync: no server part, no Sync page, no timer")
    func c1_01_a_core_without_sync_shows_no_server_part_and_starts_no_timer() throws {
        let dir = ParityDemo.temporaryDirectory.appending(path: "e16s9-nosync-\(getpid())")
        try? FileManager.default.removeItem(at: dir)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let session = Session()
        session.settings().useFolder(folder: dir.path)
        let model = SyncModel(session: session, bookmarks: .plain, hasSync: false)
        model.start()
        model.startTicking()
        #expect(!model.isLooping, "no sync timer")
        #expect(model.resolutions.isEmpty && model.states.isEmpty && model.alert == nil)
        #expect(!LarsalSettingsPage.shown(sync: false).contains(.sync), "no Sync page in Settings")
        #expect(!VaultSettingsModel.Page.shown(sync: false).contains(.sync), "no Sync page in Vault Settings")
        #expect(LarsalSettingsPage.shown(sync: true) == LarsalSettingsPage.allCases)
        #expect(VaultSettingsModel.Page.shown(sync: true) == VaultSettingsModel.Page.allCases)
        // This test's own core syncs: the app's model ticks there.
        #expect(SyncModel.available == coreHasSync())
        let synced = SyncModel(session: session, bookmarks: .plain, hasSync: true)
        synced.startTicking()
        #expect(synced.isLooping)
        synced.stopTicking()
    }
}

@MainActor
@Suite(.serialized)
struct SyncAddServerTests {
    init() { ParityDemo.setUp() }

    @Test("SYN-01.2, SYN-01.14, LD-273 (8): nothing is sent before They match; then GET /v1/health comes first")
    func syn01_2_ld273_8_nothing_before_they_match() async throws {
        let rig = try SyncRig("add-server")
        rig.sync.start()
        let add = AddServerModel(session: rig.session)
        add.address = SyncWords.shown(rig.server.address())
        await add.read()
        #expect(add.step == .compare(rig.server.fingerprint()))
        #expect(rig.server.requests().isEmpty, "\(rig.server.requests())")
        #expect(rig.server.connections() == 1, "one handshake read the certificate")
        #expect(rig.session.syncServers().isEmpty, "nothing pinned before the answer")
        #expect(await add.match())
        #expect(rig.server.requests().first?.hasPrefix("GET health 200 ") == true, "\(rig.server.requests())")
        #expect(rig.session.syncServers() == [rig.server.address()])
    }

    @Test("SYN-01.2, LD-273 (8): Cancel sends and pins nothing; another certificate at They match pins nothing")
    func syn01_2_ld273_8_cancel_and_a_mismatch_send_nothing() async throws {
        let rig = try SyncRig("add-mismatch")
        rig.sync.start()
        var add = AddServerModel(session: rig.session)
        add.address = rig.server.address()
        await add.read()
        // Cancel: the sheet goes; nothing else happens.
        add = AddServerModel(session: rig.session)
        #expect(rig.server.requests().isEmpty && rig.session.syncServers().isEmpty)
        add.address = rig.server.address()
        await add.read()
        let compared = rig.server.fingerprint()
        #expect(add.step == .compare(compared))
        // The server now shows another certificate than the one compared.
        try rig.server.startAgain(freshCertificate: true)
        #expect(rig.server.fingerprint() != compared)
        #expect(await add.match() == false)
        guard case .failed(let text) = add.step else {
            Issue.record("no refusal: \(add.step)")
            return
        }
        #expect(text.contains("shows a different certificate"), "MSG-SYNC-CERT-CHANGED: \(text)")
        #expect(rig.server.requests().isEmpty, "\(rig.server.requests())")
        #expect(rig.session.syncServers().isEmpty)
    }
}

@MainActor
@Suite(.serialized)
struct SyncStatusTests {
    init() { ParityDemo.setUp() }

    @Test("SYN-03.13 T27: Synced with the time of the run; Offline when the server is off")
    func syn03_13_synced_then_offline() async throws {
        let rig = try await SyncRig.linked("status")
        let synced = try #require(rig.sync.states[rig.vault])
        #expect(synced.status == .synced)
        let time = Formats.time(Int64(try #require(synced.syncedAt) / 1_000))
        #expect(SyncLine(synced) == SyncLine(glyph: "cloud-check", tone: .positive, text: "Synced at " + time))
        rig.server.stop()
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.states[rig.vault]?.status == .offline }
        let offline = try #require(rig.sync.states[rig.vault])
        #expect(SyncLine(offline) == SyncLine(glyph: "cloud-slash", tone: .muted, text: "Offline"))
    }

    @Test("SYN-03.6 T08, SYN-03.13: Syncing while the run is open; MSG-SYNC-BUSY after the 3rd 412, no 4th try")
    func syn03_6_three_412s_end_in_busy() async throws {
        let rig = try await SyncRig.linked("busy")
        _ = try rig.session.addGroup(vault: rig.vault, parent: nil, name: "Travel", icon: 0, customIcon: nil)
        _ = try rig.session.save(vault: rig.vault)
        rig.server.refuseUploads(count: 3)
        // The run waits after its first 412 until let go, so it is open
        // while the line is read, whatever the load (no wall clock).
        rig.session.syncHoldWaits(held: true)
        defer { rig.session.syncHoldWaits(held: false) }
        try rig.session.syncNow(vault: rig.vault)
        let run = Task { await rig.sync.tick() }
        var syncing = false
        for _ in 0..<30_000 where !syncing {
            syncing = rig.sync.states[rig.vault]?.status == .syncing
            if !syncing { try await Task.sleep(for: .milliseconds(20)) }
        }
        rig.session.syncHoldWaits(held: false)
        await run.value
        #expect(syncing, "the status line read Syncing while the run was open")
        let busy = try #require(rig.sync.states[rig.vault])
        #expect(busy.status == .error && busy.messages.last?.id == "MSG-SYNC-BUSY", "\(busy)")
        #expect(
            SyncLine(busy)
                == SyncLine(
                    glyph: "warning", tone: .warning,
                    text: "The server's copy kept changing. Larsal will try again at the next sync."))
        #expect(rig.lines("PUT vault_put 412 ").count == 3, "\(rig.server.requests())")
        #expect(rig.lines("PUT vault_put 200 ").isEmpty)
    }

    @Test("SYN-01.2 T03: a changed certificate sends no request and shows MSG-SYNC-CERT-CHANGED")
    func syn01_2_cert_changed_stops_every_request() async throws {
        let rig = try await SyncRig.linked("cert")
        let before = rig.server.requests()
        try rig.server.startAgain(freshCertificate: true)
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.states[rig.vault]?.status == .error }
        let state = try #require(rig.sync.states[rig.vault])
        #expect(state.messages.last?.id == "MSG-SYNC-CERT-CHANGED", "\(state)")
        #expect(SyncLine(state).tone == .negative && SyncLine(state).text.contains("shows a different certificate"))
        #expect(rig.sync.alert?.id == "MSG-SYNC-CERT-CHANGED" && rig.sync.alertVault == rig.vault)
        rig.sync.answer("OK")
        #expect(rig.sync.alert == nil)
        rig.sync.syncNow(rig.vault)
        await rig.sync.tick()
        #expect(rig.server.requests() == before, "no request after the certificate changed")
    }

    @Test("SYN-03 Words: each alert has the card's buttons (Sign In, Skip, OK)")
    func syn03_words_each_alert_has_the_cards_buttons() {
        #expect(SyncAlertCard.buttons("MSG-SYNC-SIGNED-OUT") == ["Cancel", "Sign In"])
        #expect(SyncAlertCard.buttons("MSG-SYNC-OLD-KEY") == ["Merge anyway", "Skip"], "Skip the default (last)")
        for id in SyncModel.alerts.subtracting(["MSG-SYNC-SIGNED-OUT", "MSG-SYNC-OLD-KEY"]) {
            #expect(SyncAlertCard.buttons(id) == ["OK"], "\(id)")
        }
    }

    /// Words only: each status reached through the demo server is in
    /// SyncStatusTests and SyncRunTests (C1-04).
    @Test("SYN-03.13, words only: every status has its line; Error shows the last failure's own words")
    func syn03_13_words_only_every_status_has_its_line() {
        func line(_ status: SyncStatus, _ messages: [SyncMessage] = []) -> SyncLine {
            SyncLine(
                SyncState(
                    vault: 1, server: "https://127.0.0.1:8443", status: status, syncedAt: nil, messages: messages,
                    askKey: false, run: 0, alert: false))
        }
        #expect(line(.synced) == SyncLine(glyph: "cloud-check", tone: .positive, text: "Synced"))
        #expect(line(.syncing) == SyncLine(glyph: "arrows-clockwise", tone: .muted, text: "Syncing…", syncNow: false))
        #expect(line(.offline) == SyncLine(glyph: "cloud-slash", tone: .muted, text: "Offline"))
        #expect(line(.needsPassword) == SyncLine(glyph: "key", tone: .warning, text: "Needs password"))
        #expect(line(.replacedPassword) == SyncLine(glyph: "warning", tone: .warning, text: "Uses a replaced password"))
        #expect(line(.signedOut) == SyncLine(glyph: "sign-out", tone: .warning, text: "Signed out"))
        let words = "The vault file on this Mac is not the vault Larsal has open. Nothing was uploaded."
        #expect(
            line(.error, [SyncMessage(id: "MSG-SYNC-LOCAL-FILE", text: words)])
                == SyncLine(glyph: "warning-circle", tone: .negative, text: words))
        #expect(line(.error) == SyncLine(glyph: "warning-circle", tone: .negative, text: "Error"))
    }

    @Test("C1-09: MSG-SYNC-ERROR has one form, Rust's: no Swift file writes its words")
    func c1_09_msg_sync_error_has_one_form() throws {
        let folder = ParityDemo.root.appending(path: "macos/Larsal")
        let files = try FileManager.default.contentsOfDirectory(atPath: folder.path).filter { $0.hasSuffix(".swift") }
        #expect(files.contains("SyncViews.swift"))
        for file in files {
            let text = try String(contentsOf: folder.appending(path: file), encoding: .utf8)
            #expect(!text.contains("Your copy on this Mac is unchanged."), "\(file)")
        }
    }
}

/// C1-11: Add a server's code belongs to its address; a failed sign-up after
/// the pin is not a dead end.
@MainActor
@Suite(.serialized)
struct SyncAddServerRetryTests {
    /// The reads of the certificate in one test.
    final class Reads {
        var count = 0
    }

    init() { ParityDemo.setUp() }

    @Test("C1-11 (a), SYN-01.2: an address changed during the read pins nothing and sends nothing")
    func c1_11_a_the_code_belongs_to_the_address_it_was_read_for() async throws {
        let rig = try SyncRig("c111-a")
        rig.sync.start()
        let add = AddServerModel(session: rig.session)
        add.address = SyncWords.shown(rig.server.address())
        let real = add.fingerprint
        add.fingerprint = { session, address in
            await MainActor.run { add.address = "127.0.0.1:1" }
            return try await real(session, address)
        }
        await add.read()
        #expect(add.step == .address, "\(add.step)")
        #expect(await add.match() == false)
        // After the read: an edit clears the compare.
        add.fingerprint = real
        add.address = SyncWords.shown(rig.server.address())
        await add.read()
        #expect(add.step == .compare(rig.server.fingerprint()))
        add.address = "127.0.0.1:2"
        #expect(add.step == .address)
        #expect(await add.match() == false)
        #expect(rig.session.syncServers().isEmpty)
        #expect(rig.server.requests().isEmpty, "\(rig.server.requests())")
    }

    @Test("C1-11 (b), SYN-04.2: a failed sign-up after the pin: its words, Sign Up Again over the same pin, one read")
    func c1_11_b_a_failed_sign_up_is_tried_again() async throws {
        let rig = try SyncRig("c111-b")
        rig.sync.start()
        let reads = Reads()
        let add = AddServerModel(session: rig.session)
        add.address = SyncWords.shown(rig.server.address())
        let real = add.fingerprint
        add.fingerprint = { session, address in
            await MainActor.run { reads.count += 1 }
            return try await real(session, address)
        }
        await add.read()
        #expect(await add.pin())
        #expect(rig.session.syncServers() == [rig.server.address()])
        // The demo server stops after They match's pin: the sign-up fails.
        rig.server.stop()
        #expect(await add.signUp() == false)
        guard case .signUpFailed(let text) = add.step else {
            Issue.record("no sign-up failure: \(add.step)")
            return
        }
        #expect(text.contains("cannot be reached. Try again later."), "\(text)")
        // Back with the same certificate: Sign Up Again over the same pin.
        try rig.server.startAgain(freshCertificate: false)
        #expect(await add.signUp())
        #expect(reads.count == 1, "one certificate read in the whole test")
        #expect(rig.session.syncServers() == [rig.server.address()])
        try rig.unlock()
        try await rig.sync.put(rig.vault, file: rig.file, server: rig.server.address())
        #expect(rig.state?.status == .synced)
    }

    @Test("C1-11 (b): Cancel after a failed sign-up removes the server the sheet added")
    func c1_11_b_cancel_removes_the_server() async throws {
        let rig = try SyncRig("c111-cancel")
        rig.sync.start()
        let add = AddServerModel(session: rig.session)
        add.address = SyncWords.shown(rig.server.address())
        await add.read()
        #expect(await add.pin())
        rig.server.stop()
        #expect(await add.signUp() == false)
        add.cancel()
        #expect(rig.session.syncServers().isEmpty)
        try rig.server.startAgain(freshCertificate: false)
    }
}
