import AppKit
import LarsalCore
import Testing

// E16-S9 round 2: the runs' alerts (C1-03) and the server copy's key
// (C1-02), through the demo server (SyncRig, SyncTests.swift).
extension SyncRig {
    /// C1-03's seam: holds the session's tick after its runs, asks for a run
    /// of `vault` and waits until its report is recorded (its run number
    /// moves); `read` runs then, before the tick gives its states, as the
    /// app's 250 ms watch reads them. `true` when the run was recorded.
    func heldRun(_ vault: UInt64, read: () -> Void) async throws -> Bool {
        let before = session.syncState(vault: vault)?.run ?? 0
        session.syncHoldTick(held: true)
        try session.syncNow(vault: vault)
        let tick = Task { await sync.tick() }
        var ran = false
        for _ in 0..<3_000 where !ran {
            ran = (session.syncState(vault: vault)?.run ?? 0) != before
            if !ran { try? await Task.sleep(for: .milliseconds(20)) }
        }
        read()
        session.syncHoldTick(held: false)
        await tick.value
        return ran
    }
}

/// C1-03: each finished run's alert shows exactly once, by the run's number
/// from one counter of the session; a second alert waits for the first.
@MainActor
@Suite(.serialized)
struct SyncRunAlertTests {
    init() { ParityDemo.setUp() }

    @Test("C1-03: two vaults' runs alert in one tick: each alert once, in run order, not again on the next tick")
    func c1_03_two_vaults_alert_in_one_tick_each_once_in_run_order() async throws {
        let rig = try await SyncRig.linked("c103-two")
        // The second vault, Work, on the same server; its old file kept.
        let work = rig.dir.appending(path: "Work.larsalvault")
        try FileManager.default.copyItem(
            at: ParityDemo.root.appending(path: "testdata/option-a-work.larsalvault"), to: work)
        let old = rig.dir.appending(path: "Work old.larsalvault")
        try FileManager.default.copyItem(at: work, to: old)
        let file = try #require(SyncModel.canonical(work))
        let second = try rig.session.open(path: file)
        #expect(try rig.session.unlock(vault: second, password: "demo-pass-8", keyFile: nil) == .unlocked)
        try await rig.sync.put(second, file: file, server: rig.server.address())
        // A change on this Mac goes up: the newest time it has seen passes the old file's.
        _ = try rig.session.addGroup(vault: second, parent: nil, name: "Travel", icon: 0, customIcon: nil)
        _ = try rig.session.save(vault: second)
        let put = rig.session.syncState(vault: second)?.run ?? 0
        try rig.session.syncNow(vault: second)
        try await rig.settle { (rig.session.syncState(vault: second)?.run ?? 0) > put }
        #expect(rig.session.syncState(vault: second)?.status == .synced)
        // Another Mac of the account: a weaker key derivation for Personal
        // (MSG-SYNC-WEAKER) and Work's old file under a new number
        // (MSG-SYNC-WENT-BACK), each uploaded signed.
        try rig.server.accountKeys(app: rig.session)
        try rig.server.otherMac(app: rig.session, vault: rig.vault, password: "demo-pass-7", change: "weaker")
        try rig.server.otherMac(app: rig.session, vault: second, password: "demo-pass-8", change: "old:" + old.path)
        // Both runs in one tick.
        try rig.session.syncNow(vault: rig.vault)
        try rig.session.syncNow(vault: second)
        await rig.sync.tick()
        let queued = rig.sync.queue
        #expect(Set(queued.map(\.message.id)) == ["MSG-SYNC-WEAKER", "MSG-SYNC-WENT-BACK"], "\(queued)")
        #expect(Set(queued.map(\.vault)) == [rig.vault, second])
        #expect(queued.count == 2 && queued.map(\.run) == queued.map(\.run).sorted() && queued[0].run < queued[1].run)
        // Each once, in run order: the second waits for the first.
        guard queued.count == 2 else { return }
        #expect(rig.sync.alert == queued[0].message && rig.sync.alertVault == queued[0].vault)
        rig.sync.answer("OK")
        #expect(rig.sync.alert == queued[1].message && rig.sync.alertVault == queued[1].vault)
        rig.sync.answer("OK")
        #expect(rig.sync.alert == nil)
        // Not again on the next tick, nor on a read.
        await rig.sync.tick()
        rig.sync.refresh()
        #expect(rig.sync.queue.isEmpty, "\(rig.sync.queue)")
    }

    @Test("C1-03: a relock and unlock between two alerting runs of one vault: both alerts show, each once")
    func c1_03_a_relock_between_two_alerting_runs_shows_both_once() async throws {
        let rig = try await SyncRig.linked("c103-relock")
        try rig.server.startAgain(freshCertificate: true)
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.alert != nil }
        let first = try #require(rig.sync.queue.first)
        #expect(first.message.id == "MSG-SYNC-CERT-CHANGED" && first.vault == rig.vault)
        rig.sync.answer("OK")
        #expect(rig.sync.alert == nil)
        try rig.session.lock(vault: rig.vault)
        #expect(try rig.session.unlock(vault: rig.vault, password: "demo-pass-7", keyFile: nil) == .unlocked)
        rig.sync.refresh()
        #expect(rig.sync.alert == nil, "the answered run's alert does not come back after the unlock")
        // The next run is held after it is recorded: the watch's read sees
        // it before the tick gives its states.
        let ran = try await rig.heldRun(rig.vault) { rig.sync.refresh() }
        #expect(ran)
        #expect(rig.sync.queue.map(\.message.id) == ["MSG-SYNC-CERT-CHANGED"], "\(rig.sync.queue)")
        #expect((rig.sync.queue.first?.run ?? 0) > first.run)
        rig.sync.answer("OK")
        await rig.sync.tick()
        rig.sync.refresh()
        #expect(rig.sync.alert == nil, "each run's alert once")
    }

    @Test("SYN-03.10 (C2R2-F1): a changed certificate's box once; 60-second ticks show none; Sync now shows it again")
    func syn03_10_c2r2_f1_cert_changed_box_once_ticks_none_sync_now_again() async throws {
        let rig = try await SyncRig.linked("c2r2-f1-cert")
        try rig.server.startAgain(freshCertificate: true)
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.alert != nil }
        #expect(rig.sync.alert?.id == "MSG-SYNC-CERT-CHANGED" && rig.sync.alertVault == rig.vault)
        rig.sync.answer("OK")
        let sent = rig.server.requests()
        // Two 60-second ticks: each runs (its number moves), with no box and no request.
        for _ in 0..<2 {
            let before = rig.sync.states[rig.vault]?.run ?? 0
            rig.session.syncClockAhead(ms: 61_000)
            await rig.sync.tick()
            let state = try #require(rig.sync.states[rig.vault])
            #expect(state.run > before, "the 60-second tick's run reported")
            #expect(!state.alert, "Rust: the same failure again from the timer shows no box")
            #expect(rig.sync.alert == nil && rig.sync.queue.isEmpty, "\(rig.sync.queue)")
            #expect(SyncLine(state).text.contains("shows a different certificate"), "the status line keeps the words")
        }
        #expect(rig.server.requests() == sent, "no request: \(rig.server.requests())")
        // Sync now is the user acting: the box shows again, and nothing is sent.
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.alert != nil }
        #expect(rig.sync.alert?.id == "MSG-SYNC-CERT-CHANGED", "Sync now shows the box again")
        #expect(rig.server.requests() == sent, "no request: \(rig.server.requests())")
    }

    @Test("SYN-03.13 (C2R2-F1): two failures of one vault before the first is answered: one queue entry")
    func syn03_13_c2r2_f1_two_failures_of_one_vault_one_queue_entry() async throws {
        let rig = try await SyncRig.linked("c2r2-f1-two")
        rig.server.refuseSessions(on: true)
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.alert != nil }
        #expect(rig.sync.alert?.id == "MSG-SYNC-SIGNED-OUT", "\(rig.sync.queue)")
        // Unanswered, a second, different failure of the same vault.
        rig.server.refuseSessions(on: false)
        try rig.server.startAgain(freshCertificate: true)
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.states[rig.vault]?.messages.last?.id == "MSG-SYNC-CERT-CHANGED" }
        let state = try #require(rig.sync.states[rig.vault])
        #expect(state.alert, "Rust: the second failure's box would show")
        #expect(rig.sync.queue.count == 1, "one queue entry per vault: \(rig.sync.queue)")
        #expect(rig.sync.alert?.id == "MSG-SYNC-SIGNED-OUT")
        #expect(SyncLine(state).text.contains("shows a different certificate"), "the newer words in the status line")
        rig.sync.answer("OK")
        #expect(rig.sync.queue.isEmpty, "the newer alert was not queued: \(rig.sync.queue)")
    }
}

/// C1-02: MSG-SYNC-OTHER-KEY's sheet and MSG-SYNC-OLD-KEY's answer through
/// the demo server, with another Mac of the account (SYN-03.8, SYN-03.9).
@MainActor
@Suite(.serialized)
struct SyncKeyTests {
    init() { ParityDemo.setUp() }

    @Test("C1-02, SYN-03.8 T18: the sheet once per asking run; Cancel and two 60-second ticks send no PUT")
    func c1_02_t18_the_key_sheet_once_cancel_and_two_ticks() async throws {
        let rig = try await SyncRig.linked("c102-t18")
        // Another Mac changes the master password and uploads first (T13's A).
        try rig.server.accountKeys(app: rig.session)
        let before = rig.server.requests().count
        try rig.server.otherMac(
            app: rig.session, vault: rig.vault, password: "demo-pass-7", change: "password:demo-pass-8")
        #expect(rig.server.requests().count > before, "the other Mac's requests are in the server's log")
        // The run that asks is read first by the watch, while the tick is held.
        let ran = try await rig.heldRun(rig.vault) {
            rig.sync.refresh()
            #expect(rig.sync.keySheet == rig.vault, "the run asks for the copy's password")
            rig.sync.cancelKey()
        }
        #expect(ran)
        let state = try #require(rig.sync.states[rig.vault])
        #expect(state.status == .needsPassword && state.messages.last?.id == "MSG-SYNC-OTHER-KEY", "\(state)")
        #expect(rig.sync.keySheet == nil, "the tick's states open no sheet the user cancelled")
        rig.sync.refresh()
        #expect(rig.sync.keySheet == nil, "nor does a read after Cancel")
        // T18: two 60-second ticks, each run reaching the server.
        let puts = rig.lines("PUT ").count
        for _ in 0..<2 {
            let sent = rig.server.requests().count
            rig.session.syncClockAhead(ms: 61_000)
            await rig.sync.tick()
            #expect(rig.server.requests().count > sent, "the 60-second tick's run is in the request log")
            #expect(rig.sync.states[rig.vault]?.status == .needsPassword)
            #expect(rig.sync.keySheet == nil, "no sheet on a 60-second tick")
        }
        #expect(rig.lines("PUT ").count == puts, "no PUT: \(rig.server.requests())")
        // The status line opens it again; so does Sync now.
        rig.sync.openKey(rig.vault)
        #expect(rig.sync.keySheet == rig.vault)
        rig.sync.cancelKey()
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.keySheet != nil }
        #expect(rig.sync.keySheet == rig.vault, "Sync now asks again")
        // Open with the copy's password: the run opens the copy and merges.
        // This Mac had nothing the copy lacks, so the merge's change list is
        // empty and nothing goes up (SYN-03.5 step 3).
        rig.sync.openCopy(rig.vault, password: "demo-pass-8")
        #expect(rig.sync.keySheet == nil)
        try await rig.settle { rig.sync.states[rig.vault]?.status == .synced }
        #expect(rig.sync.states[rig.vault]?.status == .synced, "\(String(describing: rig.sync.states[rig.vault]))")
        #expect(rig.lines("PUT ").count == puts, "an empty change list uploads nothing: \(rig.server.requests())")
    }

    @Test("C1-02, SYN-03.9 T15: MSG-SYNC-OLD-KEY waits for the user; Skip uploads this Mac's vault")
    func c1_02_t15_old_key_waits_for_the_user_and_skip_uploads() async throws {
        let rig = try await SyncRig.linked("c102-t15")
        try rig.server.accountKeys(app: rig.session)
        // B edits under the old password and uploads first.
        try rig.server.otherMac(app: rig.session, vault: rig.vault, password: "demo-pass-7", change: "edit")
        // A changes its password (it retires demo-pass-7).
        let settings = VaultSettings(session: rig.session, vault: rig.vault)
        _ = try settings.setPassword(text: "demo-pass-8")
        _ = try settings.setRepeat(text: "demo-pass-8")
        #expect(try settings.changePassword(answers: [.weakPassword]) == .done)
        _ = try rig.session.save(vault: rig.vault)
        // A's run: the copy opens with another password: the sheet.
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.keySheet != nil }
        #expect(rig.sync.keySheet == rig.vault)
        // The user gives the old password: it matches A's retired key.
        rig.sync.openCopy(rig.vault, password: "demo-pass-7")
        try await rig.settle { rig.sync.alert?.id == "MSG-SYNC-OLD-KEY" }
        #expect(rig.sync.alert?.id == "MSG-SYNC-OLD-KEY" && rig.sync.alertVault == rig.vault)
        #expect(rig.sync.states[rig.vault]?.status == .replacedPassword)
        #expect(SyncAlertCard.buttons("MSG-SYNC-OLD-KEY").last == "Skip")
        // No timer answers it: two 60-second ticks send nothing and the status stays.
        let sent = rig.server.requests()
        for _ in 0..<2 {
            rig.session.syncClockAhead(ms: 61_000)
            await rig.sync.tick()
            #expect(rig.sync.states[rig.vault]?.status == .replacedPassword)
            #expect(rig.sync.alert?.id == "MSG-SYNC-OLD-KEY")
        }
        #expect(rig.server.requests() == sent, "no run while the answer waits")
        #expect(rig.sync.queue.count == 1, "its alert once")
        // Skip: nothing of B's copy taken; A uploads its own vault.
        let puts = rig.lines("PUT ").count
        rig.sync.answer("Skip")
        await rig.sync.answering?.value
        #expect(rig.sync.alert == nil)
        try await rig.settle { rig.sync.states[rig.vault]?.status == .synced }
        #expect(rig.sync.states[rig.vault]?.status == .synced, "\(String(describing: rig.sync.states[rig.vault]))")
        #expect(rig.lines("PUT ").count > puts, "A's vault went up")
        let titles = try rig.session.list(vault: rig.vault, view: .all).rows.map(\.title)
        #expect(!titles.isEmpty)
    }
}

/// C1-04: Signed out from the demo server's own 401s (SYN-03.10).
@MainActor
@Suite(.serialized)
struct SyncSignedOutTests {
    init() { ParityDemo.setUp() }

    @Test("C1-04, SYN-03.10 T19: Signed out from the server's own 401s; Sign In signs in once and syncs")
    func c1_04_signed_out_from_the_servers_own_401s() async throws {
        let rig = try await SyncRig.linked("c104")
        #expect(rig.sync.states[rig.vault]?.status == .synced)
        rig.server.refuseSessions(on: true)
        let mark = rig.server.requests().count
        rig.sync.syncNow(rig.vault)
        try await rig.settle { rig.sync.states[rig.vault]?.status == .signedOut }
        let state = try #require(rig.sync.states[rig.vault])
        #expect(state.status == .signedOut && state.messages.last?.id == "MSG-SYNC-SIGNED-OUT", "\(state)")
        #expect(SyncLine(state) == SyncLine(glyph: "sign-out", tone: .warning, text: "Signed out"))
        // The vault request's 401, then one sign-in that answers 401: no more.
        let run = Array(rig.server.requests().dropFirst(mark))
        #expect(run.count == 2, "\(run)")
        #expect(run.first?.hasPrefix("GET vault_get 401 ") == true, "\(run)")
        #expect(run.last?.hasPrefix("POST challenge 401 ") == true, "\(run)")
        #expect(rig.sync.alert?.id == "MSG-SYNC-SIGNED-OUT" && rig.sync.alertVault == rig.vault)
        // Served again: Sign In's run signs in, then makes its vault request.
        rig.server.refuseSessions(on: false)
        let again = rig.server.requests().count
        rig.sync.answer("Sign In")
        try await rig.settle { rig.sync.states[rig.vault]?.status == .synced }
        #expect(rig.sync.states[rig.vault]?.status == .synced)
        let next = Array(rig.server.requests().dropFirst(again))
        #expect(next.count == 3, "\(next)")
        #expect(next.first?.hasPrefix("POST challenge 200 ") == true, "\(next)")
        #expect(next.dropFirst().first?.hasPrefix("POST signin 200 ") == true, "\(next)")
        #expect(next.last?.hasPrefix("GET vault_get ") == true, "\(next)")
    }
}
