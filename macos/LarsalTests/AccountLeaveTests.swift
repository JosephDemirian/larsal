import AppKit
import Foundation
import LarsalCore
import Testing

/// E17-S4 round 3 (R3-3, R3-7): leaving a sheet while its call runs always
/// ends its request, with the address read then, and no call queued before
/// the leaving starts. Against Larsal's server in this process on 127.0.0.1
/// (KitDue's helpers); hidden, no focus, demo data only. Round 4 (R4-2): a
/// new sheet's first call waits for the left sheet's call and its cancel,
/// against a fake bridge.
@MainActor
@Suite(.serialized)
struct AccountLeaveTests {
    init() {
        ParityDemo.setUp()
    }

    @Test("SYN-05.5 (E17-S4, R3-3): Cancel while Continue runs on the code ends the request; a queued one never starts")
    func cancelWhileTheCodeRuns() async throws {
        let mac = try AccountRig("end-a")
        _ = try await mac.made()
        let new = try AccountRig("end-b", server: mac.rig.server)
        let app = new.settings()
        guard case .code(let code, _) = mac.session.syncAddMac(address: mac.address) else {
            throw AccountRig.Refused(shown: "Add a Mac gives no code")
        }
        let sheet = KitDue.newMac(new, app, .code)
        sheet.codeTyped(code)
        let joining = Task { await sheet.join() }
        await KitDue.running(sheet)
        #expect(sheet.busy && sheet.step == .code, "Continue runs")
        sheet.cancel()
        #expect(app.account == nil, "Cancel closes the sheet")
        await joining.value
        await sheet.serial {}
        for _ in 0..<3 {
            #expect(mac.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "not Waiting")
        }
        #expect(new.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "no request stays")
        #expect(sheet.step == .code, "the late answer changes nothing on the left sheet")
        // A Continue queued behind another call never starts once the sheet was left.
        guard case .code(let next, _) = mac.session.syncAddMac(address: mac.address) else {
            throw AccountRig.Refused(shown: "Add a Mac gives no code")
        }
        let queued = KitDue.newMac(new, app, .code)
        queued.codeTyped(next)
        let (gate, open) = AsyncStream<Void>.makeStream()
        let held = Task { await queued.serial { for await _ in gate { return } } }
        try await AccountUI.settle { queued.busy }
        let waiting = Task { await queued.join() }
        for _ in 0..<10_000 where queued.hasCode { await Task.yield() }
        // Behind it, a call that says when it is queued and whether it starts:
        // the leaving wipes the Continue's code, so only this one shows a start.
        let (said, say) = AsyncStream<String>.makeStream()
        let probe = Task {
            say.yield("queued")
            await queued.serial { say.yield("started") }
        }
        var heard = said.makeAsyncIterator()
        let first = await heard.next()
        #expect(first == "queued", "the probe waits behind the Continue")
        queued.cancel()
        open.finish()
        for task in [held, waiting, probe] { await task.value }
        await queued.serial {}
        say.finish()
        let after = await heard.next()
        #expect(after == nil, "R3-3: no call queued before the sheet was left starts")
        #expect(mac.session.syncApprovalPoll(address: mac.address).isWaiting, "R3-3: the queued Continue never ran")
        #expect(new.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED")
    }

    @Test("SYN-06.11, LD-220 (E17-S4, R3-3): Add a Mac left while it runs holds no late code and ends its request")
    func addMacLeftWhileItRuns() async throws {
        let mac = try AccountRig("end-add")
        _ = try await mac.made()
        let app = mac.settings()
        let sheet = AccountPageModel.accountSheet(app, mac.address, approving: true)
        sheet.polls = false
        app.account = sheet
        let adding = Task { await sheet.addMac() }
        await KitDue.running(sheet)
        #expect(sheet.busy && sheet.step == .addMac, "Add a Mac runs")
        #expect(SyncSheets.escape(app) && app.account == nil, "Escape closes it")
        await adding.value
        await sheet.serial {}
        #expect(sheet.code == nil && sheet.step == .addMac, "R3-3: the late code changes nothing")
        #expect(mac.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "its request ended")
    }

    @Test("SYN-06.12, SYN-04.8 (E17-S4, R3-3, R3-7): closing the kit-first sheet while it runs revokes its sign-in")
    func kitFirstLeftWhileItRuns() async throws {
        let mac = try AccountRig("end-first-a")
        let kit = try await mac.made()
        let rig = try SyncRig("e17s4-end-first-b", server: mac.rig.server)
        rig.sync.start()
        let settings = settingsModel(rig.session)
        settings.go(.sync)
        let sheet = AccountPageModel.kitSheet(settings)
        sheet.polls = false
        settings.account = sheet
        sheet.kitTyped(kit.text)
        let before = try mac.session.syncDevices(address: mac.address).count
        let recovering = Task { await sheet.recover() }
        await KitDue.running(sheet)
        #expect(sheet.busy && sheet.address.isEmpty, "Continue runs; the server is not known yet")
        SyncSheets.closed(settings)
        let next = AccountPageModel.kitSheet(settings)
        settings.account = next
        await recovering.value
        await sheet.serial {}
        #expect(settings.account === next, "the late answer closes no sheet opened since")
        #expect(sheet.address == mac.address, "the kit's Server line, read for the cancel")
        #expect(try mac.session.syncDevices(address: mac.address).count == before, "R3-7: its sign-in is revoked")
        #expect(rig.session.syncServers().isEmpty, "nothing added")
        #expect(rig.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "no kit is kept")
    }

    @Test("SYN-06.12 (E17-S4, R3-3, R3-7): leaving the kit's request, also under a message, revokes its sign-in")
    func leavingEndsTheKitRequest() async throws {
        let mac = try AccountRig("kit-end-a")
        let kit = try await mac.made()
        let new = try AccountRig("kit-end-b", server: mac.rig.server)
        let app = new.settings()
        let before = try mac.session.syncDevices(address: mac.address).count
        for leave in ["Escape", "a message"] {
            let sheet = KitDue.newMac(new, app, .kitEntry)
            sheet.kitTyped(kit.text)
            if leave == "Escape" {
                let recovering = Task { await sheet.recover() }
                await KitDue.running(sheet)
                #expect(sheet.busy && sheet.step == .kitEntry, "Continue runs")
                #expect(SyncSheets.escape(app))
                await recovering.value
            } else {
                await sheet.recover()
                let signedIn = try mac.session.syncDevices(address: mac.address).count
                #expect(sheet.step == .unlock && signedIn == before + 1, "the kit signed in")
                sheet.passwordTyped("not the account password")
                await sheet.unlock()
                #expect(sheet.showsMessage, "MSG-ACCOUNT-RESTORE-FAILED: the request stays for another try")
                SyncSheets.closed(app)
            }
            #expect(app.account == nil, "\(leave) closes the sheet")
            await sheet.serial {}
            #expect(try mac.session.syncDevices(address: mac.address).count == before, "\(leave): R3-7 revokes")
            #expect(new.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "\(leave)")
            #expect(new.session.syncAccount(address: mac.address)?.hasKeys != true, "\(leave): no keys")
        }
    }

    @Test("SYN-06.11 (E17-S4, R4-2): a new sheet's first call waits for the left sheet's call and its cancel")
    func newSheetWaitsForTheLeftOne() async throws {
        let bridge = GatedBridge(noHandle: Session.NoHandle())
        let address = "https://127.0.0.1:9"
        let sheets = (0..<2).map { _ in AccountModel(session: bridge, address: address) }
        for (sheet, code) in zip(sheets, ["AAAA BBBB", "CCCC DDDD"]) {
            sheet.polls = false
            sheet.step = .code
            sheet.codeTyped(code)
        }
        let (first, second) = (sheets[0], sheets[1])
        let joining = Task { await first.join() }
        try await AccountUI.settle { bridge.calls == ["claim 1"] }
        first.cancel()
        let next = Task { await second.join() }
        // R5-5: the waiting sheet is busy at once, so only the bridge tells a start.
        let started = { bridge.calls.contains("claim 2") }
        for _ in 0..<10_000 where !started() { await Task.yield() }
        #expect(!started(), "R4-2: the new sheet waits for the left sheet's slow claim")
        bridge.claimGate.signal()
        try await AccountUI.settle { bridge.calls.contains("cancel") }
        for _ in 0..<10_000 where !started() { await Task.yield() }
        #expect(!started(), "R4-2: and for its cancel")
        bridge.cancelGate.signal()
        await joining.value
        await next.value
        #expect(bridge.calls == ["claim 1", "cancel", "claim 2"], "one chain")
        #expect(second.step == .waiting && first.step == .code, "the new sheet's own request; the left one unchanged")
    }

    @Test("SYN-06.7 (E17-S4, R5-5): a sheet waiting on the chain is busy at once: two presses, one create")
    func waitingSheetIsBusyAtOnce() async throws {
        let bridge = GatedBridge(noHandle: Session.NoHandle())
        let address = "https://127.0.0.1:9"
        let left = AccountModel(session: bridge, address: address)
        left.polls = false
        left.step = .code
        left.codeTyped("AAAA BBBB")
        let joining = Task { await left.join() }
        try await AccountUI.settle { bridge.calls == ["claim 1"] }
        left.cancel()
        let sheet = AccountModel(session: bridge, address: address)
        sheet.step = .signUp
        sheet.passwordTyped(AccountRig.password)
        sheet.repeatTyped(AccountRig.password)
        let host = AccountUI.host(AccountSheet(model: sheet))
        try await AccountUI.press(host, "Create Account")
        await KitDue.running(sheet)
        try await AccountUI.render(host)
        #expect(KitDue.enabled(host, "Create Account") == false, "R5-5: off from the first press on")
        // The second press, as the Mac takes one: a button that is off takes none.
        if KitDue.enabled(host, "Create Account") != false { try await AccountUI.press(host, "Create Account") }
        try await AccountUI.render(host)
        bridge.claimGate.signal()
        bridge.cancelGate.signal()
        await joining.value
        try await AccountUI.settle { bridge.calls.contains("create") }
        await sheet.serial {}
        #expect(bridge.calls == ["claim 1", "cancel", "create"], "R5-5: two presses while the chain waits, one create")
    }

    @Test("SYN-03.3, SYN-06.11 (E17-S4, R5-6): a sheet's init makes no bridge call; it shows its caller's fingerprint")
    func initMakesNoBridgeCall() {
        let bridge = GatedBridge(noHandle: Session.NoHandle())
        let sheet = AccountModel(
            session: bridge, address: "https://127.0.0.1:9", fingerprint: SyncFrameDemo.fingerprint, approving: true)
        #expect(bridge.calls.isEmpty, "R5-6: nothing reads the bridge on the main actor")
        #expect(sheet.fingerprint == SyncFrameDemo.fingerprint && sheet.step == .addMac)
    }
}

/// R4-2: a fake bridge (no Rust session behind it) whose first claim and
/// whose cancel wait for the test, and which writes down each call it takes.
nonisolated final class GatedBridge: Session, @unchecked Sendable {
    let claimGate = DispatchSemaphore(value: 0)
    let cancelGate = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var said: [String] = []

    var calls: [String] { lock.withLock { said } }

    override func syncAccount(address: String) -> SyncAccount? {
        lock.withLock { said.append("account") }
        return nil
    }

    override func syncCreateAccount(address: String, typed: AccountTyped) -> SyncCreated {
        lock.withLock { said.append("create") }
        return .refused(message: SyncMessage(id: "MSG-SYNC-UNREACHABLE", text: "The server cannot be reached."))
    }

    override func syncJoinAccount(address: String, typed: AccountTyped) -> SyncApproval {
        let first = lock.withLock {
            said.append(said.contains("claim 1") ? "claim 2" : "claim 1")
            return said == ["claim 1"]
        }
        if first { claimGate.wait() }
        return .waiting(leftMs: 900_000)
    }

    override func syncApprovalCancel(address: String) {
        lock.withLock { said.append("cancel") }
        cancelGate.wait()
    }
}
