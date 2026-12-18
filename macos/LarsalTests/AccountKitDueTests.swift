import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E17-S4 round 3's sheets and page against Larsal's server in this process
/// on 127.0.0.1: the Recovery Kit is due until Done (R3-1), and leaving a
/// sheet always ends its request (R3-3). Hidden, no focus, demo data only;
/// the device keys are software test-seam keys (LD-317 (2)).
@MainActor
enum KitDue {
    /// MSG-ACCOUNT-KIT-DUE (proposed words, R3-1; R5-2: no password check promised).
    static let row =
        "Create Account did not finish on this Mac. "
        + "Finishing it sets your account password and shows your Recovery Kit."
    /// The exits that leave a sheet at once, whatever it shows (R3-1).
    static let exits = ["closing", "lock", "quit"]
    static let already = SyncMessage(id: "MSG-ACCOUNT-ALREADY", text: "This Mac already has an account on this server.")

    /// The sign-up sheet over Settings › Sync with `typed` in both fields;
    /// its own `center` hears a lock and a quit.
    static func signUp(_ mac: AccountRig, _ app: LarsalSettingsModel, _ typed: String) -> (AccountModel, NSView) {
        let sheet = AccountPageModel.accountSheet(app, mac.address, approving: false)
        sheet.center = NotificationCenter()
        sheet.step = .signUp
        app.account = sheet
        sheet.passwordTyped(typed)
        sheet.repeatTyped(typed)
        return (sheet, AccountUI.host(AccountSheet(model: sheet)))
    }

    /// The new Mac's sheet at `step`.
    static func newMac(_ mac: AccountRig, _ app: LarsalSettingsModel, _ step: AccountModel.Step) -> AccountModel {
        let sheet = AccountPageModel.accountSheet(app, mac.address, approving: false)
        sheet.polls = false
        sheet.step = step
        app.account = sheet
        return sheet
    }

    /// Closing the settings window, a lock of everything, or a quit.
    static func leave(_ exit: String, _ app: LarsalSettingsModel, _ sheet: AccountModel) {
        switch exit {
        case "closing": SyncSheets.closed(app)
        case "lock": sheet.center.post(name: .appLockedEverything, object: sheet.session)
        default: sheet.center.post(name: NSApplication.willTerminateNotification, object: nil)
        }
    }

    /// The sheet's first call has started: its turn in the chain came and
    /// its bridge call runs. R5-5: `busy` comes earlier, with the press.
    static func running(_ sheet: AccountModel) async {
        for _ in 0..<10_000 where sheet.started == 0 { await Task.yield() }
    }

    /// Create Account runs: the sign-up's entry is saved, due, before its
    /// keys go out (R3-1); the read waits for the call's own lock.
    static func entered(_ mac: AccountRig) async throws {
        for _ in 0..<5_000 where mac.session.syncAccount(address: mac.address)?.accountId == nil {
            try await Task.sleep(for: .milliseconds(2))
        }
    }

    /// Settings › Sync hosted offscreen, once the page read the account.
    static func page(_ settings: LarsalSettingsModel) async throws -> (AccountPageModel, NSView) {
        let host = AccountUI.host(LarsalSettingsView(model: settings), CGSize(width: 900, height: 680))
        try await AccountUI.render(host)
        try await AccountUI.settle { settings.accountPage?.account != nil }
        return (try #require(settings.accountPage, "the page's model"), host)
    }

    /// Whether the button `name` on `host` takes a press.
    static func enabled(_ host: NSView, _ name: String) -> Bool? {
        QrDemo.named(host, name).first?.isAccessibilityEnabled?()
    }

    /// Create Account on a new sign-up sheet while the kit is due; with
    /// `other`, another password first meets the server's keys: no kit.
    static func shown(_ mac: AccountRig, _ app: LarsalSettingsModel, other: Bool) async throws -> SyncKit {
        let (sheet, host) = signUp(mac, app, other ? "another demo account pass" : AccountRig.password)
        if other {
            await sheet.create()
            let words =
                "This account was made with another account password. Type that password to see the Recovery Kit."
            #expect(sheet.step == .message(SyncMessage(id: "MSG-ACCOUNT-OTHER-PASSWORD", text: words)))
            #expect(sheet.kit == nil && mac.session.syncAccount(address: mac.address)?.kitDue == true, "still due")
            sheet.messageDone()
            sheet.passwordTyped(AccountRig.password)
            sheet.repeatTyped(AccountRig.password)
        }
        try await AccountUI.press(host, "Create Account")
        try await AccountUI.settle { sheet.step == .kit }
        return try #require(sheet.kit, "the kit while it is due")
    }
}

@MainActor
@Suite(.serialized)
struct AccountKitDueTests {
    init() {
        ParityDemo.setUp()
    }

    @Test("SYN-06.7 (E17-S4, R3-1): while Create Account runs, its Cancel and Create Account are off")
    func createAccountRunsButtonsOff() async throws {
        let mac = try AccountRig("busy-buttons")
        let settings = mac.settings()
        let (sheet, host) = KitDue.signUp(mac, settings, AccountRig.password)
        // A call before Create Account holds the sheet busy at the sign-up, as Create Account's own does.
        let (gate, open) = AsyncStream<Void>.makeStream()
        let held = Task { await sheet.serial { for await _ in gate { return } } }
        try await AccountUI.settle { sheet.busy }
        try await AccountUI.render(host)
        #expect(KitDue.enabled(host, "Cancel") == false, "R3-1: Cancel is off")
        #expect(KitDue.enabled(host, "Create Account") == false, "Create Account is off")
        open.finish()
        await held.value
        try await AccountUI.render(host)
        #expect(KitDue.enabled(host, "Cancel") == true, "on again after the call")
        sheet.cancel()
        #expect(settings.account == nil)
    }

    @Test("SYN-06.7 (E17-S4, R3-1): while Create Account runs and on the kit, Escape and Cancel do nothing")
    func createAccountRunsKeepsTheSheet() async throws {
        let mac = try AccountRig("busy-keys")
        let settings = mac.settings()
        let (sheet, _) = KitDue.signUp(mac, settings, AccountRig.password)
        let creating = Task { await sheet.create() }
        await KitDue.running(sheet)
        #expect(sheet.busy && sheet.step == .signUp, "Create Account runs")
        #expect(SyncSheets.escape(settings), "Escape is taken")
        sheet.cancel()
        #expect(settings.account === sheet && sheet.passwordLength > 0, "R3-1: Escape and Cancel do nothing")
        await creating.value
        #expect(sheet.step == .kit && sheet.kit != nil, "the kit shows")
        #expect(SyncSheets.escape(settings))
        sheet.cancel()
        #expect(settings.account === sheet && sheet.kit != nil, "the kit's own sheet stays until Done")
    }

    @Test("SYN-06.7 (E17-S4, R3-1): closing, a lock and a quit while Create Account runs close it and wipe the fields")
    func exitsWhileCreateAccountRuns() async throws {
        for exit in KitDue.exits {
            let mac = try AccountRig("busy-" + exit)
            let settings = mac.settings()
            let page = AccountPageModel(session: mac.session)
            settings.accountPage = page
            let (sheet, host) = KitDue.signUp(mac, settings, AccountRig.password)
            try await AccountUI.render(host)
            let creating = Task { await sheet.create() }
            try await KitDue.entered(mac)
            #expect(sheet.busy && sheet.step == .signUp, "\(exit): Create Account runs")
            KitDue.leave(exit, settings, sheet)
            try await AccountUI.settle { settings.account == nil }
            #expect(settings.account == nil, "\(exit) closes the sheet at once")
            #expect(sheet.passwordLength == 0 && sheet.typed.password().isEmpty, "\(exit) wipes what was typed")
            await creating.value
            #expect(sheet.kit == nil && !AccountUI.holds(sheet, "Recovery Kit\nFormat"), "\(exit): no kit kept")
            try await AccountUI.settle { page.account?.kitDue == true }
            #expect(page.account?.kitDue == true, "\(exit): the page reads it due")
        }
    }

    @Test("SYN-06.7 (E17-S4, R3-1): a kit that comes after the sheet was left is dropped where it arrives")
    func lateKitIsDropped() async throws {
        let mac = try AccountRig("late-kit")
        let settings = mac.settings()
        let (sheet, _) = KitDue.signUp(mac, settings, AccountRig.password)
        let creating = Task { await sheet.create() }
        try await KitDue.entered(mac)
        sheet.leave()
        let (next, _) = KitDue.signUp(mac, settings, AccountRig.password)
        await creating.value
        #expect(sheet.kit == nil && sheet.step == .signUp, "R3-1: the late kit is in no model")
        #expect(!AccountUI.holds(sheet, "Recovery Kit\nFormat"))
        #expect(settings.account === next, "the late answer closes no sheet opened since")
        #expect(mac.session.syncAccount(address: mac.address)?.kitDue == true, "it stays due")
    }

    @Test("SYN-06.7 (E17-S4, R3-1): the kit stays due: the same kit after closing, a lock and a quit, until Done")
    func kitDueUntilDone() async throws {
        let mac = try AccountRig("due")
        let settings = mac.settings()
        // The keys' PUT never arrives: the server refuses the sign-in after the sign-up.
        mac.rig.server.refuseSessions(on: true)
        let (first, _) = KitDue.signUp(mac, settings, AccountRig.password)
        await first.create()
        mac.rig.server.refuseSessions(on: false)
        #expect(first.kit == nil && first.showsMessage, "no kit: the keys never reached the server")
        SyncSheets.closed(settings)
        #expect(mac.session.syncAccount(address: mac.address)?.kitDue == true, "due from the sign-up's own save")
        var text: String?
        for exit in KitDue.exits {
            let kit = try await KitDue.shown(mac, settings, other: exit == "lock")
            if let text { #expect(kit.text == text, "\(exit): the same kit, byte for byte") }
            text = kit.text
            let sheet = try #require(settings.account, "the kit's sheet")
            #expect(SyncSheets.escape(settings))
            sheet.cancel()
            #expect(settings.account === sheet && sheet.kit != nil, "\(exit): Escape and Cancel do nothing on it")
            KitDue.leave(exit, settings, sheet)
            try await AccountUI.settle { settings.account == nil }
            #expect(settings.account == nil && sheet.kit == nil, "\(exit) closes the kit's sheet and drops the kit")
            #expect(!AccountUI.holds(sheet, kit.secret), "\(exit): no copy in the model")
            #expect(mac.session.syncAccount(address: mac.address)?.kitDue == true, "\(exit): still due")
        }
        let kit = try await KitDue.shown(mac, settings, other: false)
        #expect(kit.text == text, "the same kit until Done")
        let sheet = try #require(settings.account, "the kit's sheet")
        try await AccountUI.press(AccountUI.host(AccountSheet(model: sheet)), "Done")
        #expect(settings.account == nil && mac.session.syncAccount(address: mac.address)?.kitDue == false, "Done")
        let (again, _) = KitDue.signUp(mac, settings, AccountRig.password)
        await again.create()
        #expect(again.kit == nil && again.step == .message(KitDue.already), "after Done no route shows the kit")
    }

    @Test("SYN-06.7 (E17-S4, R3-1): while the kit is due, one row replaces the restore rows and Add a Mac is off")
    func dueRowOnThePage() async throws {
        let mac = try AccountRig("due-page")
        let (session, address, typed) = (mac.session, mac.address, try AccountRig.typed())
        let made = await Task.detached { session.syncCreateAccount(address: address, typed: typed) }.value
        guard case .kit(let kit) = made else { throw AccountRig.Refused(shown: "\(made)") }
        let settings = mac.settings()
        let (page, host) = try await KitDue.page(settings)
        try await AccountUI.render(host)
        #expect(KitDue.enabled(host, "Add a Mac…") == false, "R3-1: Add a Mac… is off while the kit is due")
        #expect(QrDemo.texts(host).contains(KitDue.row), "MSG-ACCOUNT-KIT-DUE's row")
        #expect(QrDemo.named(host, "Add This Mac…").isEmpty && QrDemo.named(host, "Use Recovery Kit…").isEmpty)
        // A stopped account shows the stop and its restores, as before.
        var account = try #require(page.account)
        account.stopped = true
        page.account = account
        try await AccountUI.render(host)
        #expect(!QrDemo.texts(host).contains(KitDue.row) && !QrDemo.named(host, "Use Recovery Kit…").isEmpty)
        account.stopped = false
        page.account = account
        try await AccountUI.press(host, "Show Recovery Kit…")
        let sheet = try #require(settings.account, "the sign-up sheet")
        #expect(sheet.step == .signUp && !sheet.approving && sheet.address == mac.address, "e16-s8-sign-up as it is")
        sheet.passwordTyped(AccountRig.password)
        sheet.repeatTyped(AccountRig.password)
        await sheet.create()
        #expect(sheet.kit?.text == kit.text, "the kit Create Account gave first")
        try await AccountUI.press(AccountUI.host(AccountSheet(model: sheet)), "Done")
        try await AccountUI.settle { page.account?.kitDue == false }
        try await AccountUI.render(host)
        #expect(!QrDemo.texts(host).contains(KitDue.row) && QrDemo.named(host, "Show Recovery Kit…").isEmpty)
        #expect(KitDue.enabled(host, "Add a Mac…") == true, "Add a Mac… is on after Done")
        try await AccountUI.press(host, "Add a Mac…")
        let adding = try #require(settings.account, "Add a Mac's sheet")
        #expect(adding.approving && adding.fingerprint == mac.rig.server.fingerprint(), "R5-6: the page's fingerprint")
        adding.cancel()
        await adding.serial {}
    }

    @Test("W-21, LD-268 (E17-S4, R3-1): the page's Recovery Kit row, offscreen")
    func dueRowShot() async throws {
        let rig = try AccountRig("due-shot")
        _ = try await rig.made()
        let model = rig.settings()
        let page = AccountPageModel(session: rig.session)
        await page.load(rig.address)
        page.devices = AccountFrameDemo.devices
        page.loads = false
        var account = try #require(page.account)
        account.kitDue = true
        page.account = account
        model.accountPage = page
        let size = CGSize(width: 900, height: 680)
        let host = AccountUI.host(LarsalSettingsView(model: model), size)
        try await AccountUI.render(host)
        #expect(QrDemo.texts(host).contains(KitDue.row), "the row is drawn")
        _ = try await Shots.write(LarsalSettingsView(model: model), size: size, frame: "e17s4-r3-kit-due")
    }
}
