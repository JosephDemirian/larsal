import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E17-S4's Add a Mac (SYN-06.11, SYN-05.5) against Larsal's server in this
/// process on 127.0.0.1: the app's sheets on one Mac and an in-process client
/// (a session over the bridge) as the other, both ways round. Hidden, no
/// focus, demo data only; the device keys are software test-seam keys.
@MainActor
@Suite(.serialized)
struct AccountApprovalTests {
    init() {
        ParityDemo.setUp()
    }

    /// The approving sheet at the compare.
    private struct Compared {
        let sheet: AccountModel
        let host: NSView
        let code: String
        let digits: String
    }

    /// Add a Mac… on Settings › Sync: the code (shown in the no-copy field,
    /// for 15 minutes), `new` typing it, and both polled to the compare.
    private func compared(_ mac: AccountRig, _ new: AccountRig, _ app: LarsalSettingsModel) async throws -> Compared {
        let sheet = AccountPageModel.accountSheet(app, mac.address, approving: true)
        sheet.polls = false
        app.account = sheet
        await sheet.addMac()
        let code = try #require(sheet.code, "MSG-ACCOUNT-ADD-MAC's code")
        #expect(sheet.step == .addMac && sheet.leftMs == 15 * 60 * 1_000, "SYN-06.11: 15 minutes")
        #expect(AccountWords.minutes(sheet.leftMs) == "It works for 15 minutes.")
        let host = AccountUI.host(AccountSheet(model: sheet))
        try await AccountUI.expectNoCopy(host, AccountWords.lines(code, 4), mac.session)
        #expect(
            new.session.syncJoinAccount(address: mac.address, typed: AccountRig.slot(.code, code)).isWaiting,
            "the new Mac waits")
        var onNew: String?
        for _ in 0..<6 {
            await sheet.poll()
            if onNew == nil, case .compare(let digits, _) = new.session.syncApprovalPoll(address: mac.address) {
                onNew = digits
            }
        }
        let digits = try #require(onNew, "the new Mac shows the code")
        #expect(sheet.step == .compare(digits), "SYN-05.4: the same 6 digits on both Macs")
        #expect(sheet.code == nil, "the code leaves the screen at the compare")
        return Compared(sheet: sheet, host: host, code: code, digits: digits)
    }

    /// The new Mac's sheet and its host while it waits.
    private typealias Waiting = (sheet: AccountModel, host: NSView)

    /// R2-4: the new Mac's sheet after Continue on the code (typed into
    /// Rust's slot), `other` approving over the bridge.
    private func waiting(_ other: AccountRig, _ mac: AccountRig, _ app: LarsalSettingsModel) async throws -> Waiting {
        let sheet = AccountPageModel.accountSheet(app, mac.address, approving: false)
        sheet.polls = false
        sheet.step = .code
        app.account = sheet
        let host = AccountUI.host(AccountSheet(model: sheet))
        guard case .code(let code, _) = other.session.syncAddMac(address: mac.address) else {
            throw AccountRig.Refused(shown: "Add a Mac gives no code")
        }
        sheet.codeTyped(code)
        try await AccountUI.press(host, "Continue")
        try await AccountUI.settle { sheet.step == .waiting }
        #expect(sheet.step == .waiting && !sheet.typed.filled(slot: .code), "R2-3: Continue takes the code")
        return (sheet, host)
    }

    /// R2-2: the new Mac's own waiting card (MSG-ACCOUNT-WAITING), never the
    /// approving Mac's MSG-ACCOUNT-ADD-MAC.
    private func expectWaitingCard(_ host: NSView, _ sheet: AccountModel) async throws {
        try await AccountUI.render(host)
        let texts = QrDemo.texts(host)
        #expect(texts.contains("Waiting for your other Mac. Keep Larsal open on both Macs until they finish."))
        #expect(texts.contains("Add this Mac to your account") && texts.contains(AccountWords.minutes(sheet.leftMs)))
        #expect(!texts.contains { $0.contains("type this code") || $0 == "Add a Mac" }, "not the approving Mac's card")
        #expect(!QrDemo.named(host, "Cancel").isEmpty)
    }

    /// Return on the hosted sheet: whether a button took it.
    private func pressReturn(_ host: NSView) async throws -> Bool {
        try await AccountUI.render(host)
        return host.window?.performKeyEquivalent(with: try QrDemo.key(36, "\r")) == true
    }

    @Test("SYN-06.11, SYN-05.5, SYN-05 T07 (E17-S4): this Mac approves; Return does nothing on the compare")
    func thisMacApproves() async throws {
        let start = Date()
        let mac = try AccountRig("approve-a")
        _ = try await mac.made()
        let other = try AccountRig("approve-b", server: mac.rig.server)
        let settings = mac.settings()
        let shown = try await compared(mac, other, settings)
        // SYN-05 T07: Codes match and Codes differ, neither the default: Return does nothing.
        #expect(try await pressReturn(shown.host) == false, "Return is not taken")
        await shown.sheet.poll()
        #expect(shown.sheet.step == .compare(shown.digits), "the compare stays")
        // The new Mac's Codes match first: nothing reaches it before this Mac's own Codes match.
        #expect(other.session.syncApprovalAnswer(address: mac.address, codesMatch: true).isWaiting)
        for _ in 0..<3 {
            await shown.sheet.poll()
            #expect(other.session.syncApprovalPoll(address: mac.address).isWaiting, "SYN-05.5: nothing yet")
            #expect(settings.account === shown.sheet && shown.sheet.step == .compare(shown.digits))
        }
        try await AccountUI.press(shown.host, "Codes match")
        try await AccountUI.settle { settings.account == nil }
        #expect(settings.account == nil, "this Mac seals at its Codes match; the sheet closes")
        #expect(other.session.syncApprovalPoll(address: mac.address) == .password)
        #expect(other.session.syncFinishAccount(address: mac.address, typed: try AccountRig.typed()) == .done)
        #expect(try mac.session.syncDevices(address: mac.address).count == 2)
        let secrets = [" ", "", "-"].map { shown.code.replacing(" ", with: $0) } + [AccountRig.password]
        try await AccountUI.expectNotLogged(secrets, since: start)
        try AccountUI.expectNotWritten(secrets, under: mac.rig.dir)
    }

    @Test("SYN-06.11, APP-06, LD-546 (E17-S4, R2-2, R2-3): the new Mac waits on its own card, then a wrong password")
    func thisMacIsTheNewOne() async throws {
        let approver = try AccountRig("swap-b")
        _ = try await approver.made()
        let mac = try AccountRig("swap-a", server: approver.rig.server)
        let settings = mac.settings()
        let sheet = AccountPageModel.accountSheet(settings, mac.address, approving: false)
        sheet.polls = false
        settings.account = sheet
        let host = AccountUI.host(AccountSheet(model: sheet))
        sheet.choice = .join
        try await AccountUI.press(host, "Continue")
        guard case .code(let code, _) = approver.session.syncAddMac(address: mac.address) else {
            Issue.record("Add a Mac gives the code")
            return
        }
        sheet.codeTyped(code)
        #expect(sheet.hasCode && sheet.typed.filled(slot: .code) && !AccountUI.holds(sheet, code), "R2-3: in Rust")
        try await AccountUI.press(host, "Continue")
        try await AccountUI.settle { sheet.step == .waiting }
        #expect(!sheet.hasCode && !sheet.typed.filled(slot: .code), "R2-3: Continue takes the typed code")
        try await expectWaitingCard(host, sheet)
        let other = approver.session
        var onApprover: String?
        for _ in 0..<6 {
            await sheet.poll()
            if onApprover == nil, case .compare(let digits, _) = other.syncApprovalPoll(address: mac.address) {
                onApprover = digits
            }
        }
        let digits = try #require(onApprover, "the approving Mac shows the code")
        #expect(sheet.step == .compare(digits))
        #expect(try await pressReturn(host) == false, "SYN-05 T07 on the new Mac")
        try await AccountUI.press(host, "Codes match")
        try await AccountUI.settle { sheet.step == .waiting }
        try await expectWaitingCard(host, sheet)
        #expect(approver.session.syncApprovalAnswer(address: mac.address, codesMatch: true) == .done)
        await sheet.poll()
        #expect(sheet.step == .unlock, "e16-s8-account-unlock")
        try await unlocks(sheet, host, settings)
        let account = try #require(mac.session.syncAccount(address: mac.address))
        #expect(account.hasKeys && account.accountId == approver.session.syncAccount(address: mac.address)?.accountId)
    }

    @Test("SYN-06.12 (E17-S4): Use your Recovery Kit, then the account unlock, restores the account on this Mac")
    func restoreByKit() async throws {
        let first = try AccountRig("kit-a")
        let kit = try await first.made()
        let mac = try AccountRig("kit-b", server: first.rig.server)
        let settings = mac.settings()
        let sheet = AccountPageModel.accountSheet(settings, mac.address, approving: false)
        sheet.polls = false
        settings.account = sheet
        let host = AccountUI.host(AccountSheet(model: sheet))
        sheet.choice = .kit
        try await AccountUI.press(host, "Continue")
        #expect(sheet.step == .kitEntry, "MSG-ACCOUNT-USE-KIT (proposed words)")
        sheet.kitTyped(kit.text)
        #expect(sheet.hasKit && !AccountUI.holds(sheet, kit.secret), "R2-3: the typed kit is in Rust")
        try await AccountUI.press(host, "Continue")
        try await AccountUI.settle { sheet.step == .unlock }
        #expect(sheet.step == .unlock, "e16-s8-account-unlock")
        #expect(!sheet.typed.filled(slot: .kit) && !AccountUI.holds(sheet, kit.secret), "R2-3: Continue takes it")
        sheet.passwordTyped(AccountRig.password)
        try await AccountUI.press(host, "Unlock")
        try await AccountUI.settle { settings.account == nil }
        let account = try #require(mac.session.syncAccount(address: mac.address))
        #expect(account.hasKeys && account.accountId == first.session.syncAccount(address: first.address)?.accountId)
    }

    /// The account unlock: a wrong password (MSG-ACCOUNT-RESTORE-FAILED, the
    /// request stays, the field is empty), then the right one through Unlock.
    private func unlocks(_ sheet: AccountModel, _ host: NSView, _ settings: LarsalSettingsModel) async throws {
        sheet.passwordTyped("not the account password")
        #expect(try await pressReturn(host), "Unlock is the default")
        try await AccountUI.settle { sheet.showsMessage }
        let failed = SyncMessage(
            id: "MSG-ACCOUNT-RESTORE-FAILED", text: "The Recovery Kit or the account password is not right.")
        #expect(sheet.step == .message(failed))
        try await AccountUI.press(host, "OK")
        #expect(sheet.step == .unlock && sheet.passwordLength == 0, "the field is empty for another try")
        sheet.passwordTyped(AccountRig.password)
        #expect(!AccountUI.holds(sheet, AccountRig.password), "LD-546: the password is in no Swift String")
        try await AccountUI.press(host, "Unlock")
        try await AccountUI.settle { settings.account == nil }
        #expect(settings.account == nil)
    }

    @Test("SYN-05 T08, SYN-05.5 (E17-S4, R2-4): Codes differ on either Mac ends the request on both (MSG-CODE-FAILED)")
    func codesDiffer() async throws {
        let mac = try AccountRig("differ-a")
        _ = try await mac.made()
        let other = try AccountRig("differ-b", server: mac.rig.server)
        let shown = try await compared(mac, other, mac.settings())
        try await AccountUI.press(shown.host, "Codes differ")
        try await AccountUI.settle { shown.sheet.showsMessage }
        guard case .message(let message) = shown.sheet.step else {
            Issue.record("this Mac shows MSG-CODE-FAILED: \(shown.sheet.step)")
            return
        }
        #expect(message.id == "MSG-CODE-FAILED")
        #expect(other.session.syncApprovalAnswer(address: mac.address, codesMatch: true).isWaiting)
        #expect(other.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED")
        #expect(try mac.session.syncDevices(address: mac.address).count == 1, "nothing registered")
        // R2-4: the new Mac's Codes differ; the approving Mac's Codes match then seals nothing.
        let new = try AccountRig("differ-c", server: mac.rig.server)
        let (sheet, host) = try await waiting(mac, new, new.settings())
        for _ in 0..<6 {
            _ = mac.session.syncApprovalPoll(address: mac.address)
            await sheet.poll()
        }
        #expect(sheet.showsCompare, "the new Mac's compare")
        try await AccountUI.press(host, "Codes differ")
        try await AccountUI.settle { sheet.showsMessage }
        guard case .message(let onNew) = sheet.step else {
            Issue.record("the new Mac shows MSG-CODE-FAILED: \(sheet.step)")
            return
        }
        #expect(onNew.id == "MSG-CODE-FAILED")
        #expect(mac.session.syncApprovalAnswer(address: mac.address, codesMatch: true).endedId == "MSG-CODE-FAILED")
        #expect(try mac.session.syncDevices(address: mac.address).count == 1, "nothing sealed or registered")
        #expect(new.session.syncAccount(address: mac.address)?.hasKeys == false)
    }

    @Test("SYN-05.5 (E17-S4, R2-4): from either Mac, Escape, Cancel and closing end the request on both Macs")
    func escapeAndClosingEndIt() async throws {
        let mac = try AccountRig("escape-a")
        _ = try await mac.made()
        let other = try AccountRig("escape-b", server: mac.rig.server)
        let settings = mac.settings()
        for leave in ["Escape", "closing"] {
            let shown = try await compared(mac, other, settings)
            if leave == "Escape" { #expect(SyncSheets.escape(settings)) } else { SyncSheets.closed(settings) }
            #expect(settings.account == nil, "\(leave) closes the sheet")
            await shown.sheet.serial {}
            #expect(other.session.syncApprovalAnswer(address: mac.address, codesMatch: true).isWaiting)
            #expect(other.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "\(leave)")
            #expect(try mac.session.syncDevices(address: mac.address).count == 1, "\(leave): nothing registered")
        }
        // R2-4: the new Mac's sheet before the compare.
        let new = try AccountRig("escape-c", server: mac.rig.server)
        let app = new.settings()
        for leave in ["Escape", "Cancel", "closing"] {
            let (sheet, host) = try await waiting(mac, new, app)
            switch leave {
            case "Escape": #expect(SyncSheets.escape(app))
            case "Cancel": try await AccountUI.press(host, "Cancel")
            default: SyncSheets.closed(app)
            }
            #expect(app.account == nil, "\(leave) on the new Mac closes its sheet")
            await sheet.serial {}
            #expect(mac.session.syncApprovalPoll(address: mac.address).endedId == "MSG-CODE-FAILED", "\(leave)")
            #expect(try mac.session.syncDevices(address: mac.address).count == 1, "\(leave): nothing registered")
        }
    }
}

extension SyncApproval {
    var isWaiting: Bool {
        if case .waiting = self { true } else { false }
    }

    var endedId: String? {
        if case .ended(let message) = self { message.id } else { nil }
    }
}

extension AccountModel {
    var showsMessage: Bool {
        if case .message = step { true } else { false }
    }

    var showsCompare: Bool {
        if case .compare = step { true } else { false }
    }
}
