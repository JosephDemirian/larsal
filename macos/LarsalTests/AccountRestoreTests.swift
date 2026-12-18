import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E17-S4 round 2 against Larsal's server in this process on 127.0.0.1: the
/// restores a stopped Mac or a Mac with no keys finds on its page (R2-1), the
/// typed code and kit in Rust's slots (R2-3), refusals by their card's id
/// (R2-5), the kit first from Add a Server (R2-6), and the two states no
/// frame draws (W-21). Hidden, no focus, demo data only; the device keys are
/// software test-seam keys (LD-317 (2)).
@MainActor
@Suite(.serialized)
struct AccountRestoreTests {
    init() {
        ParityDemo.setUp()
    }

    /// Settings › Sync hosted offscreen, once the page read the account.
    private func page(_ settings: LarsalSettingsModel) async throws -> (AccountPageModel, NSView) {
        let host = AccountUI.host(LarsalSettingsView(model: settings), CGSize(width: 900, height: 680))
        try await AccountUI.render(host)
        try await AccountUI.settle { settings.accountPage?.account != nil }
        return (try #require(settings.accountPage, "the page's model"), host)
    }

    /// The code's field: the sheet's editable no-copy field.
    private func codeField(_ root: NSView) -> NoCopyTextField? {
        if let field = root as? NoCopyTextField, field.isEditable { return field }
        return root.subviews.lazy.compactMap { codeField($0) }.first
    }

    /// The kit's field: the sheet's no-copy text view.
    private func kitView(_ root: NSView) -> NoCopyEditor? {
        if let view = root as? NoCopyEditor { return view }
        return root.subviews.lazy.compactMap { kitView($0) }.first
    }

    /// `text` with the first character after `label` changed (SYN-06 T14).
    private func changed(_ text: String, after label: String) -> String {
        guard let range = text.range(of: label), range.upperBound < text.endIndex else { return text }
        let old = text[range.upperBound]
        return text.replacingCharacters(in: range.upperBound...range.upperBound, with: old == "0" ? "1" : "0")
    }

    @Test("SYN-06.6, SYN-06.12, LD-683 (E17-S4, R2-1): a Mac signed in with no keys restores by kit from its page")
    func keylessRestoresByKit() async throws {
        let first = try AccountRig("restore-a")
        let kit = try await first.made()
        let mac = try AccountRig("restore-b", server: first.rig.server)
        try mac.session.syncSignUp(address: mac.address)
        let settings = mac.settings()
        let (page, host) = try await page(settings)
        #expect(page.account?.accountId != nil && page.account?.hasKeys == false, "signed in, with no keys")
        try await AccountUI.render(host)
        let words = "This Mac does not have the keys of your account on “\(SyncWords.shown(mac.address))” yet."
        #expect(QrDemo.texts(host).contains(words))
        #expect(!QrDemo.named(host, "Add This Mac…").isEmpty, "the restore by code is offered too")
        try await AccountUI.press(host, "Use Recovery Kit…")
        let sheet = try #require(settings.account, "the kit sheet")
        sheet.polls = false
        #expect(sheet.step == .kitEntry && !sheet.approving && sheet.address == mac.address)
        sheet.kitTyped(kit.text)
        await sheet.recover()
        #expect(sheet.step == .unlock, "e16-s8-account-unlock")
        sheet.passwordTyped(AccountRig.password)
        await sheet.unlock()
        #expect(settings.account == nil, "the restore works; the sheet closes")
        try await AccountUI.settle { page.account?.hasKeys == true }
        let account = try #require(page.account)
        #expect(account.hasKeys && !account.stopped, "the page's state says so")
        #expect(account.accountId == first.session.syncAccount(address: first.address)?.accountId)
        try await AccountUI.render(host)
        #expect(!QrDemo.texts(host).contains(words), "the restore rows go")
        #expect(QrDemo.named(host, "Use Recovery Kit…").isEmpty && !QrDemo.named(host, "Add a Mac…").isEmpty)
    }

    @Test("SYN-06.6, LD-683, LD-699 (E17-S4, R2-1): a stopped Mac's page offers Add This Mac and the Recovery Kit")
    func stoppedPageOffersRestores() async throws {
        let mac = try AccountRig("restore-stopped")
        _ = try await mac.made()
        let settings = mac.settings()
        let (page, host) = try await page(settings)
        try await AccountUI.render(host)
        #expect(QrDemo.named(host, "Add This Mac…").isEmpty, "a Mac with its keys and no stop has no restore")
        let stopped = "The server sent other account keys than this Mac knows. Larsal stopped using this account."
        for (button, step) in [("Add This Mac…", AccountModel.Step.code), ("Use Recovery Kit…", .kitEntry)] {
            // The page as a stopped Mac reads it; larsal-sync's own stop and
            // its lift are the Rust tests r2_1_c1_e17s4_a_stopped_mac_*.
            var account = try #require(page.account)
            account.stopped = true
            page.account = account
            try await AccountUI.render(host)
            #expect(QrDemo.texts(host).contains(stopped))
            try await AccountUI.press(host, button)
            let sheet = try #require(settings.account, "\(button) opens the new Mac's sheet")
            #expect(sheet.step == step && !sheet.approving && sheet.address == mac.address, "\(button)")
            sheet.cancel()
            try await AccountUI.settle { page.account?.stopped == false }
        }
    }

    @Test("Rule 4, LD-220, LD-546 (E17-S4, R2-3): the typed code and kit stay in Rust; each exit wipes them")
    func typedCodeAndKitStayInRust() async throws {
        let mac = try AccountRig("slots")
        let app = mac.settings()
        let texts: [AccountSlot: String] = [
            .code: AccountFrameDemo.code,
            .kit: "Kit format: 1\nServer: \(mac.address)\nSecret: \(AccountFrameDemo.secret)",
        ]
        for exit in ["Cancel", "Escape", "closing", "lock", "quit"] {
            for slot in [AccountSlot.code, .kit] {
                let center = NotificationCenter()
                let sheet = AccountPageModel.accountSheet(app, mac.address, approving: false)
                sheet.center = center
                sheet.step = slot == .code ? .code : .kitEntry
                app.account = sheet
                let host = AccountUI.host(AccountSheet(model: sheet))
                try await AccountUI.render(host)
                let text = texts[slot] ?? ""
                // The field's change, as a keystroke delivers it.
                if slot == .code {
                    let field = try #require(codeField(host), "the code's field")
                    #expect(field.cell?.fieldEditor(for: field) is NoCopyEditor, "the no-copy editor")
                    field.stringValue = text
                    let note = Notification(name: NSControl.textDidChangeNotification, object: field)
                    field.delegate?.controlTextDidChange?(note)
                } else {
                    let view = try #require(kitView(host), "the kit's field")
                    // R3-2: on a host with no spell checker (the guarded one) this reads false
                    // whatever the code does; NoCopyEditor.harden() sets it (ShownPasswordField.swift).
                    #expect(!view.isContinuousSpellCheckingEnabled && !view.isAutomaticSpellingCorrectionEnabled)
                    #expect(!view.isAutomaticTextReplacementEnabled && !view.isAutomaticQuoteSubstitutionEnabled)
                    #expect(view.validRequestor(forSendType: .string, returnType: nil) == nil, "no Services takes it")
                    #expect(view.writablePasteboardTypes.isEmpty && !view.isRichText, "no Copy or drag")
                    view.string = text
                    view.delegate?.textDidChange?(Notification(name: NSText.didChangeNotification, object: view))
                }
                #expect(sheet.typed.filled(slot: slot) && (sheet.hasCode || sheet.hasKit), "\(exit): in Rust")
                #expect(!AccountUI.holds(sheet, text), "no Swift property holds it")
                switch exit {
                case "Cancel": try await AccountUI.press(host, "Cancel")
                case "Escape": #expect(SyncSheets.escape(app))
                case "closing": SyncSheets.closed(app)
                case "lock": center.post(name: .appLockedEverything, object: mac.session)
                default: center.post(name: NSApplication.willTerminateNotification, object: nil)
                }
                try await AccountUI.settle { !sheet.typed.filled(slot: slot) }
                #expect(!sheet.typed.filled(slot: slot) && !sheet.hasCode && !sheet.hasKit, "\(exit) wipes it")
                #expect(app.account == nil, "\(exit) closes the sheet")
            }
        }
    }

    @Test("SYN-03 MSG-SYNC-SIGNED-OUT, SYN-06.2 (E17-S4, R2-5): refusals show by their card's id, look and buttons")
    func refusalsKeepTheirIds() async throws {
        let mac = try AccountRig("ids-a")
        _ = try await mac.made()
        let other = try AccountRig("ids-b", server: mac.rig.server)
        try mac.approve(other)
        // Add this Mac on a Mac that holds the keys: MSG-ACCOUNT-ALREADY; OK goes back to the code.
        let join = AccountModel(session: other.session, address: mac.address)
        join.step = .code
        join.codeTyped(AccountFrameDemo.code)
        await join.join()
        let already = SyncMessage(id: "MSG-ACCOUNT-ALREADY", text: "This Mac already has an account on this server.")
        #expect(join.step == .message(already))
        join.messageDone()
        #expect(join.step == .code && !join.typed.filled(slot: .code), "back to the code; its slot was taken")
        // Add a Mac on a removed Mac: MSG-SYNC-SIGNED-OUT, with Cancel and Sign In.
        let mine = try #require(try mac.session.syncDevices(address: mac.address).first { $0.thisDevice })
        try other.session.syncRevoke(address: mac.address, deviceId: mine.deviceId)
        let app = mac.settings()
        let sheet = AccountPageModel.accountSheet(app, mac.address, approving: true)
        sheet.polls = false
        app.account = sheet
        let host = AccountUI.host(AccountSheet(model: sheet))
        await sheet.addMac()
        let signedOut = SyncMessage(id: "MSG-SYNC-SIGNED-OUT", text: "This Mac is signed out of \"\(mac.address)\".")
        #expect(sheet.step == .message(signedOut))
        try await AccountUI.render(host)
        #expect(!QrDemo.named(host, "Cancel").isEmpty, "SYN-03's buttons: Cancel and Sign In")
        try await AccountUI.press(host, "Sign In")
        #expect(sheet.step == .choice && !sheet.approving, "Sign In: e16-s8-account, as the new Mac")
        sheet.cancel()
        // The account unlock: Unlock is off under 8 characters, and a short
        // password is refused before anything is sent, by its own id.
        let unlock = AccountModel(session: other.session, address: mac.address)
        unlock.step = .unlock
        let unlockHost = AccountUI.host(AccountSheet(model: unlock))
        unlock.passwordTyped("short7!")
        try await AccountUI.render(unlockHost)
        #expect(QrDemo.named(unlockHost, "Unlock").first?.isAccessibilityEnabled?() == false, "off under 8")
        unlock.passwordTyped("eight ch")
        try await AccountUI.render(unlockHost)
        #expect(QrDemo.named(unlockHost, "Unlock").first?.isAccessibilityEnabled?() == true, "on at 8")
        unlock.passwordTyped("short7!")
        await unlock.unlock()
        #expect(unlock.step == .message(SyncMessage(id: "MSG-ACCOUNT-SHORT-PASSWORD", text: "At least 8 characters.")))
        try await AccountUI.press(unlockHost, "OK")
        #expect(unlock.step == .unlock && unlock.passwordLength == 0, "back to the unlock, the field empty")
    }

    @Test("SYN-06.12, SYN-06 T14 (E17-S4, R2-6): the kit first, from Add a Server, pins its server, then restores")
    func kitFirstFromAddServer() async throws {
        let first = try AccountRig("kitfirst-a")
        let kit = try await first.made()
        let rig = try SyncRig("e17s4-kitfirst-b", server: first.rig.server)
        rig.sync.start()
        #expect(rig.session.syncServers().isEmpty, "a Mac that has not added the server")
        let settings = settingsModel(rig.session)
        settings.go(.sync)
        let host = AccountUI.host(LarsalSettingsView(model: settings), CGSize(width: 900, height: 680))
        try await AccountUI.press(host, "Add Server…")
        try await AccountUI.press(host, "Use your Recovery Kit")
        let sheet = try #require(settings.account, "the kit sheet")
        sheet.polls = false
        #expect(settings.addServer == nil && sheet.kitFirst && sheet.step == .kitEntry)
        // T14: a changed Fingerprint line on a Mac made from the kit.
        sheet.kitTyped(changed(kit.text, after: "Fingerprint: "))
        await sheet.recover()
        guard case .message(let message) = sheet.step else {
            Issue.record("MSG-SYNC-CERT-CHANGED: \(sheet.step)")
            return
        }
        #expect(message.id == "MSG-SYNC-CERT-CHANGED")
        #expect(rig.session.syncServers().isEmpty, "nothing added")
        sheet.messageDone()
        #expect(sheet.step == .kitEntry)
        sheet.kitTyped(kit.text)
        await sheet.recover()
        #expect(sheet.step == .unlock && sheet.address == first.address, "the kit's Server line")
        #expect(rig.session.syncServers().isEmpty, "added only when the account unlock works")
        sheet.passwordTyped(AccountRig.password)
        await sheet.unlock()
        #expect(settings.account == nil && rig.session.syncServers() == [first.address])
        let account = try #require(rig.session.syncAccount(address: first.address))
        #expect(account.hasKeys && account.fingerprint == first.rig.server.fingerprint(), "pinned by the kit")
        #expect(account.accountId == first.session.syncAccount(address: first.address)?.accountId)
        try await AccountUI.render(host)
        #expect(QrDemo.texts(host).contains(SyncWords.shown(first.address)), "the Sync page shows the server")
    }

    @Test("W-21, LD-268 (E17-S4, R2-2, R2-6): the new Mac's waiting card and Add a Server's kit entry, offscreen")
    func unframedStates() async throws {
        let waiting = AccountFrameDemo.model(.waiting)
        waiting.leftMs = 15 * 60 * 1_000
        _ = try await Shots.write(
            AccountSheet(model: waiting).fixedSize().font(.sans(14)).foregroundStyle(Tok.text), size: nil,
            frame: "e17s4-r2-new-mac-waiting")
        let add = AddServerModel(session: Session())
        add.kit = {}
        _ = try await Shots.write(
            AddServerCard(model: add) {}.fixedSize().font(.sans(14)).foregroundStyle(Tok.text), size: nil,
            frame: "e17s4-r2-add-server-kit")
    }
}
