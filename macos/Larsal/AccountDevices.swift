import AppKit
import LarsalCore
import SwiftUI

/// Settings › Sync's account part (frame e16-s8-devices; SYN-04.8, SYN-04.9):
/// the Macs of the account, Remove…, Add a Mac… and Sign out everywhere; with
/// no account there, SYN-04.9's signed-out notice and the kept key-file
/// parts. The list comes from the bridge (`syncDevices`), read off the main
/// thread.
@MainActor
@Observable
final class AccountPageModel {
    enum Confirm: Equatable {
        case remove(SyncDevice)
        case signOut
    }

    let session: Session
    var devices: [SyncDevice] = []
    /// This Mac's account on the server, read with the list.
    var account: SyncAccount?
    var confirm: Confirm?
    /// A refusal's words, over the page.
    var notice: String?
    /// The page reads the list when it shows; the frames' demo page turns it off.
    @ObservationIgnored var loads = true
    /// A question or a notice is over the page.
    var asks: Bool { confirm != nil || notice != nil }

    init(session: Session) { self.session = session }

    /// The account sheet over the settings window for `address`; Add a Mac's
    /// panel shows `fingerprint`, the caller's (R5-6).
    static func accountSheet(
        _ settings: LarsalSettingsModel, _ address: String, approving: Bool, fingerprint: String = ""
    ) -> AccountModel {
        let account = AccountModel(
            session: settings.session, address: address, fingerprint: fingerprint, approving: approving)
        account.close = { [weak settings, weak account] in
            // R3-1: an answer after this sheet was left closes no sheet opened since.
            if settings?.account === account { settings?.account = nil }
            Task { await settings?.accountPage?.load(address) }
        }
        return account
    }

    /// R2-6: Use your Recovery Kit on Add a Server's first card: the kit
    /// sheet; the kit's Server line names the server, added when the account
    /// unlock works.
    static func kitSheet(_ settings: LarsalSettingsModel) -> AccountModel {
        let account = AccountModel(session: settings.session, address: "", kitFirst: true)
        account.close = { [weak settings, weak account] in
            if settings?.account === account { settings?.account = nil }
            guard let address = account?.address, !address.isEmpty else { return }
            Task { await settings?.accountPage?.load(address) }
        }
        return account
    }

    /// Add Server…: after They match, the account sheet (frame e16-s8-account);
    /// on its first card, the kit sheet (R2-6).
    static func addServer(_ settings: LarsalSettingsModel) -> AddServerModel {
        let add = AddServerModel(session: settings.session)
        add.account = { [weak settings] origin in
            guard let settings else { return }
            settings.account = accountSheet(settings, origin, approving: false)
        }
        add.kit = { [weak settings] in
            guard let settings else { return }
            settings.addServer = nil
            settings.account = kitSheet(settings)
        }
        return add
    }

    /// The Macs, then the account: the list's refusal drops a removed Mac's
    /// account data first (SYN-04.9), and the account read shows it.
    func load(_ address: String) async {
        let session = session
        let (devices, account) = await Task.detached {
            ((try? session.syncDevices(address: address)) ?? [], session.syncAccount(address: address))
        }.value
        self.devices = devices
        self.account = account
    }

    /// Remove… (SYN-04.8): the Mac's sessions go; the last Mac stays.
    func remove(_ device: SyncDevice, _ address: String) async {
        confirm = nil
        let session = session
        do {
            try await Task.detached { try session.syncRevoke(address: address, deviceId: device.deviceId) }.value
        } catch {
            notice = message(error)
        }
        await load(address)
    }

    /// Sign Out Everywhere… (SYN-04.9).
    func signOutEverywhere(_ address: String) async {
        confirm = nil
        let session = session
        do {
            try await Task.detached { try session.syncSignOutEverywhere(address: address) }.value
        } catch {
            notice = message(error)
        }
        await load(address)
    }

    /// Save as key file… for a kept part (SYN-04.9 with SYN-03.12): written
    /// by Rust, never through Swift.
    func saveKept(_ file: String) {
        let start = URL(fileURLWithPath: file).deletingPathExtension().appendingPathExtension("larsalkey")
        guard let path = NewVaultModel.keyFileSavePanel(start) else { return }
        do {
            let target = path.path(percentEncoded: false)
            if case .refused(_, let text) = try session.syncSaveKeptPart(file: file, path: target) { notice = text }
        } catch {
            notice = message(error)
        }
    }
}

/// Settings › Sync with a server: the server group, then the account part.
struct SyncAccountPage: View {
    let model: LarsalSettingsModel
    let servers: [String]

    var body: some View {
        let page = model.accountPage
        VStack(alignment: .leading, spacing: 24) {
            LarsalSettingsGroup("Server") {
                for server in servers {
                    let account = server == servers.first ? page?.account : nil
                    LarsalSettingsRow(
                        title: Text(verbatim: SyncWords.shown(server)).font(.mono(14)),
                        detail: account.map { Text(verbatim: SyncWords.lines($0.fingerprint)).font(.mono(12)) }
                    ) { EmptyView() }
                }
            }
            if let page, let account = page.account {
                if account.accountId != nil {
                    if account.kitDue && !account.stopped {
                        kitDue(account)
                    } else if account.stopped || !account.hasKeys {
                        restore(account)
                    }
                    devices(page, account)
                    actions(page, account)
                } else {
                    signedOut(page, account)
                }
            }
        }
        .task(id: servers.first) {
            if model.accountPage == nil { model.accountPage = AccountPageModel(session: model.session) }
            if let server = servers.first, let page = model.accountPage, page.loads { await page.load(server) }
        }
    }

    /// "Macs of your account" (SYN-04.8): name, added, last seen to the minute.
    private func devices(_ page: AccountPageModel, _ account: SyncAccount) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(verbatim: "Macs of your account").font(.sans(13, .semibold)).frame(height: 18)
                .padding(.leading, 2).padding(.bottom, 8)
                .accessibilityAddTraits(.isHeader)
            MiniTable(
                header: [
                    MiniColumn(title: "Name"), MiniColumn(title: "Added"), MiniColumn(title: "Last seen"), MiniColumn(),
                ],
                rows: page.devices.map { device in
                    [
                        AnyView(
                            HStack(spacing: 6) {
                                Glyph(name: "desktop")
                                Text(verbatim: device.name)
                                if device.thisDevice { Pill(text: "This Mac") }
                            }),
                        AnyView(Text(verbatim: Self.added(device.added)).num()),
                        AnyView(Text(verbatim: Self.seen(device.lastSeen)).num()),
                        AnyView(
                            Group {
                                if !device.thisDevice {
                                    RedButton(title: "Remove…") { page.confirm = .remove(device) }
                                }
                            }),
                    ]
                },
                // The frame's columns: This Mac's pill moves no column. Each
                // row is as tall as its content: This Mac's has no button.
                columns: [
                    MiniColumn(width: 206), MiniColumn(width: 142), MiniColumn(),
                    MiniColumn(width: 110, trailing: true),
                ])
            (Text(verbatim: "Account ") + Text(verbatim: account.accountId ?? "").font(.mono(12))
                + Text(verbatim: ". A removed Mac can sign in again only after you approve it with a code."))
                .font(.sans(12)).foregroundStyle(Tok.muted).lineBox(12, 16)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 2).padding(.top, 10)
        }
    }

    /// Add a Mac… (SYN-06.11) and Sign Out Everywhere… (SYN-04.9).
    private func actions(_ page: AccountPageModel, _ account: SyncAccount) -> some View {
        LarsalSettingsGroup {
            LarsalSettingsRow("Add a Mac", "Shows a code to type on the new Mac. It works for 15 minutes.") {
                Button("Add a Mac…") {
                    let sheet = AccountPageModel.accountSheet(
                        model, account.address, approving: true, fingerprint: account.fingerprint)
                    model.account = sheet
                    Task { await sheet.addMac() }
                }
                .buttonStyle(Btn(size: .small))
                .disabled(!account.hasKeys || account.stopped || account.kitDue)
            }
            LarsalSettingsRow(
                "Sign out everywhere",
                "Signs out every other Mac and removes it from this account. Its vault files stay as they are."
            ) {
                RedButton(title: "Sign Out Everywhere…") { page.confirm = .signOut }
            }
        }
    }

    /// R2-1 (SYN-06.6, LD-683, MSG-ACCOUNT-RESTORE-NEEDED): a stopped Mac, or
    /// one signed in with no keys, adds itself by code or by kit; only a
    /// restore that works lifts the stop (proposed words: the cards').
    private func restore(_ account: SyncAccount) -> some View {
        LarsalSettingsGroup {
            LarsalSettingsRow(
                account.stopped
                    ? "The server sent other account keys than this Mac knows. Larsal stopped using this account."
                    : "This Mac does not have the keys of your account on “\(SyncWords.shown(account.address))” yet."
            ) { EmptyView() }
            LarsalSettingsRow(
                "Add this Mac to your account", "Type the code that Add a Mac shows on one of your other Macs."
            ) {
                Button("Add This Mac…") { restoring(account.address, .code) }.buttonStyle(Btn(size: .small))
            }
            LarsalSettingsRow("Use your Recovery Kit", "When none of your other Macs is at hand.") {
                Button("Use Recovery Kit…") { restoring(account.address, .kitEntry) }.buttonStyle(Btn(size: .small))
            }
        }
    }

    /// R3-1 (MSG-ACCOUNT-KIT-DUE, proposed words; in no frame, W-21): the
    /// kit Create Account made here has not reached Done. Its button opens
    /// the sign-up sheet (e16-s8-sign-up) as it is; R5-2: finishing Create
    /// Account sets the account password and shows the kit, so the words
    /// promise no password check.
    private func kitDue(_ account: SyncAccount) -> some View {
        LarsalSettingsGroup {
            LarsalSettingsRow(
                "Create Account did not finish on this Mac. "
                    + "Finishing it sets your account password and shows your Recovery Kit."
            ) {
                Button("Show Recovery Kit…") { restoring(account.address, .signUp) }.buttonStyle(Btn(size: .small))
            }
        }
    }

    /// The new Mac's sheet for this Mac's own account, at the code or the
    /// kit; the sign-up sheet while its kit is due (R3-1).
    private func restoring(_ address: String, _ step: AccountModel.Step) {
        let sheet = AccountPageModel.accountSheet(model, address, approving: false)
        sheet.step = step
        model.account = sheet
    }

    /// SYN-04.9: this Mac's account data was dropped (or it has none here):
    /// MSG-SYNC-SIGNED-OUT with Sign In, and each kept part to save as a key file.
    private func signedOut(_ page: AccountPageModel, _ account: SyncAccount) -> some View {
        VStack(alignment: .leading, spacing: 24) {
            LarsalSettingsGroup {
                LarsalSettingsRow("This Mac is signed out of “\(SyncWords.shown(account.address))”.") {
                    Button("Sign In") {
                        model.account = AccountPageModel.accountSheet(model, account.address, approving: false)
                    }
                    .buttonStyle(Btn(size: .small))
                }
            }
            if !account.keptFiles.isEmpty {
                LarsalSettingsGroup("Kept for sync") {
                    for file in account.keptFiles {
                        LarsalSettingsRow(URL(fileURLWithPath: file).lastPathComponent, file) {
                            Button("Save as key file…") { page.saveKept(file) }.buttonStyle(Btn(size: .small))
                        }
                    }
                }
            }
        }
    }

    /// "Oct 3, 2026".
    static func added(_ seconds: UInt64) -> String { Formats.longDate(Int64(seconds)) }

    /// "Today, 10:28" or "Oct 26, 18:04".
    static func seen(_ seconds: UInt64) -> String {
        let unix = Int64(seconds)
        let time = Formats.time(unix)
        return Formats.modified(unix) == "Today" ? "Today, " + time : Formats.day(unix) + ", " + time
    }
}

/// Remove… and Sign Out Everywhere…'s questions (proposed words): Cancel is
/// the default, the action is red.
struct AccountConfirmCard: View {
    let page: AccountPageModel
    let address: String
    let confirm: AccountPageModel.Confirm

    var body: some View {
        switch confirm {
        case .remove(let device):
            DialogCard(
                tint: "red", glyph: "desktop", title: "Remove this Mac from your account?",
                text: "It is signed out at once. It can sign in again only after you approve it with a code."
            ) {
                SheetButton(title: "Remove", kind: .danger) { Task { await page.remove(device, address) } }
                SheetButton(title: "Cancel", kind: .primary, cancel: true) { page.confirm = nil }
            }
        case .signOut:
            DialogCard(
                tint: "red", glyph: "sign-out", title: "Sign out every other Mac?",
                text: "They are signed out and removed from this account. Their vault files stay as they are."
            ) {
                SheetButton(title: "Sign Out Everywhere", kind: .danger) {
                    Task { await page.signOutEverywhere(address) }
                }
                SheetButton(title: "Cancel", kind: .primary, cancel: true) { page.confirm = nil }
            }
        }
    }
}
