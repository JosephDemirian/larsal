import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E17-S4's Settings › Sync account part (frame e16-s8-devices): the Macs of
/// the account with Remove… and Sign Out Everywhere… (SYN-04.8, SYN-04.9),
/// and the page after this Mac's account data was dropped, which offers each
/// kept part as a key file (SYN-04.9 with SYN-03.12). Larsal's server runs in
/// this process on 127.0.0.1; hidden, no focus, demo data only.
@MainActor
@Suite(.serialized)
struct AccountDeviceTests {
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

    /// Save as key file… with the panel answering `out`, and the places it
    /// was asked to start at. Other suites set the same seam between their
    /// awaits, so it is set after the render and pressed with no await
    /// between, then left on a panel that never shows.
    private func saveAsKeyFile(_ host: NSView, to out: URL) async throws -> [URL] {
        try await AccountUI.render(host)
        var asked: [URL] = []
        NewVaultModel.keyFileSavePanel = { start in
            asked.append(start)
            return out
        }
        defer { NewVaultModel.keyFileSavePanel = { _ in nil } }
        let button = try #require(QrDemo.named(host, "Save as key file…").first, "Save as key file… is on screen")
        #expect(button.accessibilityPerformPress?() == true)
        return asked
    }

    /// This Mac's account with one other Mac, on its own server. A server
    /// takes 10 sign-in requests a minute from one address (SYN-01.12): the
    /// account takes 3, an approved Mac 3 and a refused Mac 2, so each test
    /// keeps to one other Mac.
    private func twoMacs(_ name: String) async throws -> (AccountRig, AccountRig) {
        let mac = try AccountRig("\(name)-a")
        _ = try await mac.made()
        let other = try AccountRig("\(name)-b", server: mac.rig.server)
        try mac.approve(other)
        return (mac, other)
    }

    /// The page lists both Macs, this one marked.
    private func listed(_ page: AccountPageModel) async throws {
        try await AccountUI.settle { page.devices.count == 2 }
        #expect(page.devices.count == 2 && page.devices.filter(\.thisDevice).count == 1)
        #expect(page.devices.allSatisfy { $0.name == "Mac" }, "SYN-04.2: Larsal fills in Mac")
    }

    /// This Mac stays; the other Mac's next request is refused and its
    /// account data drops.
    private func signedOut(_ other: AccountRig, _ mac: AccountRig, _ page: AccountPageModel) {
        #expect(page.devices.count == 1 && page.devices.first?.thisDevice == true, "this Mac stays")
        #expect(throws: (any Error).self, "the other Mac is signed out") {
            try other.session.syncDevices(address: mac.address)
        }
        #expect(other.session.syncAccount(address: mac.address)?.accountId == nil, "SYN-04.9: its data dropped")
    }

    @Test("SYN-04.8 (E17-S4): Remove… signs the other Mac out, its data drops; the last Mac has no Remove…")
    func removeSignsOut() async throws {
        let (mac, other) = try await twoMacs("devices")
        let (page, host) = try await page(mac.settings())
        try await listed(page)
        try await AccountUI.press(host, "Remove…")
        let removed = try #require(page.devices.first { !$0.thisDevice })
        #expect(page.confirm == .remove(removed))
        try await AccountUI.press(host, "Remove")
        try await AccountUI.settle { page.devices.count == 1 }
        signedOut(other, mac, page)
        try await AccountUI.render(host)
        #expect(QrDemo.named(host, "Remove…").isEmpty, "the last Mac has no Remove…")
    }

    @Test("SYN-04.9 (E17-S4): Sign Out Everywhere… signs every other Mac out; this Mac stays")
    func signOutEverywhere() async throws {
        let (mac, other) = try await twoMacs("everywhere")
        let (page, host) = try await page(mac.settings())
        try await listed(page)
        try await AccountUI.press(host, "Sign Out Everywhere…")
        #expect(page.confirm == .signOut)
        try await AccountUI.press(host, "Sign Out Everywhere")
        try await AccountUI.settle { page.devices.count == 1 }
        signedOut(other, mac, page)
    }

    @Test("SYN-04.9, SYN-03.12, FMT-18.22 (E17-S4): after the drop, Save as key file… writes the kept part once")
    func droppedPageSavesKeptPart() async throws {
        let mac = try AccountRig("dropped-a")
        _ = try await mac.made()
        try mac.rig.unlock()
        try await mac.rig.sync.put(mac.rig.vault, file: mac.rig.file, server: mac.address)
        let other = try AccountRig("dropped-b", server: mac.rig.server)
        try mac.approve(other)
        let mine = try #require(try mac.session.syncDevices(address: mac.address).first { $0.thisDevice })
        try other.session.syncRevoke(address: mac.address, deviceId: mine.deviceId)
        // This Mac's page: the list is refused, the account data dropped, the kept part offered.
        let settings = mac.settings()
        let (page, host) = try await page(settings)
        try await AccountUI.settle { page.account?.accountId == nil && page.account?.keptFiles.isEmpty == false }
        let account = try #require(page.account)
        #expect(account.accountId == nil && page.devices.isEmpty, "SYN-04.9: signed out, its data dropped")
        #expect(account.keptFiles.count == 1 && account.keptFiles.first?.hasSuffix("/Personal.larsalvault") == true)
        try await AccountUI.render(host)
        let signedOut = "This Mac is signed out of “\(SyncWords.shown(mac.address))”."
        #expect(QrDemo.texts(host).contains { $0.contains(signedOut) })
        let out = mac.rig.dir.appending(path: "Personal.larsalkey")
        let asked = try await saveAsKeyFile(host, to: out)
        #expect(asked.map(\.lastPathComponent) == ["Personal.larsalkey"], "the panel starts at the vault's name")
        let mode = try FileManager.default.attributesOfItem(atPath: out.path)[.posixPermissions] as? Int
        #expect(mode == 0o400 && page.notice == nil, "FMT-18.20: mode 0400")
        // Never over a file (FMT-18.22): the second save says so and the file stays.
        let before = try Data(contentsOf: out)
        _ = try await saveAsKeyFile(host, to: out)
        #expect(page.notice != nil)
        #expect(try Data(contentsOf: out) == before)
        page.notice = nil
        try await AccountUI.press(host, "Sign In")
        #expect(settings.account?.step == .choice, "Sign In opens the account sheet")
    }
}
