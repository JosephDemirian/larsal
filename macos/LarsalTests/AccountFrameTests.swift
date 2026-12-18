import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E16-S8's account frames that E17-S4 builds (design/option-a/proposals.html,
/// section e16-s8), offscreen, light and dark (LD-268: the frames stay as
/// drawn; a difference is a finding). The account rows of
/// e16-s8-messages-sync are in SyncFrameTests' sheet.
enum AccountFrame: String, CaseIterable, CustomTestStringConvertible {
    case account = "e16-s8-account"
    case signUp = "e16-s8-sign-up"
    case recoveryKit = "e16-s8-recovery-kit"
    case accountUnlock = "e16-s8-account-unlock"
    case devices = "e16-s8-devices"
    case addMac = "e16-s8-add-mac"
    case newMacCode = "e16-s8-new-mac-code"
    case compareMac = "e16-s8-compare-mac"

    var testDescription: String { rawValue }
}

/// The frames' demo values (mockup `S8`).
@MainActor
enum AccountFrameDemo {
    static let address = "https://127.0.0.1:8443"
    static let account = "def0b17f603285ef4336f6e3e3dcd43c"
    static let secret = "ZPEK LF5G PRDF JF2V BRFE U7XL 3MJY IQWA NPQG U6GM D3UH CVSY 75CA"
    static let code = "MD76 T3RL S7HC NODO S7ZW LCBK 4E"
    static let compare = "581 204"
    /// The sign-up's demo password: 18 characters, as the frame's dots, that
    /// the meter rates Good, about 82 bits (the CLI's estimate: 82.480).
    static let password = "pine-Qv8-tulip-93z"
    static var kit: SyncKit {
        SyncKit(
            text: "", server: address, fingerprint: SyncFrameDemo.fingerprint, account: account, secret: secret)
    }

    /// A sheet's model on a session with no server: nothing polls.
    static func model(_ step: AccountModel.Step, approving: Bool = false) -> AccountModel {
        let model = AccountModel(session: Session(), address: address, approving: approving)
        model.polls = false
        model.step = step
        model.fingerprint = SyncFrameDemo.fingerprint
        return model
    }

    /// The devices of `DEV8`: this Mac, added Oct 3 and seen today at 10:28,
    /// and a Mac added Oct 20 and seen Oct 26 at 18:04, in this time zone.
    static var devices: [SyncDevice] {
        func at(_ month: Int, _ day: Int, _ hour: Int, _ minute: Int) -> UInt64 {
            let parts = DateComponents(year: 2026, month: month, day: day, hour: hour, minute: minute)
            return UInt64(Calendar.current.date(from: parts)?.timeIntervalSince1970 ?? 0)
        }
        return [
            SyncDevice(
                deviceId: String(repeating: "a", count: 32), name: "Mac", added: at(10, 3, 9, 0),
                lastSeen: at(10, 27, 10, 28), thisDevice: true),
            SyncDevice(
                deviceId: String(repeating: "b", count: 32), name: "Mac", added: at(10, 20, 9, 0),
                lastSeen: at(10, 26, 18, 4), thisDevice: false),
        ]
    }
}

/// Mockup `s8pair`: two labelled cards side by side, 20 apart.
private struct Pair: View {
    let left: (String, AccountModel)
    let right: (String, AccountModel)

    var body: some View {
        HStack(alignment: .top, spacing: 20) {
            ForEach([left, right], id: \.0) { label, model in
                VStack(alignment: .leading, spacing: 0) {
                    Lab(title: label)
                    CompareCard(model: model, digits: AccountFrameDemo.compare)
                }
            }
        }
    }
}

@MainActor
@Suite(.serialized)
struct AccountFrameTests {
    init() {
        ParityDemo.setUp()
        Clock.now = { SyncFrameDemo.now }
    }

    @Test("E16-S8 frame built by E17-S4, offscreen, light and dark", arguments: AccountFrame.allCases)
    func frame(_ frame: AccountFrame) async throws {
        switch frame {
        case .account:
            try await write(AccountSheet(model: AccountFrameDemo.model(.choice)), frame)
        case .signUp:
            let model = AccountFrameDemo.model(.signUp)
            model.passwordTyped(AccountFrameDemo.password)
            model.repeatTyped(AccountFrameDemo.password)
            let rated = model.check.rating.map { "\($0.level), about \($0.bits) bits" }
            #expect(rated == "Good, about 82 bits", "the frame's 82 bits; FEA-05 has no level named Strong")
            try await write(AccountSheet(model: model), frame)
            model.typed.clear()
        case .recoveryKit:
            let model = AccountFrameDemo.model(.kit)
            model.kit = AccountFrameDemo.kit
            try await write(AccountSheet(model: model), frame)
            model.leaveKit()
        case .accountUnlock:
            try await write(AccountSheet(model: AccountFrameDemo.model(.unlock)), frame)
        case .devices:
            try await devices()
        case .addMac:
            let model = AccountFrameDemo.model(.addMac, approving: true)
            model.code = AccountFrameDemo.code
            model.leftMs = 15 * 60 * 1_000
            try await write(AccountSheet(model: model), frame)
        case .newMacCode:
            // R2-3: the code goes to Rust's slot; the field shows the demo text as typed.
            let model = AccountFrameDemo.model(.code)
            model.codeTyped(AccountFrameDemo.code)
            try await write(NewMacCodeCard(model: model, start: AccountFrameDemo.code), frame)
            model.typed.clear()
        case .compareMac:
            let pair = Pair(
                left: ("On the Mac that approves", AccountFrameDemo.model(.compare("581 204"), approving: true)),
                right: ("On the new Mac", AccountFrameDemo.model(.compare("581 204"))))
            try await write(pair, frame)
        }
    }

    @Test("E17-S4: Add a Mac counts SYN-06.11's 15 minutes down from the bridge's time left (proposed words)")
    func codeSheetCountsDown() {
        #expect(AccountWords.minutes(15 * 60 * 1_000) == "It works for 15 minutes.")
        #expect(AccountWords.minutes(14 * 60 * 1_000 + 1) == "It works for 15 minutes.")
        #expect(AccountWords.minutes(14 * 60 * 1_000) == "It works for 14 more minutes.")
        #expect(AccountWords.minutes(61_000) == "It works for 2 more minutes.")
        #expect(AccountWords.minutes(60_000) == "It works for 1 more minute.")
        #expect(AccountWords.minutes(1) == "It works for 1 more minute.")
        #expect(AccountWords.lines(AccountFrameDemo.code, 4) == "MD76 T3RL S7HC NODO\nS7ZW LCBK 4E")
    }

    /// e16-s8-devices: the real demo server (its port, certificate and
    /// account id) with DEV8's two Macs, in the settings window.
    private func devices() async throws {
        let rig = try AccountRig("frame-devices")
        _ = try await rig.made()
        let model = rig.settings()
        let page = AccountPageModel(session: rig.session)
        await page.load(rig.address)
        page.devices = AccountFrameDemo.devices
        page.loads = false
        model.accountPage = page
        let size = CGSize(width: 900, height: 680)
        let drawn = try await Shots.write(LarsalSettingsView(model: model), size: size, frame: "e16-s8-devices")
        #expect(drawn == size)
    }

    /// A card frame (mockup `cardwin`: no padding, no window).
    private func write(_ view: some View, _ frame: AccountFrame) async throws {
        _ = try await Shots.write(
            view.fixedSize().font(.sans(14)).foregroundStyle(Tok.text), size: nil, frame: frame.rawValue)
    }
}
