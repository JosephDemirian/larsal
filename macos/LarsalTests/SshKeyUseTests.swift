import AppKit
import LarsalCore
import SwiftUI
import Testing

/// The frames E24-S3b builds: Larsal's SSH agent asks the verified program
/// before a key signs (INT-06.E24.19; Option A proposals `e24-s1-ssh-approval`,
/// `-ssh-once`, `-ssh-forwarded`, `-ssh-unknown`, `-ssh-revocation`), the
/// one-second guard, the keyboard, and the password step.
@MainActor
@Suite(.serialized)
struct SshKeyUseTests {
    init() { ParityDemo.setUp() }

    static let fingerprint = "SHA256:R3aMsbAq88Fv8wlNcuy3oN+ZIl7yqPd3lRkAP/AP+uc"
    /// The system ssh is Apple's code, by the code requirement check, in
    /// Rust's words for it (`code_of`; E24-S3c ruling R2).
    static let code = "Verified code: com.apple.ssh · Apple system program · code 0a1b2c3d4e5f60718293"
    /// The git-approval frame's relay in a Developer ID build.
    static let relayCode =
        "Verified code: app.larsal.desktop.sign · Developer ID: ABCDE12345 · code 1a2b3c4d5e6f70819203"
    /// A SHA-512 payload digest, lowercase hex.
    static let digest = "SHA-512 payload digest: " + String(repeating: "0f", count: 64)

    /// A frame's words, as Rust words them (`Question::heading`, `text`,
    /// `panel`, `note`).
    struct Words {
        let heading: String
        let text: String
        let panel: [String]
        let note: String
    }

    static func words(_ kind: SshQuestionKind) -> Words {
        switch kind {
        case .approval:
            Words(
                heading: "Allow this program to use Development key?",
                text: "ssh · verified local program instance",
                panel: [
                    "Purpose: SSH authentication · checked session",
                    "Destination: Host key checked · hostname unknown",
                ],
                note: "Allow Until Lock applies only to this program instance, key and purpose. "
                    + "It ends on lock, restart, key changes or Revoke.")
        case .once:
            Words(
                heading: "Allow one use of Development key?",
                text: "Ask before each use is on.",
                panel: ["ssh · verified local program", "SSH authentication · destination unknown"],
                note: "Confirm your identity for this request. This key never remembers program approval.")
        case .forwarded:
            Words(
                heading: "Allow this forwarded request?",
                text: "ssh is the local relay. The remote program is unknown.",
                panel: ["Forwarded connection · checked host-key chain", "Destination hostname unknown"],
                note: "Local program approval does not authorize this remote request. "
                    + "This decision allows one exact authentication request.")
        case .unknown:
            Words(
                heading: "Allow one use of Development key?",
                text: "ssh · verified local program",
                panel: ["Purpose: Unknown purpose", "Destination: Unknown"],
                note: "Larsal cannot tell what this signature is for, so it is allowed once at most "
                    + "and never remembered.")
        case .unverified:
            Words(
                heading: "Program identity could not be checked",
                text: "Larsal did not sign.",
                panel: [],
                note: "A process name or path alone cannot prove which program is asking. "
                    + "Close the request and start again.")
        case .git: gitWords
        case .gitError: gitErrorWords
        }
    }

    /// The frames' questions.
    static func question(_ kind: SshQuestionKind, id: UInt64 = 7) -> SshQuestion {
        let words = Self.words(kind)
        let git = kind == .git
        return SshQuestion(
            id: id, kind: kind, heading: words.heading, text: words.text, panel: words.panel,
            fingerprint: fingerprint, note: words.note, program: git ? "larsal-sign" : "ssh",
            code: git ? relayCode : code, verified: true,
            path: git ? "/Applications/Larsal.app/Contents/MacOS/larsal-sign" : "/usr/bin/ssh",
            digest: git ? digest : nil, untilLock: kind == .approval, expiresInMs: 60_000)
    }

    static let start = Date(timeIntervalSince1970: 1_793_093_400)

    /// Renders `view` offscreen (never ordered front, AGENTS.md rule 10) in
    /// light and dark as `name`; the words its accessibility tree speaks.
    @discardableResult
    func shoot(_ view: some View, _ name: String) async throws -> String {
        var said = ""
        let root = view.fixedSize().font(.sans(14)).foregroundStyle(Tok.text)
        let host = NSHostingView(rootView: root)
        host.frame = NSRect(origin: .zero, size: host.fittingSize)
        let offscreen = NSWindow(
            contentRect: host.frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless], backing: .buffered,
            defer: false)
        offscreen.colorSpace = .sRGB
        offscreen.backgroundColor = .clear
        offscreen.contentView = host
        let shots = SnapshotTests()
        for (folder, look) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            offscreen.appearance = NSAppearance(named: look)
            let png = try await shots.render(host)
            let out = ParityDemo.shotsDirectory.appending(path: "\(folder)/\(name).png")
            try FileManager.default.createDirectory(
                at: out.deletingLastPathComponent(), withIntermediateDirectories: true)
            try png.write(to: out)
            #expect(png.count > 5_000, "\(out.path)")
            let tree = try shots.accessibilityTree(host)
            try tree.write(to: out.deletingPathExtension().appendingPathExtension("ax.json"))
            let spoken = String(bytes: tree, encoding: .utf8) ?? ""
            #expect(!spoken.contains("BEGIN OPENSSH"), "no private material")
            // JSONSerialization writes / as \/.
            said = spoken.replacingOccurrences(of: "\\/", with: "/")
        }
        #expect(host.frame.size.width == 600)
        offscreen.contentView = nil
        return said
    }

    @Test("Option A e24-s1-ssh-approval, -ssh-once, -ssh-forwarded, -ssh-unknown, -ssh-revocation, offscreen")
    func frames() async throws {
        let window = MainWindowModel(session: Session())
        for (kind, name) in [
            (SshQuestionKind.approval, "e24-s1-ssh-approval"), (.once, "e24-s1-ssh-once"),
            (.forwarded, "e24-s1-ssh-forwarded"), (.unknown, "e24-s1-ssh-unknown-purpose"),
        ] {
            let ask = SshAsk(question: Self.question(kind), shown: Self.start)
            try await shoot(SshKeyUseDialog(window: window, ask: ask), name)
        }
        try await shoot(SshNoticeDialog(window: window, notice: Self.question(.unverified)), "e24-s1-ssh-unknown")
        let grant = SshGrant(
            id: 1, title: "Development key", fingerprint: Self.fingerprint, program: "ssh",
            purpose: "SSH authentication", duration: "Until lock")
        let settings = LarsalSettingsModel(session: Session())
        try await shoot(SshApprovalsDialog(model: settings, grants: [grant]), "e24-s1-ssh-revocation")
    }

    @Test("INT-06.E24.19: the buttons of each frame, Deny first; Allow Until Lock only where offered")
    func buttons() {
        let titles = { (kind: SshQuestionKind) in
            SshAsk(question: Self.question(kind), shown: Self.start).choices.map(\.title)
        }
        #expect(titles(.approval) == ["Deny", "Allow Once", "Allow Until Lock"])
        #expect(titles(.once) == ["Deny", "Verify and Allow Once"])
        #expect(titles(.forwarded) == ["Deny", "Verify and Allow Once"])
        #expect(titles(.unknown) == ["Deny", "Verify and Allow Once"])
        #expect(titles(.unverified) == ["Deny"])
        #expect(titles(.git) == ["Deny", "Verify and Allow Once"], "git-approval: once only")
        #expect(titles(.gitError) == ["Deny"])
        var plain = Self.question(.approval)
        plain.untilLock = false
        #expect(SshAsk(question: plain, shown: Self.start).choices.map(\.title) == ["Deny", "Allow Once"])
    }

    @Test("Parity e24-s1-ssh-approval: shown over the window; Deny closes it; an allow asks for the password")
    func answers() async throws {
        let window = MainWindowModel(session: Session())
        let screen = Screen(window)
        let question = Self.question(.approval)
        // Shown two seconds before the parity clock's now (ParityDemo fixes
        // Clock.now at `start`), so a click passes the one-second guard.
        let shown = Self.start - 2
        window.sshAsk = SshAsk(question: question, shown: shown)
        await screen.settle()
        #expect(screen.node(question.heading) != nil)
        for line in [question.text, Self.fingerprint, question.note, Self.code, "Path (a hint only): /usr/bin/ssh"] {
            #expect(screen.strings().contains(line), "\(line)")
        }
        try await screen.press("Deny")
        #expect(window.sshAsk == nil, "Deny closes it")
        window.sshAsk = SshAsk(question: question, shown: shown)
        await screen.settle()
        try await screen.press("Allow Until Lock")
        #expect(window.sshAsk?.verifying == .allowUntilLock)
        await screen.settle()
        #expect(screen.node("Vault password") != nil, "the password field")
        try await screen.press("Cancel")
        #expect(window.sshAsk == nil, "Cancel denies")
        // A question Rust no longer asks closes on the next read.
        window.sshAsk = SshAsk(question: question, shown: shown)
        window.refresh()
        #expect(window.sshAsk == nil)
    }
}

// Lead ruling (E) of round 2: the card's keyboard (INT-06.E24.19, E24-S19, AT-KEY-17).
@MainActor
extension SshKeyUseTests {
    /// A key event as AppKit hands it to the window: `code` 36 Return, 76
    /// Enter, 53 Escape, 48 Tab, 49 Space.
    static func key(
        _ code: UInt16, _ type: NSEvent.EventType = .keyDown, _ flags: NSEvent.ModifierFlags = [],
        repeated: Bool = false, window: Int = 0
    ) throws -> NSEvent {
        let text = [36: "\r", 76: "\u{3}", 53: "\u{1b}", 48: "\t", 49: " "][code] ?? "a"
        return try #require(
            NSEvent.keyEvent(
                with: type, location: .zero, modifierFlags: flags, timestamp: 0, windowNumber: window, context: nil,
                characters: text, charactersIgnoringModifiers: text, isARepeat: repeated, keyCode: code))
    }

    /// `code` pressed and released at `time` through the window's key handling.
    static func tap(_ window: MainWindowModel, _ code: UInt16, at time: Date) throws {
        _ = window.sshKey(try key(code), at: time)
        _ = window.sshKey(try key(code, .keyUp), at: time)
    }

    @Test("INT-06.E24.19 AT-KEY-17: a click or the accessibility press allows only with the guard open; Deny at once")
    func guardRules() {
        let window = MainWindowModel(session: Session())
        let ask = SshAsk(question: Self.question(.approval), shown: Self.start)
        #expect(ask.focus == .deny, "Deny is focused first")
        window.sshAsk = ask
        window.chooseSsh(.allowOnce, at: Self.start + 0.5)
        #expect(window.sshAsk == ask, "inside the first second")
        var held = ask
        held.blocked = [36]
        window.sshAsk = held
        window.chooseSsh(.allowOnce, at: Self.start + 5)
        #expect(window.sshAsk == held, "a key held from before keeps the guard shut")
        window.sshAsk = ask
        window.chooseSsh(.allowUntilLock, at: Self.start + 1.0)
        #expect(window.sshAsk?.verifying == .allowUntilLock, "the password step")
        window.chooseSsh(.allowOnce, at: Self.start + 2)
        #expect(window.sshAsk?.verifying == .allowUntilLock, "one choice per question")
        window.denySsh()
        #expect(window.sshAsk == nil)
        window.sshAsk = ask
        window.chooseSsh(.deny, at: Self.start)
        #expect(window.sshAsk == nil, "Deny at once")
    }

    @Test("E24-S19 AT-KEY-17: Return and Enter never approve; they and Escape deny at once, whatever has the focus")
    func returnNeverApproves() throws {
        let window = MainWindowModel(session: Session())
        let rings: [SshChoice] = [.deny, .allowOnce, .allowUntilLock]
        for code: UInt16 in [36, 76, 53] {
            for tabs in 0..<rings.count {
                window.sshAsk = SshAsk(question: Self.question(.approval), shown: Self.start)
                for _ in 0..<tabs { try Self.tap(window, 48, at: Self.start + 2) }
                #expect(window.sshAsk?.focus == rings[tabs], "Tab moves the ring")
                #expect(window.sshKey(try Self.key(code), at: Self.start + 3), "the question takes the key")
                #expect(window.sshAsk == nil, "key \(code) on \(rings[tabs]): Deny, not an allow")
            }
        }
        // Shift-Tab goes back, round the ends.
        window.sshAsk = SshAsk(question: Self.question(.once), shown: Self.start)
        _ = window.sshKey(try Self.key(48, .keyDown, .shift), at: Self.start + 2)
        #expect(window.sshAsk?.focus == .allowOnce)
        window.denySsh()
    }

    @Test("E24-S19 AT-KEY-17: Space on the focused allow does nothing before the guard and allows on its key-up after")
    func spaceOnTheFocusedAllow() throws {
        let window = MainWindowModel(session: Session())
        let start = Self.start
        let (press, release) = (try Self.key(49), try Self.key(49, .keyUp))
        window.sshAsk = SshAsk(question: Self.question(.once), shown: start)
        try Self.tap(window, 48, at: start + 0.1)
        #expect(window.sshAsk?.focus == .allowOnce, "Tab moves the ring to Verify and Allow Once")
        _ = window.sshKey(press, at: start + 0.5)
        _ = window.sshKey(release, at: start + 0.6)
        #expect(window.sshAsk?.verifying == nil, "pressed inside the first second")
        _ = window.sshKey(press, at: start + 0.9)
        _ = window.sshKey(release, at: start + 1.5)
        #expect(window.sshAsk?.verifying == nil, "down before the guard opened, up after it")
        _ = window.sshKey(press, at: start + 2)
        #expect(window.sshAsk?.verifying == nil, "nothing on the key-down")
        _ = window.sshKey(release, at: start + 2.1)
        #expect(window.sshAsk?.verifying == .allowOnce, "its key-up after the guard: the password step")
        // On Deny, Space denies at once.
        window.sshAsk = SshAsk(question: Self.question(.once), shown: start)
        #expect(window.sshKey(press, at: start + 0.1))
        #expect(window.sshAsk == nil)
    }

    @Test("LD-213 (3) AT-KEY-17: a held Return or Space never chooses an allow, also after the first second")
    func heldKey() throws {
        let window = MainWindowModel(session: Session())
        for code: UInt16 in [36, 49] {
            window.sshAsk = SshAsk(question: Self.question(.once), shown: Self.start)
            try Self.tap(window, 48, at: Self.start + 0.2)
            for time in [0.5, 1.1, 2.5, 30] {
                _ = window.sshKey(try Self.key(code, repeated: true), at: Self.start + time)
            }
            #expect(window.sshAsk?.focus == .allowOnce && window.sshAsk?.verifying == nil, "a repeat chose")
            window.chooseSsh(.allowOnce, at: Self.start + 31)
            #expect(window.sshAsk?.verifying == nil, "key \(code) still held: the guard stays shut for a click too")
            _ = window.sshKey(try Self.key(code, .keyUp), at: Self.start + 32)
            try Self.tap(window, 49, at: Self.start + 33)
            #expect(window.sshAsk?.verifying == .allowOnce, "released, a fresh Space allows")
        }
    }

    @Test("E24-S19 AT-KEY-17: Return held through a flood of 16 questions signs nothing; a later focused press allows")
    func heldReturnFlood() throws {
        let window = MainWindowModel(session: Session())
        let held = try Self.key(36, repeated: true)
        var time = Self.start
        // Each question shows while Return repeats; the Tab and Space that
        // land meanwhile do nothing.
        for id in UInt64(7)...22 {
            window.sshAsk = SshAsk(question: Self.question(.approval, id: id), shown: time)
            for step in 1...30 {
                time += 0.05
                #expect(window.sshKey(held, at: time))
                if step == 25 {
                    try Self.tap(window, 48, at: time)
                    try Self.tap(window, 49, at: time)
                }
            }
            #expect(window.sshAsk?.question.id == id, "question \(id) is still asked")
            #expect(window.sshAsk?.focus == .allowOnce && window.sshAsk?.verifying == nil, "question \(id) allowed")
        }
        // Released, then pressed again with the ring on Allow Once: Deny.
        _ = window.sshKey(try Self.key(36, .keyUp), at: time)
        _ = window.sshKey(try Self.key(36), at: time + 0.1)
        #expect(window.sshAsk == nil, "Return is Deny")
        // The next question, with no key held: Tab and Space after the guard.
        window.sshAsk = SshAsk(question: Self.question(.approval, id: 23), shown: time + 1)
        try Self.tap(window, 48, at: time + 2.2)
        try Self.tap(window, 49, at: time + 2.3)
        #expect(window.sshAsk?.verifying == .allowOnce, "the focused press after the guard")
    }

    @Test("INT-06.E24.19 AT-KEY-17: the accessibility press of an allow does nothing before the guard, asks after it")
    func pressBeforeAndAfterTheGuard() async throws {
        let window = MainWindowModel(session: Session())
        let screen = Screen(window)
        let question = Self.question(.approval)
        // ParityDemo fixes Clock.now at `start`: shown half a second before.
        let early = SshAsk(question: question, shown: Self.start - 0.5)
        window.sshAsk = early
        await screen.settle()
        try await screen.press("Allow Until Lock")
        #expect(window.sshAsk == early, "inside the first second")
        var held = SshAsk(question: question, shown: Self.start - 2)
        held.blocked = [36]
        window.sshAsk = held
        await screen.settle()
        try await screen.press("Allow Once")
        #expect(window.sshAsk == held, "a key held from before")
        window.sshAsk = SshAsk(question: question, shown: Self.start - 2)
        await screen.settle()
        try await screen.press("Allow Once")
        #expect(window.sshAsk?.verifying == .allowOnce, "after the guard: the password step")
        window.denySsh()
    }

    @Test("INT-06.E24.19: the question takes its own window's keys while it shows; menu keys and other windows' pass")
    func keysGoToTheQuestion() async throws {
        let window = MainWindowModel(session: Session())
        let screen = Screen(window)
        func taker(_ view: NSView) -> SshKeys.Taker? {
            view as? SshKeys.Taker ?? view.subviews.lazy.compactMap(taker).first
        }
        window.sshAsk = SshAsk(question: Self.question(.approval), shown: Self.start - 2)
        await screen.settle()
        let keys = try #require(taker(screen.host), "the question's key view")
        #expect(keys.monitor != nil, "a key monitor while the question shows")
        let number = screen.window.windowNumber
        #expect(!keys.take(try Self.key(48, window: number + 1)), "another window's Tab")
        #expect(!keys.take(try Self.key(48, .keyDown, .command, window: number)), "a menu key")
        #expect(window.sshAsk?.focus == .deny)
        #expect(keys.take(try Self.key(48, window: number)), "this window's Tab")
        #expect(window.sshAsk?.focus == .allowOnce)
        #expect(keys.take(try Self.key(36, window: number)))
        #expect(window.sshAsk == nil, "Return is Deny")
        for _ in 0..<40 where keys.monitor != nil { await screen.settle() }
        #expect(keys.monitor == nil, "the monitor goes with the question")
    }
}
