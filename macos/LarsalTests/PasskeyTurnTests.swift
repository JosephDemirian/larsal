import AppKit
import LarsalCore
import Testing

/// E7-S5 round 3 (R3-1 to R3-4): a passkey request's prompts come to the front alone in the passkey panel from
/// each of Larsal's states, raised once for the request and restored once after its last prompt, through
/// INT-04.28's real window service (`PasskeyFront.system`, all its closures) over a Mac the test owns (`FakeMac`:
/// the window rules' macOS calls and a main window that only record). No test shows, raises, hides, activates or
/// focuses anything on the owner's screen (AGENTS.md rule 10).
extension PasskeyPromptTests {
    /// One passkey request with the prompts `kinds` (INT-04.29), from Larsal's state in `mac`, through the real
    /// window service over `mac` and the real panel model: each prompt shows, is answered in its panel (verify:
    /// Cancel; the others: OK or Replace) and ends; then Rust's turn for the request ends. Gives what Rust got.
    func request(_ kinds: [String], id: UInt64, _ mac: FakeMac, _ opened: Opened) throws -> [String] {
        let (session, window, vault) = (opened.session, opened.window, opened.id)
        let start = session.sent.count
        defer { restore() }
        defer {
            // A test that stops early still ends the request.
            session.current = nil
            window.refreshBrowser()
        }
        BrowserVerifies.present = { mac.events.append($0.map { "present \($0.kind)" } ?? "hide panel") }
        let service = PasskeyFront.system(mac.rules)
        BrowserVerifies.raise = {
            mac.events.append("raise")
            let back = service.raise()
            return {
                back()
                mac.events.append("restore")
            }
        }
        for kind in kinds {
            session.current = Self.prompt(kind, id: id, vault: vault)
            window.refreshBrowser()
            #expect(window.browserAsk == nil, "never over the main window")
            let panel = try #require(BrowserVerifies.shown)
            if kind == "verify" { panel.cancel() } else { panel.answer(true) }
            // Rust: the prompt ends; the request's turn holds until its last.
            session.between()
            window.refreshBrowser()
        }
        session.current = nil
        window.refreshBrowser()
        return Array(session.sent[start...])
    }

    /// R3-1: one prompt of `kind` from `place`: nothing of the main window's rules, the restore's events after the
    /// panel goes (`tail`), and Larsal's state exactly as before.
    private func alone(_ place: FakeMac.Place, _ kind: String, id: UInt64, tail: [String]) throws {
        let opened = try unlocked("e7s5-r31-\(place)")
        defer { try? opened.session.close(vault: opened.id) }
        let mac = FakeMac(place)
        let before = mac.state
        let sent = try request([kind], id: id, mac, opened)
        #expect(sent == [kind == "verify" ? "verify \(id) nil" : "question \(id) true"])
        #expect(mac.mainWindowRules.isEmpty, "\(place): \(mac.events)")
        let gone = try #require(mac.events.lastIndex(of: "hide panel"))
        #expect(Array(mac.events[(gone + 1)...]) == tail + ["restore"], "\(place): \(mac.events)")
        #expect(mac.state == before, "\(place)")
    }

    @Test("R3-1, INT-04.28 from the menu bar: only the panel comes; the window stays there; the browser after")
    func r31MenuBar() throws {
        try alone(.menuBar, "overwrite", id: 81, tail: ["activate 4242"])
    }

    @Test("R3-1, INT-04.28 minimized: only the panel comes; the window stays minimized; the browser after")
    func r31Minimized() throws {
        try alone(.minimized, "verify", id: 82, tail: ["activate 4242"])
    }

    @Test("R3-1, INT-04.28 hidden: only the panel comes; Larsal hides again with its window; the browser after")
    func r31Hidden() throws {
        // The window leaves the screen list while Larsal unhides for the
        // panel, and comes back to it before Larsal hides again.
        try alone(.hidden, "notice", id: 83, tail: ["window back", "hide larsal", "activate 4242"])
    }

    @Test("R3-1, INT-04.28 hidden while minimized: the window stays minimized; Larsal hides again; the browser after")
    func r31HiddenMinimized() throws {
        try alone(.hiddenMinimized, "overwrite", id: 84, tail: ["hide larsal", "activate 4242"])
    }

    @Test("R3-1, INT-04.28 hidden while in the menu bar: the window stays there; Larsal hides again; the browser after")
    func r31HiddenMenuBar() throws {
        try alone(.hiddenMenuBar, "verify", id: 85, tail: ["hide larsal", "activate 4242"])
    }

    @Test("R3-1, INT-04.28 behind another app: the window's rules do not run; the app in front is in front again")
    func r31Behind() throws {
        // The window leaves the screen list while Larsal is active for the
        // panel, and comes back to it, behind, before the browser.
        try alone(.behind, "notice", id: 86, tail: ["window back", "activate 4242"])
    }

    @Test("R3-1, INT-04.28 behind another app: only the panel comes; with Larsal in front its window stays")
    func r31BehindOnlyThePanel() throws {
        let opened = try unlocked("e7s5-r31-panel")
        defer { try? opened.session.close(vault: opened.id) }
        // Behind the browser: activation would bring the main window
        // forward with the panel, so it leaves the screen for the request.
        let behind = FakeMac(.behind)
        _ = try request(["overwrite", "verify"], id: 87, behind, opened)
        let moves = behind.events.filter { $0.hasPrefix("window") || $0.hasPrefix("activate") }
        #expect(moves == ["window out", "activate larsal", "window back", "activate 4242"], "\(behind.events)")
        // Larsal in front: its window stays on screen, nothing to give back.
        let front = FakeMac(.behind)
        front.active = true
        let before = front.state
        _ = try request(["verify"], id: 88, front, opened)
        #expect(front.events == ["raise", "activate larsal", "present verify", "hide panel", "restore"])
        #expect(front.state == before)
    }

    @Test("R3-1 control: the main window's rules (a front request's WindowRules.bring) show in these events")
    func r31FrontRequestIsSeen() {
        for place in FakeMac.Place.allCases {
            let mac = FakeMac(place)
            mac.rules.bring()
            #expect(!mac.mainWindowRules.isEmpty, "\(place): \(mac.events)")
        }
    }

    @Test("R3-2, INT-04.28: a request of two prompts raises Larsal once, before its first prompt, from each state")
    func r32OneRaise() throws {
        let opened = try unlocked("e7s5-r32-raise")
        defer { try? opened.session.close(vault: opened.id) }
        for (index, place) in FakeMac.Place.allCases.enumerated() {
            let mac = FakeMac(place)
            _ = try request(["overwrite", "verify"], id: 91 + UInt64(index), mac, opened)
            #expect(mac.events.filter { $0 == "raise" }.count == 1, "\(place): \(mac.events)")
            #expect(mac.events.first == "raise", "\(place)")
        }
    }

    @Test("R3-2, INT-04.28: a request of two prompts gives the earlier state back once, after its last prompt")
    func r32OneRestore() throws {
        let opened = try unlocked("e7s5-r32-restore")
        defer { try? opened.session.close(vault: opened.id) }
        let marks: Set = ["present overwrite", "present verify", "hide panel", "restore"]
        for (index, place) in FakeMac.Place.allCases.enumerated() {
            let mac = FakeMac(place)
            let sent = try request(["overwrite", "verify"], id: 101 + UInt64(index), mac, opened)
            #expect(sent == ["question \(101 + index) true", "verify \(101 + index) nil"])
            let seen = mac.events.filter { marks.contains($0) }
            #expect(
                seen == ["present overwrite", "hide panel", "present verify", "hide panel", "restore"],
                "\(place): \(mac.events)")
        }
    }

    @Test("R3-2, INT-04.28: another session's window reading its dialogs restores nothing and closes no panel")
    func r32OtherWindow() throws {
        let opened = try unlocked("e7s5-r32-mine")
        let other = try unlocked("e7s5-r32-other")
        defer { try? opened.session.close(vault: opened.id) }
        defer { try? other.session.close(vault: other.id) }
        let seen = fakes()
        defer { restore() }
        opened.session.current = Self.prompt("verify", id: 131, vault: opened.id)
        opened.window.refreshBrowser()
        other.window.refreshBrowser()
        #expect(BrowserVerifies.shown?.id == 131)
        opened.session.current = nil
        opened.window.refreshBrowser()
        #expect(seen.events == ["raise", "present 131", "hide", "restore"])
    }

    @Test("R3-3, INT-04.28: Larsal becomes active for the panel by the window rules' own activation call, first")
    func r33ActivationCall() throws {
        let opened = try unlocked("e7s5-r33")
        defer { try? opened.session.close(vault: opened.id) }
        // `activate larsal` is `LarsalCalls.activate`, the call
        // `WindowRules.bring()` makes: NSApp.activate(ignoringOtherApps:).
        let cases: [(FakeMac.Place, [String])] = [
            (.behind, ["raise", "window out", "activate larsal"]),
            (.menuBar, ["raise", "activate larsal"]),
            (.hidden, ["raise", "window out", "activate larsal"]),
        ]
        for (index, (place, lead)) in cases.enumerated() {
            let mac = FakeMac(place)
            _ = try request(["verify"], id: 111 + UInt64(index), mac, opened)
            let shown = try #require(mac.events.firstIndex(of: "present verify"))
            #expect(Array(mac.events[..<shown]) == lead, "\(place): \(mac.events)")
        }
    }

    @Test("R3-4, INT-04.28: in the test launch, PasskeyFront.system's closures run and act on nothing on screen")
    func r34SystemInTestLaunch() {
        // The test launch's own calls (`LarsalCalls.system`: inert, a
        // prohibited policy), with macOS's real reads for `before` and
        // `front`: Larsal hidden, and the app in front.
        let rules = WindowRules()
        #expect(rules.calls.policy() == .prohibited)
        rules.calls.isHidden = LarsalCalls().isHidden
        rules.calls.frontmost = LarsalCalls().frontmost
        let service = PasskeyFront.system(rules)
        #expect(service.before() == PasskeyFront.Before(hidden: NSApp.isHidden, window: .onScreen))
        #expect(service.front() != ProcessInfo.processInfo.processIdentifier, "never Larsal itself")
        let back = service.raise()
        #expect(rules.promptAlone, "hold")
        back()
        #expect(!rules.promptAlone, "released")
        // The decision of `larsal`, `stash`, `hide` and `activate` in a
        // prohibited launch, from every state: no macOS call at all.
        for place in FakeMac.Place.allCases {
            let mac = FakeMac(place)
            mac.policy = .prohibited
            PasskeyFront.system(mac.rules).raise()()
            #expect(mac.events.isEmpty, "\(place): \(mac.events)")
        }
    }
}

/// R3-1 to R3-4: Larsal on a Mac the test owns. The window rules' macOS calls (`LarsalCalls`) and the main window
/// only record and keep state, acting as macOS does where these tests need it: activating Larsal unhides it and
/// shows its main window when that is on the screen list (brought forward from behind another app); hiding Larsal or
/// activating another app deactivates it; Larsal
/// becoming active runs the window rules' `activated()`, as the app delegate does. Nothing reaches the screen.
@MainActor
final class FakeMac {
    /// R3-4's states: the window in the menu bar, minimized, Larsal hidden (its window on screen, minimized or in
    /// the menu bar), or the window on screen behind another app (the browser, pid 4242, in front each time).
    enum Place: CaseIterable { case menuBar, minimized, hidden, hiddenMinimized, hiddenMenuBar, behind }

    /// What R3-1 keeps exactly: Larsal hidden and active, its window on the screen list and minimized, the window
    /// rules' menu bar state and hold, and the activation policy.
    struct State: Equatable {
        var hidden, active, listed, mini, inMenuBar, alone: Bool
        var policy: NSApplication.ActivationPolicy
    }

    var events: [String] = []
    var hidden = false
    var active = false
    var policy = NSApplication.ActivationPolicy.regular
    let rules = WindowRules()
    let window = PromptWindow()

    init(_ place: Place) {
        window.record = { self.events.append("window \($0)") }
        rules.calls = calls
        rules.willHide = { _ in }
        rules.attach(window)
        if place == .menuBar || place == .hiddenMenuBar { rules.hideToIcon() }
        window.mini = place == .minimized || place == .hiddenMinimized
        hidden = [.hidden, .hiddenMinimized, .hiddenMenuBar].contains(place)
        events.removeAll()
    }

    var state: State {
        State(
            hidden: hidden, active: active, listed: window.listed, mini: window.mini, inMenuBar: rules.hidden,
            alone: rules.promptAlone, policy: policy)
    }

    /// Events only the main window's rules make (`WindowRules.bring()`), or a window that shows.
    var mainWindowRules: [String] {
        let marks: Set = [
            "window shows", "bring unhide", "policy regular", "policy accessory", "window front", "window key",
            "window unminimize", "window minimize", "window close",
        ]
        return events.filter { marks.contains($0) || $0.hasPrefix("window order") }
    }

    private var calls: LarsalCalls {
        LarsalCalls(
            policy: { self.policy },
            setPolicy: { policy in
                self.policy = policy
                self.events.append(policy == .regular ? "policy regular" : "policy accessory")
            },
            isActive: { self.active },
            activate: { self.activate() },
            unhide: { self.events.append("bring unhide") },
            quit: { self.events.append("quit") },
            isHidden: { self.hidden },
            hide: {
                self.events.append("hide larsal")
                self.hidden = true
                self.active = false
            },
            frontmost: { self.active ? nil : 4242 },
            activateApp: { pid in
                self.events.append("activate \(pid)")
                self.active = false
            })
    }

    private func activate() {
        events.append("activate larsal")
        // Unhidden, or brought forward from behind the app in front.
        if (hidden || !active) && window.listed && !window.mini { events.append("window shows") }
        hidden = false
        if !active {
            active = true
            rules.activated()
        }
    }
}

/// A main window that only records: nothing is ordered on the screen.
final class PromptWindow: NSWindow {
    var record: (String) -> Void = { _ in }
    /// On the screen list: on screen unless Larsal is hidden or it is
    /// minimized.
    var listed = true
    var mini = false

    init() {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 100, height: 100), styleMask: [.titled], backing: .buffered,
            defer: true)
    }

    override var isVisible: Bool { listed && !mini }
    override var isMiniaturized: Bool { mini }
    override func orderOut(_ sender: Any?) {
        record("out")
        listed = false
    }
    override func orderBack(_ sender: Any?) {
        record("back")
        listed = true
    }
    override func orderFront(_ sender: Any?) { record("front") }
    override func orderFrontRegardless() { record("front") }
    override func makeKeyAndOrderFront(_ sender: Any?) { record("front") }
    override func makeKey() { record("key") }
    override func order(_ place: NSWindow.OrderingMode, relativeTo other: Int) { record("order \(place.rawValue)") }
    override func miniaturize(_ sender: Any?) {
        record("minimize")
        mini = true
    }
    override func deminiaturize(_ sender: Any?) {
        record("unminimize")
        mini = false
    }
    override func performClose(_ sender: Any?) { record("close") }
}

/// A session whose bridge dialog the test sets, and which records the
/// verify panel's answers: the typed text's length, never the text.
/// Setting `current` is a passkey request's prompt (`passkey`): Rust's
/// turn names its id until `current` is `nil` (the request's end,
/// INT-04.29); `between()` is the moment between two prompts of one
/// request, and `asked(_:)` a sign-in's question, with no turn.
nonisolated final class VerifySession: Session, @unchecked Sendable {
    private let lock = NSLock()
    private var question: BrowserQuestion?
    private var turn: UInt64?
    private var answers: [String] = []

    var current: BrowserQuestion? {
        get { lock.withLock { question } }
        set {
            lock.withLock {
                question = newValue
                question?.passkey = true
                turn = newValue?.id
            }
        }
    }

    var sent: [String] { lock.withLock { answers } }

    func between() { lock.withLock { question = nil } }

    func asked(_ ask: BrowserQuestion) {
        lock.withLock {
            question = ask
            question?.passkey = false
            turn = nil
        }
    }

    override func browserQuestion() -> BrowserQuestion? { current }

    override func browserPasskeyTurn() -> UInt64? { lock.withLock { turn } }

    override func answerBrowserPick(id: UInt64, vault: UInt64?) {
        lock.withLock { answers.append("pick \(id) \(vault.map { String($0) } ?? "nil")") }
    }

    override func answerBrowserVerify(id: UInt64, password: String?) {
        lock.withLock { answers.append("verify \(id) \(password.map { String($0.count) } ?? "nil")") }
    }

    override func answerBrowserQuestion(id: UInt64, yes: Bool) {
        lock.withLock { answers.append("question \(id) \(yes)") }
    }
}
