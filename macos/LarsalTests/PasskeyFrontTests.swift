import AppKit
import LarsalCore
import SwiftUI
import Testing

/// E7-S5 rounds 2 and 3: the picker and the group question of a passkey request in the passkey panel (R3-5),
/// pressed in the panel's own view; the busy verify form disabled (R2-4) and drawn at .55 (R3-6). No test shows,
/// raises or focuses a window: the presenter is a recorder, and the renders are offscreen (AGENTS.md rule 10).
/// The R3-1 to R3-4 tests are in PasskeyTurnTests.swift.
extension PasskeyPromptTests {
    static let notice = "A passkey for this site and account is already in your vault."
    static let overwrite = "Example - alice already has a passkey. Replace it with the new one?"
    static let group = "Work Browser wants to make the group “Browser Passkeys” in “Personal”."

    /// MI04-19 with the vault `vault` alone, chosen.
    static func pick(id: UInt64, vault: UInt64) -> BrowserQuestion {
        BrowserQuestion(
            id: id, vault: vault, kind: "pick", title: "Save the passkey in which vault?", text: "", name: "",
            words: "", rows: [], remember: nil, line: nil, hidden: false,
            vaults: [BrowserVaultRow(id: vault, name: "Personal")])
    }

    static func prompt(_ kind: String, id: UInt64, vault: UInt64) -> BrowserQuestion {
        switch kind {
        case "verify": verify(id: id, vault: vault)
        case "notice": question(id: id, vault: vault, kind: kind, text: notice)
        default: question(id: id, vault: vault, kind: kind, text: overwrite)
        }
    }

    @Test("R3-5, INT-04.28 e7-s5-panel-vault-picker, e7-s5-panel-group-question: in the passkey panel, alone")
    func r35PickerAndGroupInPanel() async throws {
        let opened = try unlocked("e7s5-r35")
        let (session, window, id) = (opened.session, opened.window, opened.id)
        defer { try? session.close(vault: id) }
        let seen = fakes()
        defer { restore() }
        let vault = try #require(session.vaults().first { $0.id == id })
        let pick = Self.pick(id: 121, vault: id)
        let group = Self.question(id: 121, vault: id, kind: "group", text: Self.group)
        for (frame, ask) in [("e7-s5-panel-vault-picker", pick), ("e7-s5-panel-group-question", group)] {
            let model = BrowserVerify(id: ask.id, session: session, vault: vault, ask: ask)
            _ = try await shot(BrowserVerifyPanel.view(model), frame)
        }
        for word in ["Save the passkey in which vault?", "Personal", "Cancel", "Save Here"] {
            #expect(try tree("e7-s5-panel-vault-picker").contains(word), "\(word)")
        }
        for word in [Self.group, "Cancel", "Create"] {
            #expect(try tree("e7-s5-panel-group-question").contains(word), "\(word)")
        }
        // One request's picker, then its group question (INT-04.29), each
        // pressed in the panel: raised once, restored once at its end.
        #expect(try await press("Save Here", at: pick, session, window) == "pick 121 \(id)")
        #expect(try await press("Create", at: group, session, window) == "question 121 true")
        session.current = nil
        window.refreshBrowser()
        #expect(seen.events == ["raise", "present 121", "hide", "present 121", "hide", "restore"])
        // Escape at the picker is its Cancel.
        session.current = Self.pick(id: 123, vault: id)
        window.refreshBrowser()
        try #require(BrowserVerifies.shown).cancel()
        #expect(session.sent.last == "pick 123 nil")
        session.current = nil
        window.refreshBrowser()
        // A sign-in's picker (no passkey turn) stays over the window (E7-S4).
        session.asked(Self.pick(id: 122, vault: id))
        window.refreshBrowser()
        #expect(window.browserAsk?.id == 122 && BrowserVerifies.shown == nil)
    }

    @Test("R2-4, APP-06.31 e7-s5-verify-panel-busy: while Rust checks, the form is disabled")
    func verifyFormDisabledWhileBusy() async throws {
        let opened = try unlocked("e7s5-verify-busy")
        let (session, id) = (opened.session, opened.id)
        defer { try? session.close(vault: id) }
        let vault = try #require(session.vaults().first { $0.id == id })
        BrowserVerifies.keyWaits = { false }
        defer { BrowserVerifies.keyWaits = { securityKeyWaits() } }
        for (frame, busy) in [("e7-s5-verify-panel", false), ("e7-s5-verify-panel-busy", true)] {
            let ask = Self.verify(id: 1, vault: id, busy: busy)
            let model = BrowserVerify(id: 1, session: session, vault: vault, ask: ask)
            _ = try await shot(BrowserVerifyPanel.view(model), frame)
            let form = try controls(frame)
            for name in ["Password", "Show password", "Cancel", "Confirm"] {
                #expect(form[name] == busy, "\(frame): \(name) disabled is \(busy)")
            }
        }
    }

    @Test("R3-6, APP-06.31 e7-s5-verify-panel-busy: while Rust checks, the form is drawn at .55, light and dark")
    func r36BusyFormDrawnAt55() async throws {
        let opened = try unlocked("e7s5-r36")
        let (session, id) = (opened.session, opened.id)
        defer { try? session.close(vault: id) }
        let vault = try #require(session.vaults().first { $0.id == id })
        BrowserVerifies.keyWaits = { false }
        defer { BrowserVerifies.keyWaits = { securityKeyWaits() } }
        var width = 0.0
        for (frame, busy) in [("e7-s5-verify-panel", false), ("e7-s5-verify-panel-busy", true)] {
            let ask = Self.verify(id: 1, vault: id, busy: busy)
            let model = BrowserVerify(id: 1, session: session, vault: vault, ask: ask)
            width = try await shot(BrowserVerifyPanel.view(model), frame).width
        }
        for look in ["light", "dark"] {
            let idle = try pixels("\(look)/e7-s5-verify-panel.png")
            let busy = try pixels("\(look)/e7-s5-verify-panel-busy.png")
            let scale = Double(idle.pixelsWide) / width
            // Inside Confirm's fill, and the card's surface left of the form.
            let confirm = try button("Confirm", "\(look)/e7-s5-verify-panel.ax.json")
            let (left, top) = (Int((confirm.minX + 14) * scale), Int((confirm.minY + 11) * scale))
            let shown = sample(idle, left, top)
            let (drawn, card) = (sample(busy, left, top), sample(busy, Int(20 * scale), top))
            let most = try #require((0..<3).max { abs(shown[$0] - card[$0]) < abs(shown[$1] - card[$1]) })
            try #require(abs(shown[most] - card[most]) > 40, "\(look): Confirm's fill \(shown), the card \(card)")
            let mix = Double(drawn[most] - card[most]) / Double(shown[most] - card[most])
            #expect((0.52...0.58).contains(mix), "\(look): the busy form drawn at \(mix)")
        }
    }

    /// A render's pixels (top row first).
    private func pixels(_ path: String) throws -> NSBitmapImageRep {
        let data = try Data(contentsOf: ParityDemo.shotsDirectory.appending(path: path))
        return try #require(NSBitmapImageRep(data: data))
    }

    private func sample(_ image: NSBitmapImageRep, _ left: Int, _ top: Int) -> [Int] {
        var pixel = [Int](repeating: 0, count: max(image.samplesPerPixel, 4))
        image.getPixel(&pixel, atX: left, y: top)
        return Array(pixel.prefix(3))
    }

    /// A button's frame in a render's ax tree (top-left origin, points).
    private func button(_ label: String, _ path: String) throws -> CGRect {
        let file = ParityDemo.shotsDirectory.appending(path: path)
        func walk(_ node: [String: Any]) -> CGRect? {
            let frame = node["frame"] as? [Double] ?? []
            if node["label"] as? String == label, node["role"] as? String == "AXButton", frame.count == 4 {
                return CGRect(x: frame[0], y: frame[1], width: frame[2], height: frame[3])
            }
            for child in node["children"] as? [[String: Any]] ?? [] {
                if let found = walk(child) { return found }
            }
            return nil
        }
        let tree = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        return try #require(walk(tree), "\(label) in \(path)")
    }

    /// Shows `ask` in the passkey panel, presses `button` in the panel's own
    /// view (hosted offscreen, never shown) and gives what Rust got.
    func press(
        _ button: String, at ask: BrowserQuestion, _ session: VerifySession, _ window: MainWindowModel
    ) async throws -> String? {
        session.current = ask
        window.refreshBrowser()
        #expect(window.browserAsk == nil, "never over the main window")
        let panel = try #require(BrowserVerifies.shown)
        #expect(panel.kind == ask.kind)
        NSApplication.shared.setValue(true, forKey: "accessibilityEnhancedUserInterface")
        let host = QrDemo.placed(NSHostingView(rootView: BrowserVerifyPanel.view(panel)))
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(150))
        host.layoutSubtreeIfNeeded()
        let element = try #require(QrDemo.named(host, button).first, "\(button) is in the panel")
        #expect(element.accessibilityPerformPress?() == true, "\(button) takes a press")
        #expect(BrowserVerifies.shown == nil, "\(button) closes the panel")
        return session.sent.last
    }

    /// The controls of a frame's light ax tree: label to disabled.
    func controls(_ frame: String) throws -> [String: Bool] {
        let file = ParityDemo.shotsDirectory.appending(path: "light/\(frame).ax.json")
        var out: [String: Bool] = [:]
        func walk(_ node: [String: Any]) {
            if let label = node["label"] as? String, ["AXButton", "AXTextField"].contains(node["role"] as? String) {
                out[label] = node["disabled"] as? Bool ?? false
            }
            for child in node["children"] as? [[String: Any]] ?? [] { walk(child) }
        }
        walk(try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any]))
        return out
    }
}
