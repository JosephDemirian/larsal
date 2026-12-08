import AppKit

/// The calls the window rules make on macOS. Tests swap them for recorders,
/// so no test shows, hides, activates or quits anything on the owner's
/// screen (AGENTS.md rule 10).
struct LarsalCalls {
    var policy: () -> NSApplication.ActivationPolicy = { NSApp.activationPolicy() }
    var setPolicy: (NSApplication.ActivationPolicy) -> Void = { _ = NSApp.setActivationPolicy($0) }
    var isActive: () -> Bool = { NSApp.isActive }
    var activate: () -> Void = {
        // Not `activate()`: since macOS 14 that call is cooperative, and a
        // request from another process (the secondary) left Larsal behind the
        // active app on this Mac. This one is only marked "to be deprecated".
        NSApp.activate(ignoringOtherApps: true)
    }
    var unhide: () -> Void = { NSApp.unhide(nil) }
    var quit: () -> Void = { NSApp.terminate(nil) }
    /// INT-04.28 (E7-S5 R3-1): Larsal is hidden (Hide Larsal).
    var isHidden: () -> Bool = { NSApp.isHidden }
    var hide: () -> Void = { NSApp.hide(nil) }
    /// The app in front, when it is not Larsal.
    var frontmost: () -> pid_t? = {
        let app = NSWorkspace.shared.frontmostApplication
        return app == NSRunningApplication.current ? nil : app?.processIdentifier
    }
    /// Another app comes to the front again (the browser, after a passkey
    /// request).
    var activateApp: (pid_t) -> Void = { NSRunningApplication(processIdentifier: $0)?.activate() }

    /// Calls that do nothing: the default inside a test run, so a test that
    /// reaches a menu action never takes the owner's screen.
    static let inert = LarsalCalls(
        policy: { .prohibited }, setPolicy: { _ in }, isActive: { false }, activate: {}, unhide: {}, quit: {},
        isHidden: { false }, hide: {}, frontmost: { nil }, activateApp: { _ in })
    static let system =
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil ? LarsalCalls() : inert
}

/// The main window's ways out and back (APP-08.19 to APP-08.23, APP-09.21,
/// APP-09.22): close, minimize, hide to the menu bar icon, and bring to
/// front, which every trigger runs through `Front.bring()`.
@MainActor
final class WindowRules: NSObject {
    static let shared = WindowRules()

    struct Settings {
        /// S-UI-09 `window.close_hides`.
        var closeHides = false
        /// S-UI-10 `menubar_icon.show`.
        var icon = false
        /// S-UI-12 `menubar_icon.minimize_to`.
        var minimizeToIcon = false
    }

    var calls = LarsalCalls.system
    /// Read at each close and minimize (APP-01, set by the app delegate).
    var settings: () -> Settings = { Settings() }
    /// A minimize for the lock-on-minimize delay (APP-02.8): hiding to the
    /// icon counts as one (macOS reports real minimizes itself).
    var minimized: () -> Void = {}
    /// Runs before the window leaves the screen by any way out here, before the
    /// system acts, so no shown code goes into a Dock tile (FEA-10.15).
    var willHide: (NSWindow?) -> Void = { QrPopup.revokeAll(leaving: $0) }
    /// The window in front; tests put a recorder here.
    var keyWindow: () -> NSWindow? = { NSApp?.keyWindow }
    /// The main window (the one `MainWindow` shows in).
    private(set) weak var window: NSWindow?
    /// The window is hidden to the menu bar icon (APP-08.22).
    private(set) var hidden = false
    /// INT-04.28 (E7-S5 R2-2, R3-1): a passkey request's prompts show alone
    /// in its panel; while they do, Larsal becoming active for them leaves
    /// this window as it was: in the menu bar, minimized, or hidden with
    /// Larsal (`PasskeyFront`).
    var promptAlone = false
    private var onTop = false

    /// The main window appeared: its red and yellow buttons follow these
    /// rules, and Keep Window on Top applies.
    func attach(_ window: NSWindow) {
        self.window = window
        // A secret on screen never goes into macOS's saved window state; Larsal
        // reopens its vaults itself (FEA-10.19, C2-4).
        window.isRestorable = false
        window.standardWindowButton(.closeButton)?.target = self
        window.standardWindowButton(.closeButton)?.action = #selector(closeClicked)
        window.standardWindowButton(.miniaturizeButton)?.target = self
        window.standardWindowButton(.miniaturizeButton)?.action = #selector(minimizeClicked)
        window.level = onTop ? .floating : .normal
    }

    @objc private func closeClicked() { close() }
    @objc private func minimizeClicked() { minimize() }

    /// APP-08.19: with S-UI-09 off Larsal quits (APP-02.11); on, the window
    /// hides to the menu bar icon when it shows, else it goes to the Dock.
    func close() {
        let now = settings()
        if !now.closeHides {
            calls.quit()
        } else if now.icon {
            hideToIcon()
        } else {
            intoDock()
        }
    }

    private func intoDock() {
        willHide(window)
        window?.miniaturize(nil)
    }

    /// APP-08.19: to the menu bar icon with S-UI-12 and S-UI-10 on, with no
    /// animation; else into the Dock.
    func minimize() {
        let now = settings()
        if now.icon && now.minimizeToIcon {
            hideToIcon()
        } else {
            intoDock()
        }
    }

    /// File > Close Vault, Close Window and Window > Minimize: another of
    /// Larsal's windows in front (the settings) closes or minimizes as on every
    /// Mac; for the main window Close Vault runs `main`, the others follow
    /// the rules above.
    func closeKeyWindow(main: (() -> Void)? = nil) {
        if let key = keyWindow(), key !== window { key.performClose(nil) } else { (main ?? close)() }
    }

    func minimizeKeyWindow() {
        if let key = keyWindow(), key !== window { key.performMiniaturize(nil) } else { minimize() }
    }

    /// APP-09.21: started minimized: hidden to the menu bar icon when it
    /// shows, with no animation; else into the Dock.
    func startMinimized() {
        if settings().icon {
            hideToIcon()
        } else {
            let target = window ?? NSApp.windows.first { $0.canBecomeMain && $0.isVisible }
            willHide(target)
            target?.miniaturize(nil)
        }
    }

    /// APP-08.22: the window hides and Larsal leaves the Dock and the app
    /// switcher (an accessory app) until the window shows again.
    func hideToIcon() {
        willHide(window)
        window?.orderOut(nil)
        hidden = true
        // A hidden launch stays prohibited, so bring() never takes the screen.
        if calls.policy() != .prohibited { calls.setPolicy(.accessory) }
        minimized()
    }

    /// APP-09.22: un-minimize, show if hidden, raise, and make Larsal active
    /// with the main window as key window. Triggers outside this type call
    /// `Front.bring()`.
    func bring() {
        // A hidden test launch never takes the screen (HiddenLaunch).
        guard calls.policy() != .prohibited else { return }
        if hidden || calls.policy() == .accessory { calls.setPolicy(.regular) }
        hidden = false
        calls.unhide()
        if let window {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
        }
        calls.activate()
    }

    /// Larsal became active by any means (APP-09.22): a window that is
    /// minimized or hidden comes back, unless a passkey prompt shows alone;
    /// one already on screen keeps its place behind another of Larsal's
    /// windows.
    func activated() {
        guard !promptAlone, hidden || window?.isMiniaturized == true else { return }
        bring()
    }

    /// APP-08.21: "Hide Window" while the window is shown in front.
    var inFront: Bool {
        guard let window, !hidden else { return false }
        return window.isVisible && !window.isMiniaturized && calls.isActive()
    }

    /// APP-08.22: the icon was turned off while the window hid behind it.
    func iconTurnedOff() {
        if hidden { bring() }
    }

    /// S-VIEW-05 Keep Window on Top.
    func keepOnTop(_ floating: Bool) {
        onTop = floating
        window?.level = floating ? .floating : .normal
    }
}

/// INT-04.28's window service for a passkey request's prompts, each alone in the passkey panel (R2-2a, R3-5).
/// `raise()` runs once per request, as its first prompt shows (R3-2): Larsal becomes active for the panel with the
/// activation call the window rules use (R3-3) and never runs the main window's rules (R3-1): `hold` keeps the
/// window in the menu bar, minimized or hidden with Larsal (`WindowRules.promptAlone`), and a window on screen while
/// Larsal is hidden or behind another app leaves the screen list, so unhiding or activating Larsal for the panel
/// brings nothing else. What it returns runs once, after the request's last prompt: that window goes back to the
/// screen list, behind, and Larsal hides again with it when it was hidden, and the app in front before (the
/// browser) is in front again. Its closures act
/// through `WindowRules`' macOS calls (`LarsalCalls`), which a test run gives as recorders or inert.
struct PasskeyFront {
    /// Larsal's main window: on screen (behind the app in front, or none
    /// open), in the menu bar, or minimized.
    enum Window { case onScreen, menuBar, minimized }

    /// Larsal's state when a request's first prompt comes (R3-1).
    struct Before: Equatable {
        /// Larsal is hidden (Hide Larsal).
        var hidden: Bool
        var window: Window
    }

    var before: () -> Before
    /// The app in front (the browser), when it is not Larsal.
    var front: () -> pid_t?
    /// While the request's prompts show: Larsal becoming active brings no
    /// window back.
    var hold: (Bool) -> Void
    /// Larsal becomes active for the panel (R3-3).
    var larsal: () -> Void
    /// The main window leaves the screen list (`true`) or goes back to it,
    /// at the back (`false`): Larsal hidden or behind another app.
    var stash: (Bool) -> Void
    var hide: () -> Void
    var activate: (pid_t) -> Void

    /// The service over `rules` and its macOS calls; a hidden launch's
    /// calls (`.prohibited`) act on nothing.
    static func system(_ rules: WindowRules) -> PasskeyFront {
        let may = { rules.calls.policy() != .prohibited }
        return PasskeyFront(
            before: {
                let window: Window =
                    rules.hidden ? .menuBar : rules.window?.isMiniaturized == true ? .minimized : .onScreen
                return Before(hidden: rules.calls.isHidden(), window: window)
            },
            front: { rules.calls.frontmost() },
            hold: { rules.promptAlone = $0 },
            larsal: {
                // The window rules' own call for a window that must come to
                // the front, not the cooperative `NSApp.activate()`.
                if may() { rules.calls.activate() }
            },
            stash: { out in
                guard may(), let window = rules.window else { return }
                if out { window.orderOut(nil) } else { window.orderBack(nil) }
            },
            hide: { if may() { rules.calls.hide() } },
            activate: { pid in if may() { rules.calls.activateApp(pid) } })
    }

    func raise() -> () -> Void {
        let was = before()
        let earlier = front()
        // Activation brings Larsal's main window forward with the panel
        // (R3-1): unless Larsal is already in front, it leaves the screen.
        let stashed = was.window == .onScreen && (was.hidden || earlier != nil)
        hold(true)
        if stashed { stash(true) }
        larsal()
        return {
            if stashed { stash(false) }
            if was.hidden { hide() }
            if let earlier { activate(earlier) }
            hold(false)
        }
    }
}
