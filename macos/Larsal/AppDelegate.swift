import AppKit
import os

/// AppKit's app events: the end of the launch and files opened from macOS.
/// The launch, activation and quit events are in AppDelegateLaunch.swift,
/// which LarsalTests does not build; this file is in LarsalTests (E7-S6b).
final class AppDelegate: NSObject, NSApplicationDelegate {
    /// The window's model over the app's one Rust session.
    let window: MainWindowModel
    /// APP-09.22's bring to front (`Front.bring`); tests count it.
    let front: () -> Void
    /// APP-02: the system events and the idle countdown that lock every vault.
    var lockSignals: LockSignals?
    /// APP-08.20: the optional menu bar icon.
    var icon: MenuBarIcon?
    /// INT-05.25: the global Auto-Type shortcut and its picker.
    var autoType: AutoType?
    /// E24-S3b: sleep and a user switch end the SSH program approvals.
    var sshEvents: SshEvents?
    /// LD-159 (9): Finder opens that come before the launch ends wait for
    /// it, so the reopened vaults come first (APP-09.20); `nil` after.
    var early: [String]? = []
    /// APP-09.25 (E7-S6b): `app.larsal.desktop://open` came before the launch
    /// ended; Larsal comes to the front once, after APP-09.21's step 13.
    var frontAfterLaunch = false

    /// LarsalMain's adaptor and HiddenLaunch: the app's one session.
    override convenience init() {
        self.init(window: MainWindowModel())
    }

    init(window: MainWindowModel, front: @escaping () -> Void = { Front.bring() }) {
        self.window = window
        self.front = front
    }

    /// APP-09.23: Finder, Open With, the Dock icon and `open FILE`. APP-09.25:
    /// each URL of Larsal's one scheme goes to URLOpen, and only
    /// `app.larsal.desktop://open` acts; every other URL does nothing.
    func application(_ application: NSApplication, open urls: [URL]) {
        let paths = FileOpen.paths(urls)
        let links = urls.filter { $0.scheme == URLOpen.scheme }
        Logger.app.notice("Open request from macOS: \(paths.count) files, \(links.count) URLs of the scheme")
        guard early == nil else {
            early?.append(contentsOf: paths)
            URLOpen.handle(links) { frontAfterLaunch = true }
            return
        }
        window.open(paths)
        URLOpen.handle(links, front: front)
    }

    /// E24-S5 (INT-04.E24.13): the OS's credential exchange activity; every other activity is not Larsal's.
    func application(
        _ application: NSApplication, continue userActivity: NSUserActivity,
        restorationHandler: @escaping ([any NSUserActivityRestoring]) -> Void
    ) -> Bool {
        PasskeyExchanges.receive(userActivity)
    }
}
