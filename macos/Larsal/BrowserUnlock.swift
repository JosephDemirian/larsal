import AppKit
import LarsalCore
import SwiftUI

/// The bridge's unlock panel (INT-02.11, S-BRW-10): W-17's panel with
/// MI02-04 over the unlock form of the vault Rust names, the shown one; no
/// switcher. One at a time: a second `unlock` waits for the same panel in
/// Rust. It has no time limit; Cancel, Escape and every lock-everything
/// event (APP-06.27) end it as a cancel, and Rust gives each waiting
/// `unlock` error 6.
@MainActor
final class BrowserUnlock {
    /// Rust's question id, for the answer.
    let id: UInt64
    /// MI02-04, in Rust's words.
    let purpose: String
    let form: UnlockModel
    /// Cancel, or Escape.
    let cancel: () -> Void

    init(id: UInt64, purpose: String, form: UnlockModel, cancel: @escaping () -> Void) {
        self.id = id
        self.purpose = purpose
        self.form = form
        self.cancel = cancel
    }
}

extension MainWindowModel {
    /// INT-01.35's lock of the shown vault `id` (F-01): an automatic trigger
    /// for that vault only (APP-02.14, APP-02.16), so it never asks. Its
    /// change saves first by the settings, waited for at most a second
    /// (F-101), or goes to a recovery copy; then it locks. Other vaults stay
    /// as they are.
    func lockAutomatically(_ id: UInt64) {
        opened[id]?.qrPopup?.revoke()  // FEA-10.15, as every lock
        files?.revoke()  // FIL-02.14: a lock request revokes the file job
        vaultMenu = false
        saveBeforeLock(within: .seconds(1), only: id)
        try? session.lock(vault: id)
        refresh()
    }
}

/// The unlock panel on screen, if any, and its presenter.
@MainActor
enum BrowserUnlocks {
    /// Shows the panel, or hides it with `nil`. Tests replace it; the app's
    /// never shows in a hidden launch (AGENTS.md rule 10).
    static var present: (BrowserUnlock?) -> Void = { BrowserUnlockPanel.present($0) }
    private(set) static var shown: BrowserUnlock?
    private static var locks: NSObjectProtocol?

    /// `ask`: Rust's `unlock` question, or `nil` when none waits.
    static func show(_ ask: BrowserQuestion?, window: MainWindowModel) {
        // No unlock question in Rust: the panel of this window's session
        // closes (the app has one session; a test's window never closes
        // another test's panel).
        guard let ask else {
            if shown?.form.session === window.session { close() }
            return
        }
        guard shown?.id != ask.id else { return }
        close()
        let session = window.session
        let id = ask.id
        guard let vault = session.vaults().first(where: { $0.id == ask.vault }) else {
            return session.answerBrowserUnlock(id: id, unlocked: false)
        }
        // The form ended an attempt: only an unlocked vault answers; Rust
        // checks it again.
        let form = UnlockModel(session: session, vault: vault) { [weak window] in
            if session.vaults().first(where: { $0.id == vault.id })?.locked == false {
                session.answerBrowserUnlock(id: id, unlocked: true)
            }
            window?.refresh()
        }
        shown = BrowserUnlock(id: id, purpose: ask.text, form: form) { cancel(id) }
        let center = NotificationCenter.default
        locks = center.addObserver(forName: .appLockedEverything, object: session, queue: nil) { _ in
            MainActor.assumeIsolated { cancel(id) }
        }
        present(shown)
    }

    /// Cancel, Escape or a lock of everything (APP-06.27).
    static func cancel(_ id: UInt64) {
        guard let panel = shown, panel.id == id else { return }
        panel.form.session.answerBrowserUnlock(id: id, unlocked: false)
        close()
    }

    /// The panel goes and whatever was typed with it (APP-06.16).
    static func close() {
        guard let panel = shown else { return }
        shown = nil
        if let locks { NotificationCenter.default.removeObserver(locks) }
        locks = nil
        panel.form.stop()
        present(nil)
    }
}

/// The unlock panel's window, as Auto-Type's (W-17): centred on the active
/// screen; showing it makes Larsal active; never in a hidden launch.
enum BrowserUnlockPanel {
    private static var shown: AutoTypePanel?

    /// The panel's content: the shared unlock form without the switcher
    /// and the footer.
    static func view(_ model: BrowserUnlock) -> some View {
        UnlockView(model: model.form, purpose: model.purpose, cancel: model.cancel)
            .frame(width: 446)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// `BrowserUnlocks`' presenter: shows `model`, or hides with `nil`.
    static func present(_ model: BrowserUnlock?) {
        shown?.orderOut(nil)
        shown = nil
        guard let model, !launchHidden() else { return }
        let host = NSHostingView(rootView: view(model))
        let panel = AutoTypePanel(
            contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered,
            defer: false)
        panel.contentView = host
        panel.title = "Unlock \(model.form.vault.name)"
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        // APP-10.1: protected before it shows, unless capture is allowed.
        ScreenProtection.shared.adopt(panel)
        panel.center()
        NSApp.activate()
        panel.makeKeyAndOrderFront(nil)
        shown = panel
    }
}
