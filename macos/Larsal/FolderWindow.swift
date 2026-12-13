import AppKit
import LarsalCore
import SwiftUI

/// The real panels; never in a test (AGENTS.md rule 10). Each keeps no state
/// for the next launch: the destination's name is a file's clean name (C2R3-A).
enum FolderPanels {
    static func run(_ panel: FolderFlow.Panel) -> URL? {
        switch panel {
        case .folder:
            let open = NSOpenPanel()
            ScreenProtection.forget(open)
            open.canChooseFiles = false
            open.canChooseDirectories = true
            open.allowsMultipleSelection = false
            open.resolvesAliases = false
            open.prompt = "Choose"
            return open.runModal() == .OK ? open.url : nil
        case .create:
            let save = NSSavePanel()
            ScreenProtection.forget(save)
            save.nameFieldStringValue = "Trips"
            save.canCreateDirectories = true
            save.showsTagField = false
            save.prompt = "Choose"
            return save.runModal() == .OK ? save.url : nil
        case .destination(let name):
            let save = NSSavePanel()
            ScreenProtection.forget(save)
            save.nameFieldStringValue = name
            save.canCreateDirectories = true
            save.showsTagField = false
            return save.runModal() == .OK ? save.url : nil
        }
    }

    static func files() -> [URL] {
        let open = NSOpenPanel()
        ScreenProtection.forget(open)
        open.canChooseFiles = true
        open.canChooseDirectories = false
        open.allowsMultipleSelection = true
        open.resolvesAliases = false
        return open.runModal() == .OK ? open.urls : []
    }
}

/// The folder window: one at a time (FIL-05.1). Tests never order it in:
/// `AuxWindows.present` shows nothing in a hidden test launch.
enum FolderWindow {
    private(set) static var shown: (flow: FolderFlow, window: NSWindow)?
    private static let closer = Closer()

    /// File ▸ New Encrypted Folder… and Open Encrypted Folder…: with or
    /// without a vault open.
    static func open(_ main: MainWindowModel, create: Bool) {
        if let shown {
            shown.flow.notice = FolderFlow.running
            AuxWindows.present(shown.window)
            return
        }
        let flow = FolderFlow(session: main.session)
        flow.choice = { [weak main] in
            guard let model = main?.main, let id = model.selection else { return nil }
            return FolderEntryChoice(
                vault: model.vault.id, entry: id, place: model.vault.name + " ▸ " + (model.detail?.title ?? ""))
        }
        guard create ? flow.chooseNew() : flow.chooseFolder() else { return }
        let window = ScreenProtection.shared.window(
            NSRect(x: 0, y: 0, width: 900, height: 660),
            style: [.titled, .closable, .miniaturizable, .fullSizeContentView])
        window.title = flow.title
        window.isReleasedWhenClosed = false
        window.contentViewController = NSHostingController(
            rootView: FolderWindowView(flow: flow).frame(width: 900, height: 660))
        window.delegate = closer
        window.center()
        flow.close = {
            let window = shown?.window
            shown = nil
            window?.close()
        }
        shown = (flow, window)
        AuxWindows.present(window)
    }

    /// The session changed (a lock, a close, Lock All): the window follows.
    static func sessionChanged() {
        shown?.flow.sessionChanged()
    }

    /// The close button: the folder locks, then the window goes (FIL-05.14).
    fileprivate static func closing(_ window: NSWindow) {
        guard let shown, shown.window === window else { return }
        shown.flow.lock()
        self.shown = nil
    }

    private final class Closer: NSObject, NSWindowDelegate {
        func windowShouldClose(_ sender: NSWindow) -> Bool {
            FolderWindow.closing(sender)
            return true
        }
    }
}
