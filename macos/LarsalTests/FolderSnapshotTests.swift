import AppKit
import LarsalCore
import SwiftUI
import Testing

extension FolderSuites {
    /// The e23-s1 frames E23-S4 builds (design/option-a/proposals.html),
    /// offscreen, never ordered in, light and dark (BUILD-AND-VERIFY.md),
    /// over one real demo folder: one key derivation for them all.
    @MainActor
    @Suite(.serialized)
    struct FolderSnapshotTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05-T16 frames E23-S1, offscreen, light and dark")
        func frames() async throws {
            let window = try ParityDemo.window("folders-shots", unlocked: [])
            let top = try FolderDemo.place("shots")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await shoot(FolderWindowView(flow: flow), "empty", window: true)
            try await FolderDemo.add(flow, try FolderDemo.files(in: top))
            try await listFrames(flow, top)
            try await openFrames(flow)
            try await questionFrames(window.session, top)
        }

        /// The list and its dialogs: new folder, rename, delete, save out, complete, details.
        private func listFrames(_ flow: FolderFlow, _ top: URL) async throws {
            flow.askNewFolder()
            flow.newName = "Photos"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            let notes = try #require(flow.rows.first { $0.name == "Travel notes.txt" })
            flow.selected = notes.item
            try await shoot(FolderWindowView(flow: flow), "list", window: true)
            // A taken name: the sheet stays with its help.
            flow.askNewFolder()
            flow.newName = "Photos"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            try await shoot(FolderDialog(flow: flow), "newfolder")
            flow.cancel()
            flow.selected = notes.item
            flow.askRename()
            flow.newName = "Travel plans.txt"
            try await shoot(FolderDialog(flow: flow), "rename")
            flow.cancel()
            flow.askDelete()
            try await shoot(FolderDialog(flow: flow), "delete")
            flow.cancel()
            try await addFrames(flow, top)
            flow.selected = notes.item
            flow.askOpen()
            try await shoot(FolderDialog(flow: flow), "open")
            flow.cancel()
            flow.askSaveOut()
            try await shoot(FolderDialog(flow: flow), "saveout")
            let restore = FolderDemo.panels { _ in top.appending(path: "Travel notes.txt") }
            flow.chooseDestination()
            flow.saveOut()
            try await FolderDemo.settled(flow)
            restore()
            try await shoot(FolderDialog(flow: flow), "complete")
            flow.cancel()
            flow.screen = .details
            try await shoot(FolderDialog(flow: flow), "details")
            flow.screen = .list
        }

        /// The add's frames: its preflight with a taken name (e23-s1 `add`), the preflight
        /// still checking (C1R2-04) and a refused drop's words on the frame (C1R3-02).
        private func addFrames(_ flow: FolderFlow, _ top: URL) async throws {
            let more = top.appending(path: "More")
            try FileManager.default.createDirectory(at: more, withIntermediateDirectories: true)
            let adds = ["Travel notes.txt", "Packing list.txt", "Tickets.txt"].map { more.appending(path: $0) }
            for url in adds { try Data(FolderDemo.notes.utf8).write(to: url) }
            flow.add(adds)
            try await FolderDemo.checked(flow)
            try await shoot(FolderDialog(flow: flow), "add")
            // Round 3's state: the preflight still runs off the screen thread (C1R2-04).
            let items = flow.addItems
            flow.addItems = []
            flow.checkingAdd = true
            try await shoot(FolderDialog(flow: flow), "add-checking")
            flow.checkingAdd = false
            flow.addItems = items
            flow.notice = FolderFlow.input
            try await shoot(FolderDialog(flow: flow), "add-input")
            flow.cancel()
        }

        /// Each kind opened, the work and its ends, then Lock.
        private func openFrames(_ flow: FolderFlow) async throws {
            for (name, frame) in [
                ("Travel notes.txt", "opened"), ("Mountain photo.jpg", "image"), ("Map.pdf", "pdf"),
                ("Archive.bin", "binary"),
            ] {
                try await FolderDemo.open(flow, name)
                try await shoot(FolderDialog(flow: flow), frame)
                flow.closeView()
            }
            // The frame's work is a Save Out, checking the file first.
            flow.destination = URL(fileURLWithPath: "/Documents/Travel notes.txt")
            flow.progress = FolderProgress(
                step: .checking, done: 2_480_000_000, total: 4_000_000_000, completed: 0, end: nil, finished: false)
            #expect(flow.progressLine == "2.48 GB of 4 GB checked")
            flow.screen = .progress
            try await shoot(FolderDialog(flow: flow), "progress")
            // C1R3-03: Cancel's neutral answer while the work stops and its cleanup runs.
            flow.notice = FolderFlow.stopping
            try await shoot(FolderDialog(flow: flow), "progress-stopping")
            // C1R4-02: an earlier cleanup's unproven removal lands while this work stops.
            flow.olderUncertain = true
            try await shoot(FolderDialog(flow: flow), "progress-stopping-uncertain")
            flow.olderUncertain = false
            flow.notice = nil
            flow.adding = ["Travel notes.txt", "Mountain photo.jpg", "Map.pdf"]
            flow.progress = FolderProgress(step: .adding, done: 0, total: 0, completed: 2, end: nil, finished: true)
            // A cancel whose cleanup proved its removal (C1R2-03): the frame's words.
            flow.tidied = true
            flow.screen = .partialAdd
            try await shoot(FolderDialog(flow: flow), "partialadd")
            // Round 3's states: an add an error stopped, and a cancel whose cleanup is not
            // proven (C1R2-01, C1R2-03).
            flow.stopWords = FolderFlow.input
            try await shoot(FolderDialog(flow: flow), "partialadd-error")
            flow.stopWords = nil
            flow.tidied = false
            try await shoot(FolderDialog(flow: flow), "partialadd-uncertain")
            flow.tidied = nil
            // The list: an unlock that ended MSG-FOLDER-UNCERTAIN (C1R2-08), Cancel's neutral
            // line (C1R3-03), a Save Out whose copy was not proven gone, with its place (C2R3-B).
            flow.screen = .list
            let left = FolderFlow.savedOutWords(
                "MSG-FOLDER-UNCERTAIN", FolderFlow.uncertain, at: "/Users/demo/Documents/Travel notes.txt")
            for (words, frame) in [
                (FolderFlow.uncertain, "list-uncertain"), (FolderFlow.stopping, "list-stopping"),
                (left, "list-saveout-uncertain"),
            ] {
                flow.notice = words
                try await shoot(FolderWindowView(flow: flow), frame, window: true)
            }
            flow.notice = nil
            try await FolderDemo.locked(flow)
            try await shoot(FolderDialog(flow: flow), "locked")
        }

        /// The questions before a folder opens.
        private func questionFrames(_ session: Session, _ top: URL) async throws {
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            let own = FolderFlow(session: session)
            #expect(own.chooseNew())
            own.type(.password, "demo-only")
            own.type(.repeated, "demo-only")
            try await shoot(FolderDialog(flow: own), "own")
            own.screen = .weak
            try await shoot(FolderDialog(flow: own), "weak")
            let unlock = FolderFlow(session: session)
            #expect(unlock.chooseFolder())
            try await shoot(FolderDialog(flow: unlock), "unlock")
            unlock.choice = { FolderEntryChoice(vault: 1, entry: "", place: "Personal ▸ Files · Trips folder") }
            unlock.chooseEntry()
            try await shoot(FolderDialog(flow: unlock), "vault")
            unlock.screen = .error
            try await shoot(FolderDialog(flow: unlock), "error")
        }

        /// One frame, light then dark, with its accessibility tree.
        private func shoot(_ view: some View, _ frame: String, window: Bool = false) async throws {
            let root = view.font(.sans(14)).foregroundStyle(Tok.text)
            let host: NSView =
                window
                ? NSHostingView(rootView: AnyView(root.frame(width: 900, height: 660)))
                : NSHostingView(rootView: AnyView(root))
            host.frame = NSRect(origin: .zero, size: window ? CGSize(width: 900, height: 660) : host.fittingSize)
            let offscreen = NSWindow(
                contentRect: host.frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless],
                backing: .buffered, defer: false)
            offscreen.colorSpace = .sRGB
            offscreen.backgroundColor = .clear
            offscreen.contentView = host
            let shots = SnapshotTests()
            let name = "e23-s1-" + frame
            for (folder, look) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                offscreen.appearance = NSAppearance(named: look)
                host.layoutSubtreeIfNeeded()
                if !window { host.frame = NSRect(origin: .zero, size: host.fittingSize) }
                try await Task.sleep(for: .milliseconds(200))
                host.layoutSubtreeIfNeeded()
                let rep = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
                host.cacheDisplay(in: host.bounds, to: rep)
                let png = try #require(rep.retagging(with: .sRGB)?.representation(using: .png, properties: [:]))
                let out = ParityDemo.shotsDirectory.appending(path: "\(folder)/\(name).png")
                try FileManager.default.createDirectory(
                    at: out.deletingLastPathComponent(), withIntermediateDirectories: true)
                try png.write(to: out)
                #expect(png.count > 2_000, "\(out.path)")
                let tree = out.deletingPathExtension().appendingPathExtension("ax.json")
                try shots.accessibilityTree(host).write(to: tree)
            }
            offscreen.contentView = nil
        }
    }
}
