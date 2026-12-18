import AppKit
import LarsalCore
import SwiftUI
import Testing
import os

extension FolderSuites {
    /// Encrypted folders (FIL-05, E23-S4 rounds 3 and 4): a batch with one name twice, an add
    /// that stops on an error, a cancel's words after its cleanup, the preflight off the
    /// screen thread and a drop of anything but local files, on the add frame too.
    @MainActor
    @Suite(.serialized)
    struct FolderStopTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05-T06 C1R2-01: one name twice in a batch is taken; Keep Both gives same.txt and same 2.txt")
        func oneNameTwiceInABatch() async throws {
            let window = try ParityDemo.window("folders-t06b", unlocked: [])
            let top = try FolderDemo.place("t06b")
            let flow = try await FolderDemo.created(window.session, in: top)
            var urls: [URL] = []
            for place in ["x", "y"] {
                let folder = top.appending(path: place)
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                let url = folder.appending(path: "same.txt")
                try Data(place.utf8).write(to: url)
                urls.append(url)
            }
            flow.add(urls)
            try await FolderDemo.checked(flow)
            #expect(flow.addItems.map(\.taken) == [false, true], "the second same.txt is taken by the first")
            #expect(flow.addTaken && flow.addRefused.isEmpty)
            flow.addNow(keepBoth: true)
            try await FolderDemo.settled(flow)
            #expect(flow.rows.map(\.name) == ["same 2.txt", "same.txt"])
            #expect(flow.rows.map(\.size) == [1, 1])
            flow.lock()
        }

        @Test("FIL-05-T06 C1R2-01: an add that stops on an error lists what was added, what was not, and why")
        func errorStopListsItems() async throws {
            let window = try ParityDemo.window("folders-t06s", unlocked: [])
            let top = try FolderDemo.place("t06s")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            flow.add([files[0], files[3]])
            try await FolderDemo.checked(flow)
            #expect(flow.addItems.map(\.kind) == [.file, .file] && !flow.addTaken)
            // Gone between the preflight and its copy.
            try FileManager.default.removeItem(at: files[3])
            flow.addNow()
            try await FolderDemo.settled(flow)
            guard case .failed(let id, let text) = flow.end else {
                Issue.record("the add did not stop: \(String(describing: flow.end))")
                return
            }
            #expect(id == "MSG-FOLDER-INPUT" && text == FolderFlow.input)
            #expect(flow.screen == .partialAdd)
            #expect(flow.adding == ["Travel notes.txt", "Archive.bin"] && flow.progress?.completed == 1)
            #expect(flow.partialWarnings == [FolderFlow.input], "why it stopped, in the card's words")
            #expect(flow.partialNote == "Originals stay where they are. Completed items remain in Trips.")
            flow.donePartial()
            try await FolderDemo.listed(flow)
            #expect(flow.screen == .list && flow.notice == nil)
            #expect(flow.rows.map(\.name) == ["Travel notes.txt"])
            flow.lock()
        }

        @Test("FIL-06-T07 C1R2-03 C1R3-03: a neutral line until the cleanup's result, then its words or UNCERTAIN")
        func cancelWordsWaitForTheCleanup() async throws {
            let window = try ParityDemo.window("folders-t07c", unlocked: [])
            let top = try FolderDemo.place("t07c")
            let flow = try await FolderDemo.created(window.session, in: top)
            let source = top.appending(path: "big.bin")
            try Data(count: 8 << 20).write(to: source)
            let held = OSAllocatedUnfairLock(initialState: [FolderSession]())
            let real = FolderFlow.cleanup
            let tidy = FolderFlow.tidyCall
            FolderFlow.cleanup = { _, folder in held.withLock { $0.append(folder) } }
            // A removal that cannot be proven.
            FolderFlow.tidyCall = { _ in false }
            defer {
                FolderFlow.cleanup = real
                FolderFlow.tidyCall = tidy
            }
            flow.add([source])
            try await FolderDemo.checked(flow)
            flow.addNow()
            flow.cancel()
            #expect(flow.notice == FolderFlow.stopping, "Cancel is answered at once, in neutral words")
            try await FolderDemo.settled(flow)
            // C1R3-03: the cleanup is held: no card words yet, only the neutral line.
            #expect(flow.notice == FolderFlow.stopping && flow.tidied == nil)
            #expect(flow.notice != FolderFlow.cancelled, "MSG-FOLDER-CANCELLED never before the cleanup's result")
            #expect(!flow.partialNote.contains("was removed"), "nothing said of the copy before its cleanup")
            let folder = try #require(held.withLock { $0 }.first)
            real(flow, folder)
            for _ in 0..<12_000 where flow.tidied == nil { try await Task.sleep(for: .milliseconds(10)) }
            #expect(flow.tidied == false)
            #expect(flow.notice == FolderFlow.uncertain, "MSG-FOLDER-UNCERTAIN in place of the cancelled words")
            #expect(flow.partialWarnings == [FolderFlow.uncertain], "in the dialog, not under its scrim")
            #expect(!flow.partialNote.contains("was removed"))
            flow.screen = .partialAdd
            flow.donePartial()
            #expect(flow.screen == .list && flow.notice == FolderFlow.uncertain, "Done never clears it unread")
            // A proven cleanup: the card's words.
            FolderFlow.tidyCall = tidy
            real(flow, folder)
            for _ in 0..<12_000 where flow.tidied != true { try await Task.sleep(for: .milliseconds(10)) }
            #expect(flow.partialNote.contains("The active incomplete encrypted item was removed;"))
            #expect(FolderDemo.staging(top.appending(path: "Trips")).isEmpty)
            try await FolderDemo.locked(flow)
        }

        @Test("FIL-05-T06 C1R3-04: an add that stops on an error at its first file lists it as not added, and why")
        func errorAtTheFirstFile() async throws {
            let window = try ParityDemo.window("folders-t06f", unlocked: [])
            let top = try FolderDemo.place("t06f")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            flow.add([files[3], files[0]])
            try await FolderDemo.checked(flow)
            #expect(flow.addItems.map(\.kind) == [.file, .file] && !flow.addTaken)
            // The first one goes between the preflight and its copy.
            try FileManager.default.removeItem(at: files[3])
            flow.addNow()
            try await FolderDemo.settled(flow)
            guard case .failed(let id, _) = flow.end else {
                Issue.record("the add did not stop: \(String(describing: flow.end))")
                return
            }
            #expect(id == "MSG-FOLDER-INPUT")
            #expect(flow.screen == .partialAdd, "partialadd, not the list, with nothing added")
            #expect(flow.adding == ["Archive.bin", "Travel notes.txt"] && flow.progress?.completed == 0)
            #expect(flow.partialWarnings == [FolderFlow.input], "why it stopped, in the card's words")
            flow.donePartial()
            #expect(flow.screen == .list && flow.rows.isEmpty, "nothing was added")
            flow.lock()
        }

        @Test("FIL-05-T06 C1R3-02: a refused drop on the add frame says MSG-FOLDER-INPUT on that frame")
        func addFrameSaysARefusedDrop() async throws {
            let window = try ParityDemo.window("folders-t06i", unlocked: [])
            let top = try FolderDemo.place("t06i")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            flow.add([files[0]])
            try await FolderDemo.checked(flow)
            #expect(flow.screen == .add && flow.addRefused.isEmpty)
            let web = try #require(URL(string: "https://example.invalid/notes.txt"))
            #expect(!flow.drop([files[0], web]))
            #expect(flow.screen == .add && flow.notice == FolderFlow.input)
            let host = NSHostingView(rootView: FolderDialog(flow: flow))
            host.frame = NSRect(origin: .zero, size: host.fittingSize)
            let offscreen = NSWindow(
                contentRect: host.frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless],
                backing: .buffered, defer: false)
            offscreen.contentView = host
            host.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(200))
            host.layoutSubtreeIfNeeded()
            let tree = String(bytes: try SnapshotTests().accessibilityTree(host), encoding: .utf8) ?? ""
            offscreen.contentView = nil
            #expect(tree.contains(FolderFlow.input), "the add frame itself says why the drop was refused")
            flow.lock()
        }

        @Test("FIL-05-T12 C1R2-04: the add's preflight runs off the screen thread while the frame says it checks")
        func preflightOffTheScreenThread() async throws {
            let window = try ParityDemo.window("folders-t12p", unlocked: [])
            let top = try FolderDemo.place("t12p")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            let seen = OSAllocatedUnfairLock(initialState: [Bool]())
            let release = DispatchSemaphore(value: 0)
            let real = FolderFlow.addCheckCall
            FolderFlow.addCheckCall = { folder, parent, sources in
                let main = Thread.isMainThread
                seen.withLock { $0.append(main) }
                if !main { release.wait() }
                return try real(folder, parent, sources)
            }
            defer { FolderFlow.addCheckCall = real }
            flow.add([files[0]])
            #expect(flow.screen == .add && flow.checkingAdd && flow.addItems.isEmpty)
            for _ in 0..<12_000 where seen.withLock({ $0.isEmpty }) { try await Task.sleep(for: .milliseconds(10)) }
            #expect(seen.withLock { $0 } == [false], "the preflight runs off the screen thread")
            #expect(flow.checkingAdd && flow.addItems.isEmpty, "the frame says it checks meanwhile")
            release.signal()
            try await FolderDemo.checked(flow)
            #expect(flow.addItems.map(\.name) == ["Travel notes.txt"])
            flow.lock()
        }

        @Test("FIL-05-T06 C1R2-10: a drop takes local files only; anything else fails with the card's words")
        func dropTakesLocalFilesOnly() async throws {
            let web = try #require(URL(string: "https://example.invalid/notes.txt"))
            let file = URL(fileURLWithPath: "/private/tmp/notes.txt")
            #expect(FolderFlow.fileURLs([file]) == [file])
            #expect(FolderFlow.fileURLs([file, web]) == nil)
            let window = try ParityDemo.window("folders-t06d", unlocked: [])
            let top = try FolderDemo.place("t06d")
            let flow = try await FolderDemo.created(window.session, in: top)
            #expect(!flow.drop([file, web]))
            #expect(flow.screen == .list && flow.notice == FolderFlow.input && flow.addURLs.isEmpty)
            flow.lock()
        }
    }
}
