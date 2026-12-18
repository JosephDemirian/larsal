import AppKit
import LarsalCore
import SwiftUI
import Testing
import os

extension FolderSuites {
    /// Encrypted folders (FIL-05, E23-S4): what Open leaves, Save Out, the
    /// changes, the phases and the names, over the real Rust engine.
    @MainActor
    @Suite(.serialized)
    struct FolderWorkTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05-T09 FIL-05-T14: Open leaves no readable copy before, during, after; Close and Lock end views")
        func noReadableCopy() async throws {
            let window = try ParityDemo.window("folders-t09", unlocked: [])
            let top = try FolderDemo.place("t09")
            let flow = try await FolderDemo.created(window.session, in: top)
            let marker = "LARSAL-E23S4-MARKER-" + UUID().uuidString
            let source = top.appending(path: "secret.txt")
            try Data(String(repeating: marker + "\n", count: 400).utf8).write(to: source)
            try await FolderDemo.add(flow, [source])
            try FileManager.default.removeItem(at: source)
            let places = [FolderDemo.stores, top, FileManager.default.temporaryDirectory]
            let before = FolderDemo.listing(FolderDemo.stores)
            #expect(!FolderDemo.holds(places, marker), "before: no readable copy")
            try await FolderDemo.open(flow, "secret.txt")
            #expect(flow.page?.text.hasPrefix(marker) == true)
            #expect(FolderDemo.listing(FolderDemo.stores) == before, "during: the copy has no name")
            #expect(!FolderDemo.holds(places, marker), "during: no readable copy")
            flow.closeView()
            #expect(flow.page == nil)
            #expect(flow.folder?.openViews() == 0)
            try await FolderDemo.open(flow, "secret.txt")
            let open = foldersOpen()
            try await FolderDemo.locked(flow)
            #expect(flow.page == nil && flow.view == nil && flow.rows.isEmpty && flow.crumbs.isEmpty)
            #expect(foldersOpen() + 1 == open)
            #expect(FolderDemo.listing(FolderDemo.stores) == before, "after: the stores as before")
            #expect(!FolderDemo.holds(places, marker), "after: no readable copy")
        }

        @Test("FIL-05-T10: Save Out writes the exact bytes to a new file and never over an existing one")
        func saveOut() async throws {
            let window = try ParityDemo.window("folders-t10", unlocked: [])
            let top = try FolderDemo.place("t10")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            try await FolderDemo.add(flow, [files[1]])
            let out = top.appending(path: "Saved photo.jpg")
            let restore = FolderDemo.panels { _ in out }
            defer { restore() }
            flow.selected = flow.rows.first?.item
            flow.askSaveOut()
            #expect(flow.screen == .saveOut)
            flow.chooseDestination()
            flow.saveOut()
            try await FolderDemo.settled(flow)
            #expect(flow.screen == .complete)
            #expect(flow.savedTo == out.path(percentEncoded: false))
            #expect(flow.savedPlace == "folders-t10 / Saved photo.jpg", "the frame's folder / name")
            #expect(try Data(contentsOf: out) == Data(contentsOf: files[1]))
            flow.cancel()
            flow.selected = flow.rows.first?.item
            flow.askSaveOut()
            flow.chooseDestination()
            flow.saveOut()
            try await FolderDemo.settled(flow)
            guard case .failed(let id, _) = flow.end else {
                Issue.record("an existing file was not refused: \(String(describing: flow.end))")
                return
            }
            #expect(id == "MSG-FOLDER-EXISTS")
            #expect(try Data(contentsOf: out) == Data(contentsOf: files[1]))
            flow.lock()
        }

        @Test("FIL-05-T11: New Folder, Rename and Delete; a taken name is refused and nothing is replaced")
        func changes() async throws {
            let window = try ParityDemo.window("folders-t11", unlocked: [])
            let top = try FolderDemo.place("t11")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
            flow.askNewFolder()
            #expect(flow.screen == .newFolder)
            flow.newName = "Photos"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            #expect(flow.screen == .list)
            #expect(flow.rows.map(\.name) == ["Photos", "Travel notes.txt"])
            flow.askNewFolder()
            flow.newName = "Photos"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            #expect(flow.screen == .newFolder)
            #expect(flow.notice != nil)
            flow.cancel()
            flow.selected = flow.rows.first { $0.name == "Travel notes.txt" }?.item
            flow.askRename()
            #expect(flow.newName == "Travel notes.txt")
            flow.newName = "Travel plans.txt"
            flow.rename()
            try await FolderDemo.changed(flow)
            #expect(flow.rows.map(\.name) == ["Photos", "Travel plans.txt"])
            let photos = try #require(flow.rows.first { $0.name == "Photos" })
            flow.enter(photos)
            #expect(flow.crumbLine == "Trips / Photos")
            #expect(flow.rows.isEmpty)
            flow.up()
            try await FolderDemo.listed(flow)
            #expect(flow.crumbLine == "Trips")
            flow.selected = flow.rows.first { $0.name == "Photos" }?.item
            flow.askDelete()
            try await FolderDemo.listed(flow)
            #expect(flow.screen == .delete)
            #expect(flow.deleteLine == "Remove 1 empty folder, “Photos”, from Trips.")
            flow.delete()
            try await FolderDemo.settled(flow)
            #expect(flow.rows.map(\.name) == ["Travel plans.txt"])
            flow.lock()
        }

        @Test("FIL-05-T12: each phase has its name; Cancel during the key derivation opens nothing")
        func phasesAndCancel() async throws {
            #expect(FolderFlow.title(of: .preparing) == "Preparing encrypted copy")
            #expect(FolderFlow.title(of: .checking) == "Checking file")
            #expect(FolderFlow.title(of: .adding) == "Adding encrypted file")
            #expect(FolderFlow.title(of: .savingCopy) == "Saving readable copy")
            #expect(
                FolderProgressFrame.sentence(.checking, saving: true)
                    == "Preparing the selected file before saving a readable copy.")
            #expect(
                FolderProgressFrame.sentence(.checking, saving: false)
                    == "Preparing the selected file before it opens in Larsal.")
            let window = try ParityDemo.window("folders-t12", unlocked: [])
            let top = try FolderDemo.place("t12")
            let made = try await FolderDemo.created(window.session, in: top)
            made.lock()
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            let flow = FolderFlow(session: window.session)
            #expect(flow.chooseFolder())
            flow.type(.password, FolderDemo.password)
            flow.unlock()
            #expect(flow.screen == .progress)
            #expect(flow.progress?.step == .unlocking)
            flow.cancel()
            try await FolderDemo.settled(flow)
            #expect(flow.folder == nil)
            #expect(flow.screen == .unlock)
        }

        @Test("FIL-05-T15: every action of the window has a name VoiceOver reads")
        func names() async throws {
            let window = try ParityDemo.window("folders-t15", unlocked: [])
            let top = try FolderDemo.place("t15")
            let flow = try await FolderDemo.created(window.session, in: top)
            let host = QrDemo.placed(
                NSHostingView(rootView: FolderWindowView(flow: flow).frame(width: 900, height: 660)),
                size: CGSize(width: 900, height: 660))
            host.layoutSubtreeIfNeeded()
            let names = FileDemo.buttons(host)
            for name in [
                "Lock Folder", "Up", "Refresh", "Add Files…", "New Folder…", "Open", "Save Out…", "Rename…", "Delete…",
                "Details…", "Choose Files…",
            ] {
                #expect(names.contains(name), "\(name) in \(names)")
            }
            flow.lock()
        }
    }

    /// Encrypted folders (FIL-05, E23-S4 round 2): the add's preflight, Delete's
    /// review, a cancel answered first, Lock Folder off the screen thread and
    /// the vault's questions after its folders locked.
    @MainActor
    @Suite(.serialized)
    struct FolderGuardTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05-T06: the preflight names each item, its type and a taken name first; Keep Both is deterministic")
        func addChecksFirst() async throws {
            let window = try ParityDemo.window("folders-t06", unlocked: [])
            let top = try FolderDemo.place("t06")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            try await FolderDemo.add(flow, [files[0]])
            let other = top.appending(path: "Other")
            try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
            let same = other.appending(path: "Travel notes.txt")
            let again = Data("another version\n".utf8)
            try again.write(to: same)
            let link = top.appending(path: "link.txt")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: files[0])
            let trips = top.appending(path: "Trips")
            let before = FolderDemo.listing(trips)
            flow.add([same, other, link])
            try await FolderDemo.checked(flow)
            #expect(flow.screen == .add)
            #expect(flow.addItems.map(\.name) == ["Travel notes.txt", "Other", "link.txt"])
            #expect(flow.addItems.map(\.kind) == [.file, .folder, .link])
            #expect(flow.addItems.map(\.taken) == [true, false, false])
            #expect(flow.addLine == "1 file · " + FolderTable.size(16) + " · originals stay where they are.")
            #expect(flow.refusedLine == "Other · folder, not added · link.txt · link, not added")
            #expect(FolderDemo.listing(trips) == before, "nothing is copied before the add")
            flow.cancel()
            #expect(flow.screen == .list && flow.addItems.isEmpty)
            for want in ["Travel notes 2.txt", "Travel notes 3.txt"] {
                flow.add([same])
                try await FolderDemo.checked(flow)
                #expect(flow.addTaken && flow.addRefused.isEmpty)
                flow.addNow(keepBoth: true)
                try await FolderDemo.settled(flow)
                #expect(flow.rows.contains { $0.name == want }, "\(flow.rows.map(\.name))")
            }
            #expect(flow.rows.map(\.name) == ["Travel notes 2.txt", "Travel notes 3.txt", "Travel notes.txt"])
            #expect(flow.rows.map(\.size) == [16, 16, UInt64(FolderDemo.notes.utf8.count)], "nothing replaced")
            #expect(try Data(contentsOf: same) == again, "the original stays")
            flow.lock()
        }

        @Test("FIL-05-T11: Delete… names the item, its kind and its count; an unsupported item is never offered")
        func deleteReview() async throws {
            let window = try ParityDemo.window("folders-t11d", unlocked: [])
            let top = try FolderDemo.place("t11d")
            let flow = try await FolderDemo.created(window.session, in: top)
            let files = try FolderDemo.files(in: top)
            try await FolderDemo.add(flow, [files[0]])
            flow.askNewFolder()
            flow.newName = "Albums"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            flow.enter(try #require(flow.rows.first { $0.name == "Albums" }))
            try await FolderDemo.add(flow, [files[1], files[2]])
            flow.up()
            try await FolderDemo.listed(flow)
            flow.selected = flow.rows.first { $0.name == "Albums" }?.item
            flow.askDelete()
            try await FolderDemo.listed(flow)
            #expect(flow.screen == .delete)
            let two = "Remove 1 folder, “Albums”, with everything in it (2 items at its top level), from Trips."
            #expect(flow.deleteLine == two)
            flow.delete()
            try await FolderDemo.settled(flow)
            #expect(flow.rows.map(\.name) == ["Travel notes.txt"])
            flow.selected = flow.rows.first?.item
            flow.askDelete()
            #expect(flow.deleteLine == "Remove 1 file, “Travel notes.txt”, from Trips.")
            flow.cancel()
            let one = FolderRow(item: 98, name: "Albums", kind: .folder, size: nil, stored: nil)
            let scope = "Remove 1 folder, “Albums”, with everything in it (1 item at its top level), from Trips."
            #expect(FolderFlow.deleteLine(one, items: 1, in: "Trips") == scope)
            #expect(FolderFlow.deleteLine(one, items: nil, in: "Trips") == nil, "no review without its count")
            // An unsupported item is never offered for deletion, and its words are not a file's.
            let other = FolderRow(item: 99, name: "link", kind: .other, size: nil, stored: nil)
            #expect(FolderFlow.deleteLine(other, items: nil, in: "Trips") == nil)
            #expect(FolderFlow.deleteLine(other, items: 1, in: "Trips") == nil)
            flow.lock()
        }

        @Test("FIL-06-T08 F-436 C1R3-03: a cancel answers in neutral words until the cleanup ends, then its words")
        func cancelAnswersFirst() async throws {
            let window = try ParityDemo.window("folders-t08c", unlocked: [])
            let top = try FolderDemo.place("t08c")
            let flow = try await FolderDemo.created(window.session, in: top)
            let source = top.appending(path: "big.bin")
            try Data(count: 8 << 20).write(to: source)
            let held = OSAllocatedUnfairLock(initialState: [FolderSession]())
            let real = FolderFlow.cleanup
            FolderFlow.cleanup = { _, folder in held.withLock { $0.append(folder) } }
            defer { FolderFlow.cleanup = real }
            flow.add([source])
            try await FolderDemo.checked(flow)
            #expect(flow.screen == .add)
            flow.addNow()
            flow.cancel()
            try await FolderDemo.settled(flow)
            let trips = top.appending(path: "Trips")
            if case .failed(let id, _) = flow.end {
                #expect(id == "MSG-FOLDER-CANCELLED")
            } else {
                Issue.record("not cancelled: \(String(describing: flow.end))")
            }
            #expect(flow.notice == FolderFlow.stopping && flow.screen == .list && flow.rows.isEmpty)
            #expect(FolderDemo.staging(trips).count == 1, "the answer shows while the cancelled copy waits")
            let asked = held.withLock { $0 }
            #expect(asked.count == 1, "the cleanup is asked once, after the answer")
            let folder = try #require(asked.first)
            real(flow, folder)
            for _ in 0..<12_000 where !FolderDemo.staging(trips).isEmpty {
                try await Task.sleep(for: .milliseconds(10))
            }
            #expect(FolderDemo.staging(trips).isEmpty, "the cleanup after the answer removes it")
            for _ in 0..<12_000 where flow.tidied == nil { try await Task.sleep(for: .milliseconds(10)) }
            #expect(flow.tidied == true && flow.notice == FolderFlow.cancelled, "the card's words once proven")
            #expect(folder.tidy(), "all it removed was this session's: nothing uncertain is left")
            try await FolderDemo.locked(flow)
        }

        @Test("FIL-05-T12 FIL-05-T14: Lock Folder runs Rust's lock off the screen thread and shows Locking… meanwhile")
        func lockOffTheScreenThread() async throws {
            let window = try ParityDemo.window("folders-t14l", unlocked: [])
            let top = try FolderDemo.place("t14l")
            let flow = try await FolderDemo.created(window.session, in: top)
            let folder = try #require(flow.folder)
            let seen = OSAllocatedUnfairLock(initialState: [Bool]())
            let release = DispatchSemaphore(value: 0)
            let real = FolderFlow.lockCall
            FolderFlow.lockCall = { session in
                let main = Thread.isMainThread
                seen.withLock { $0.append(main) }
                if !main { release.wait() }
                real(session)
            }
            defer { FolderFlow.lockCall = real }
            flow.lock()
            #expect(flow.screen == .locked && flow.locking && flow.rows.isEmpty && flow.folder == nil)
            for _ in 0..<12_000 where seen.withLock({ $0.isEmpty }) { try await Task.sleep(for: .milliseconds(10)) }
            #expect(seen.withLock { $0 } == [false], "Rust's lock runs off the screen thread")
            #expect(flow.locking && !folder.locked(), "the window shows it locking while Rust's lock waits")
            release.signal()
            for _ in 0..<12_000 where flow.locking { try await Task.sleep(for: .milliseconds(10)) }
            #expect(!flow.locking && folder.locked())
        }

        @Test("FIL-05-T14: a vault's close, lock and Lock Everything lock the folders they own before any question")
        func lockBeforeQuestions() async throws {
            let window = try ParityDemo.window("folders-t14q")
            let main = try #require(window.main)
            let id = main.vault.id
            let entry = try #require(main.rows.first { $0.title == "Google" }?.id)
            // The test learns the demo value as Show would; the flows never do.
            let kept = try window.session.showField(vault: id, entry: entry, field: "Password")
            let top = try FolderDemo.place("t14q")
            try await FolderDemo.locked(try await FolderDemo.created(window.session, in: top, password: kept))
            let byVault = FolderFlow(session: window.session)
            byVault.choice = { FolderEntryChoice(vault: id, entry: entry, place: "Personal ▸ Google") }
            var vaultFolder = try await unlockByVault(byVault, top)
            let own = try await FolderDemo.created(window.session, in: try FolderDemo.place("t14q-own"))
            let ownFolder = try #require(own.folder)
            // An unsaved change: each close or lock asks its save question.
            main.autosave = false
            main.disk.watch = nil
            try saving(window.session, false)
            defer { try? saving(window.session, true) }
            _ = try window.session.beginNew(vault: id, group: nil)
            try window.session.setText(vault: id, field: .title, value: "Demo Shop")
            _ = try window.session.commitEdit(vault: id)
            let open = { window.session.vaults().contains { $0.id == id && !$0.locked } }
            // Each question comes after the folders its vault (or the session) owns locked.
            let steps: [(String, () -> Void)] = [("close", { window.close(id) }), ("lock", { window.lock(id) })]
            for (step, ask) in steps {
                ask()
                for _ in 0..<400 where main.dialog == nil { try await Task.sleep(for: .milliseconds(25)) }
                #expect(main.dialog == .closeUnsaved(changes: 1), "\(step)")
                #expect(vaultFolder.locked(), "\(step): the folder locked before the question")
                #expect(!ownFolder.locked(), "\(step): a folder the vault did not unlock stays")
                main.answerUnsaved(save: nil)  // Cancel
                #expect(open() && vaultFolder.locked(), "\(step): Cancel keeps the vault open, its folder locked")
                byVault.sessionChanged()
                #expect(byVault.screen == .locked)
                vaultFolder = try await unlockByVault(byVault, top)
            }
            window.lockAll(asks: true)
            for _ in 0..<400 where main.dialog == nil { try await Task.sleep(for: .milliseconds(25)) }
            #expect(main.dialog == .closeUnsaved(changes: 1))
            #expect(vaultFolder.locked() && ownFolder.locked(), "Lock Everything: every folder locked first")
            main.answerUnsaved(save: nil)  // Cancel
            #expect(open() && vaultFolder.locked() && ownFolder.locked())
        }

        /// Unlocks the folder "Trips" in `top` by the flow's vault entry.
        private func unlockByVault(_ flow: FolderFlow, _ top: URL) async throws -> FolderSession {
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            #expect(flow.chooseFolder())
            flow.chooseEntry()
            flow.unlockWithEntry()
            try await FolderDemo.settled(flow)
            return try #require(flow.folder)
        }

        private func saving(_ session: Session, _ flag: Bool) throws {
            try session.saveSettings(changes: [
                LarsalSetting(key: "save.after_every_change", value: .flag(on: flag)),
                LarsalSetting(key: "save.on_lock", value: .flag(on: flag)),
            ])
        }
    }
}
