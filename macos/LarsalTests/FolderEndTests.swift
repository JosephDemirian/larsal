import AppKit
import LarsalCore
import Testing
import os

extension FolderSuites {
    /// Encrypted folders (FIL-05, E23-S4 round 4): the folder window keeps no state for the
    /// next launch (C2R3-A), a stopped Save Out whose readable copy stays says so with the
    /// copy's place, now or at the folder's next unlock (C2R3-B), and Close File and Lock
    /// Folder drop what a view drew (C2R3-C). E23-S6 round 2: a screen lock gets through
    /// while a rename waits (C2-01), and a delete stopped midway says what went (C2-09).
    /// Round 3: the place only where Rust found the copy (C2R2-05), and a screen lock gets
    /// through while a list waits (C1R2-03).
    @MainActor
    @Suite(.serialized)
    struct FolderEndTests {
        init() { ParityDemo.setUp() }

        /// Rust's end for a stopped Save Out whose file is not proven gone (larsal-ffi
        /// `fil05_t10_a_save_out_whose_copy_stays_says_uncertain`), given to a real Save
        /// Out's job: a real one cannot be made to fail there from here.
        static var uncertain: FolderEnd { .failed(id: "MSG-FOLDER-UNCERTAIN", text: FolderFlow.uncertain) }

        static func words(_ place: String) -> String {
            FolderFlow.uncertain + "\n" + "A readable copy may remain in "
                + (place as NSString).deletingLastPathComponent
                + "/, in a hidden file whose name starts with .larsal-incomplete-."
        }

        @Test("C2R3-A: FolderWindow.open window not restorable")
        func folderWindowNotRestorable() async throws {
            let window = MainWindowModel(session: Session())
            let top = try FolderDemo.place("t01r")
            let present = AuxWindows.present
            AuxWindows.present = { _ in }
            defer { AuxWindows.present = present }
            let restore = FolderDemo.panels { _ in top }
            defer { restore() }
            FolderWindow.open(window, create: false)
            let shown = try #require(FolderWindow.shown)
            #expect(!shown.window.isRestorable, "macOS keeps no state of the folder window for the next launch")
            shown.flow.cancel()
            #expect(FolderWindow.shown == nil)
        }

        @Test("FIL-05-T10 C2R3-B C2R2-05: a stopped Save Out whose copy stays says UNCERTAIN and the place Rust found")
        func saveOutUncertainSaysThePlace() async throws {
            #expect(
                FolderFlow.savedOutWords("MSG-FOLDER-CANCELLED", FolderFlow.cancelled, at: "/Users/demo/a.txt")
                    == FolderFlow.cancelled, "never the place line for a proven removal")
            let window = try ParityDemo.window("folders-t10u", unlocked: [])
            let top = try FolderDemo.place("t10u")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
            let real = FolderFlow.leftCall
            defer { FolderFlow.leftCall = real }
            // Cancel, no room, a write error: the words and, under them, the place, now; no
            // place when Rust's handle did not find the copy under its staged name (C2R2-05).
            for (left, name) in [(true, "Copy one.txt"), (false, "Copy three.txt")] {
                FolderFlow.leftCall = { _ in left }
                let (job, place) = try saveOut(flow, top, name)
                flow.finished(job, Self.uncertain)
                #expect(flow.screen == .list)
                #expect(flow.notice == (left ? Self.words(place) : FolderFlow.uncertain), "left \(left)")
                try await ended(job, place)
                try await FolderDemo.listed(flow)
            }
            try await FolderDemo.locked(flow)
        }

        @Test("FIL-05-T10 C2R3-B: after a lock, the same words at that folder's next unlock in this app run, once")
        func saveOutUncertainAfterALock() async throws {
            let window = try ParityDemo.window("folders-t10l", unlocked: [])
            let top = try FolderDemo.place("t10l")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
            let real = FolderFlow.leftCall
            defer { FolderFlow.leftCall = real }
            FolderFlow.leftCall = { _ in true }
            let (job, place) = try saveOut(flow, top, "Copy two.txt")
            flow.lock()
            flow.finished(job, Self.uncertain)
            #expect(flow.notice == nil, "nothing shows while the folder is locked")
            for _ in 0..<12_000 where flow.locking { try await Task.sleep(for: .milliseconds(10)) }
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            for shown in [Self.words(place), nil] {
                let again = FolderFlow(session: window.session)
                #expect(again.chooseFolder())
                again.type(.password, FolderDemo.password)
                again.unlock()
                try await FolderDemo.settled(again)
                #expect(again.screen == .list)
                #expect(again.notice == shown, "once, at the next unlock of that folder in this app run")
                try await FolderDemo.locked(again)
            }
            #expect(FolderFlow.copiesLeft.isEmpty)
            try await ended(job, place)
        }

        @Test("FIL-05-T09 FIL-05-T14 C2R3-C: Close File and Lock Folder drop the picture, the PDF and the byte rows")
        func closeAndLockDropThePresentation() async throws {
            let window = try ParityDemo.window("folders-t09p", unlocked: [])
            let top = try FolderDemo.place("t09p")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, try FolderDemo.files(in: top))
            for (name, lock) in [("Mountain photo.jpg", false), ("Map.pdf", false), ("Map.pdf", true)] {
                try await FolderDemo.open(flow, name)
                flow.showBytes(true)
                #expect(flow.picture != nil && !flow.byteRows.isEmpty, "\(name) shows its picture and bytes")
                #expect((flow.pdf != nil) == (name == "Map.pdf"))
                if lock { try await FolderDemo.locked(flow) } else { flow.closeView() }
                #expect(flow.picture == nil, "\(name): the picture goes")
                #expect(flow.pdf == nil, "\(name): the PDF goes")
                #expect(flow.byteRows.isEmpty, "\(name): the byte rows go")
            }
        }

        @Test("FIL-05-T14 C2-01: a screen lock gets through while a rename waits; the late answer changes nothing")
        func lockDuringARename() async throws {
            let (window, flow) = try await oneFile("t14c", unlocked: [0])
            let folder = try #require(flow.folder)
            let seen = OSAllocatedUnfairLock(initialState: [Bool]())
            let answered = OSAllocatedUnfairLock(initialState: 0)
            let release = DispatchSemaphore(value: 0)
            let real = FolderFlow.changeCall
            FolderFlow.changeCall = { call in
                let main = Thread.isMainThread
                seen.withLock { $0.append(main) }
                // Held only off the screen thread: a call on it is red here, never a hang.
                if !main { _ = release.wait(timeout: .now() + 120) }
                let outcome = real(call)
                answered.withLock { $0 += 1 }
                return outcome
            }
            defer { FolderFlow.changeCall = real }
            flow.askRename()
            flow.newName = "Travel plans.txt"
            flow.rename()
            for _ in 0..<12_000 where seen.withLock({ $0.isEmpty }) { try await Task.sleep(for: .milliseconds(10)) }
            #expect(seen.withLock { $0 } == [false], "Rust's rename runs off the screen thread")
            #expect(flow.screen == .rename && flow.notice == nil, "the question stays and says nothing new")
            let others: [(String, () -> Void)] = [
                ("Rename", { flow.rename() }),
                ("New Folder", { flow.makeFolder() }),
                ("Delete", { flow.delete() }),
                ("a drop", { flow.add([FolderDemo.stores]) }),
                ("Cancel", { flow.cancel() }),
            ]
            for (name, act) in others {
                flow.notice = nil
                act()
                #expect(flow.notice == FolderFlow.running && flow.screen == .rename, "\(name) waits for the answer")
            }
            #expect(seen.withLock { $0.count } == 1, "no second change starts")
            let distributed = NotificationCenter()
            let signals = LockSignals.app(
                session: window.session, workspace: NotificationCenter(), distributed: distributed,
                local: NotificationCenter(), lock: { window.lockAll() })
            distributed.post(name: LockSignals.screenIsLocked, object: nil)
            withExtendedLifetime(signals) {}
            #expect(window.session.vaults().allSatisfy(\.locked) && folder.locked(), "all locked while it waits")
            flow.sessionChanged()
            #expect(flow.screen == .locked && answered.withLock { $0 } == 0)
            release.signal()
            for _ in 0..<12_000 where answered.withLock({ $0 }) == 0 { try await Task.sleep(for: .milliseconds(10)) }
            for _ in 0..<12_000 where flow.locking { try await Task.sleep(for: .milliseconds(10)) }
            try await Task.sleep(for: .milliseconds(100))
            #expect(flow.screen == .locked && flow.notice == nil && flow.rows.isEmpty && flow.folder == nil)
        }

        @Test("FIL-05-T14 C1R2-03: a screen lock gets through while a list waits; the late answer changes nothing")
        func lockDuringAList() async throws {
            let (window, flow) = try await oneFile("t14l", unlocked: [0])
            flow.askNewFolder()
            flow.newName = "Albums"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            let albums = try #require(flow.rows.first { $0.name == "Albums" })
            let folder = try #require(flow.folder)
            let seen = OSAllocatedUnfairLock(initialState: [Bool]())
            let answered = OSAllocatedUnfairLock(initialState: 0)
            let release = DispatchSemaphore(value: 0)
            let real = FolderFlow.listCall
            FolderFlow.listCall = { folder, dir in
                let main = Thread.isMainThread
                seen.withLock { $0.append(main) }
                // Held only off the screen thread: a call on it is red here, never a hang.
                if !main { _ = release.wait(timeout: .now() + 120) }
                defer { answered.withLock { $0 += 1 } }
                return try real(folder, dir)
            }
            defer { FolderFlow.listCall = real }
            let shown = flow.rows.map(\.name)
            flow.refresh()
            flow.selected = albums.item
            flow.askDelete()
            for _ in 0..<12_000 where seen.withLock({ $0.isEmpty }) { try await Task.sleep(for: .milliseconds(10)) }
            #expect(seen.withLock { $0 } == [false], "Rust's list runs off the screen thread, one at a time")
            #expect(flow.rows.map(\.name) == shown && flow.screen == .list, "the frame stays as it was")
            #expect(flow.deleteItems == nil, "Delete's review waits for its count")
            let distributed = NotificationCenter()
            let signals = LockSignals.app(
                session: window.session, workspace: NotificationCenter(), distributed: distributed,
                local: NotificationCenter(), lock: { window.lockAll() })
            distributed.post(name: LockSignals.screenIsLocked, object: nil)
            withExtendedLifetime(signals) {}
            #expect(window.session.vaults().allSatisfy(\.locked) && folder.locked(), "all locked while it waits")
            flow.sessionChanged()
            #expect(flow.screen == .locked && answered.withLock { $0 } == 0)
            release.signal()
            for _ in 0..<12_000 where answered.withLock({ $0 }) == 0 { try await Task.sleep(for: .milliseconds(10)) }
            for _ in 0..<12_000 where flow.locking { try await Task.sleep(for: .milliseconds(10)) }
            try await Task.sleep(for: .milliseconds(100))
            #expect(flow.screen == .locked && flow.notice == nil && flow.rows.isEmpty && flow.folder == nil)
            #expect(seen.withLock { $0.count } == 1 && flow.deleteItems == nil, "what waited went with the lock")
        }

        @Test("FIL-05-T12 C2-09: a delete stopped midway says that items already went, once its cleanup is proven")
        func deleteStoppedMidway() async throws {
            let words = "Cancelled. Some items were already deleted. Their recovery copies are kept."
            let (_, flow) = try await oneFile("t12d", unlocked: [])
            flow.askDelete()
            flow.delete()
            #expect(flow.progress?.step == .deleting)
            let job = try #require(flow.job)
            // Rust's end for it (larsal-ffi's folders tests), given to a real Delete's job.
            flow.finished(job, .failed(id: "MSG-FOLDER-DELETE-CANCELLED", text: words))
            #expect(flow.screen == .list && flow.notice == FolderFlow.stopping)
            for _ in 0..<12_000 where flow.tidied == nil { try await Task.sleep(for: .milliseconds(10)) }
            #expect(flow.tidied == true && flow.notice == words)
            try await FolderDemo.locked(flow)
        }

        @Test("R3-4 LD-1323: a change the folder's disk cannot take keeps its question and says why")
        func readOnlyDiskSaysWhy() async throws {
            let words =
                "This disk cannot replace a file in one safe step, so Larsal does not change this encrypted folder "
                + "here. Its files can still be read."
            let (_, flow) = try await oneFile("r34", unlocked: [])
            let shown = flow.rows.map(\.name)
            let real = FolderFlow.changeCall
            // Rust's answer there (larsal-ffi's folders tests), given to a real New Folder.
            FolderFlow.changeCall = { _ in .failed(id: "MSG-FOLDER-READ-ONLY", text: words) }
            defer { FolderFlow.changeCall = real }
            flow.askNewFolder()
            flow.newName = "Albums"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            #expect(flow.screen == .newFolder && flow.notice == words, "the question stays, with the card's words")
            #expect(flow.folder != nil && flow.rows.map(\.name) == shown, "the folder stays open as it was")
            try await FolderDemo.locked(flow)
        }

        /// A demo window and a new folder of its session that holds one file, selected.
        private func oneFile(_ name: String, unlocked: [Int]) async throws -> (MainWindowModel, FolderFlow) {
            let window = try ParityDemo.window("folders-" + name, unlocked: unlocked)
            let top = try FolderDemo.place(name)
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
            flow.selected = flow.rows.first?.item
            return (window, flow)
        }

        /// A real Save Out of the first row to `name` in `top`: its job and the copy's place.
        private func saveOut(_ flow: FolderFlow, _ top: URL, _ name: String) throws -> (FolderJob, String) {
            let out = top.appending(path: name)
            let restore = FolderDemo.panels { _ in out }
            defer { restore() }
            flow.selected = flow.rows.first?.item
            flow.askSaveOut()
            flow.chooseDestination()
            flow.saveOut()
            return (try #require(flow.job), out.path(percentEncoded: false))
        }

        /// The real job ends; its copy goes.
        private func ended(_ job: FolderJob, _ place: String) async throws {
            for _ in 0..<12_000 where !job.progress().finished { try await Task.sleep(for: .milliseconds(10)) }
            #expect(job.progress().finished)
            try? FileManager.default.removeItem(atPath: place)
        }
    }

    /// E23-S6 round 4 (C1R3-03): Enter, Up and the first list after an unlock show no empty
    /// folder's frame while Rust reads the list of the folder shown.
    @MainActor
    @Suite(.serialized)
    struct FolderListTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05.5 C1R3-03: no empty folder's frame while the list of the folder shown is on its way")
        func noEmptyFrameWhileAListWaits() async throws {
            let window = try ParityDemo.window("folders-c1r303", unlocked: [])
            let top = try FolderDemo.place("c1r303")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
            flow.askNewFolder()
            flow.newName = "Albums"
            flow.makeFolder()
            try await FolderDemo.changed(flow)
            let albums = try #require(flow.rows.first { $0.name == "Albums" })
            let release = DispatchSemaphore(value: 0)
            let real = FolderFlow.listCall
            FolderFlow.listCall = { folder, dir in
                // Held only off the screen thread: a call on it is red here, never a hang.
                if !Thread.isMainThread { _ = release.wait(timeout: .now() + 120) }
                return try real(folder, dir)
            }
            defer { FolderFlow.listCall = real }
            flow.enter(albums)
            #expect(flow.rows.isEmpty && !flow.showsEmpty && flow.countLine.isEmpty, "Enter: no empty frame meanwhile")
            release.signal()
            try await FolderDemo.listed(flow)
            #expect(flow.showsEmpty && flow.countLine == "0 items", "Albums holds nothing: its empty frame, once read")
            flow.up()
            #expect(flow.rows.isEmpty && !flow.showsEmpty && flow.countLine.isEmpty, "Up: none either")
            release.signal()
            try await FolderDemo.listed(flow)
            #expect(!flow.showsEmpty && flow.rows.count == 2, "the top folder's two rows")
            try await FolderDemo.locked(flow)
        }
    }
}
