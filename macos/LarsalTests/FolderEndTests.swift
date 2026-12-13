import AppKit
import LarsalCore
import Testing

extension FolderSuites {
    /// Encrypted folders (FIL-05, E23-S4 round 4): the folder window keeps no state for the
    /// next launch (C2R3-A), a stopped Save Out whose readable copy stays says so with the
    /// copy's place, now or at the folder's next unlock (C2R3-B), and Close File and Lock
    /// Folder drop what a view drew (C2R3-C).
    @MainActor
    @Suite(.serialized)
    struct FolderEndTests {
        init() { ParityDemo.setUp() }

        /// Rust's end for a stopped Save Out whose file is not proven gone (larsal-ffi
        /// `fil05_t10_a_save_out_whose_copy_stays_says_uncertain`), given to a real Save
        /// Out's job: a real one cannot be made to fail there from here.
        static var uncertain: FolderEnd { .failed(id: "MSG-FOLDER-UNCERTAIN", text: FolderFlow.uncertain) }

        static func words(_ place: String) -> String {
            FolderFlow.uncertain + "\n" + "A readable copy may remain at " + place + "."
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

        @Test("FIL-05-T10 C2R3-B: a stopped Save Out whose copy stays says UNCERTAIN and, under it, the place")
        func saveOutUncertainSaysThePlace() async throws {
            #expect(
                FolderFlow.savedOutWords("MSG-FOLDER-CANCELLED", FolderFlow.cancelled, at: "/Users/demo/a.txt")
                    == FolderFlow.cancelled, "never the place line for a proven removal")
            let window = try ParityDemo.window("folders-t10u", unlocked: [])
            let top = try FolderDemo.place("t10u")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
            // Cancel, no room, a write error: the words and, under them, the place, now.
            let (job, place) = try saveOut(flow, top, "Copy one.txt")
            flow.finished(job, Self.uncertain)
            #expect(flow.screen == .list)
            #expect(flow.notice == Self.words(place))
            try await ended(job, place)
            try await FolderDemo.locked(flow)
        }

        @Test("FIL-05-T10 C2R3-B: after a lock, the same words at that folder's next unlock in this app run, once")
        func saveOutUncertainAfterALock() async throws {
            let window = try ParityDemo.window("folders-t10l", unlocked: [])
            let top = try FolderDemo.place("t10l")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, [try FolderDemo.files(in: top)[0]])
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
}
