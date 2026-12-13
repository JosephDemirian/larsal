import AppKit
import Foundation
import LarsalCore
import SwiftUI
import Testing
import os

/// The window's cleanup (`FolderFlow.cleanup`).
private typealias Cleanup = @MainActor (FolderFlow, FolderSession) -> Void

/// What a two-cancel test holds: the cleanups the window asked for, the first removal's
/// gate, and whether the window may see the second add's end.
private final class Held: Sendable {
    let folders = OSAllocatedUnfairLock(initialState: [FolderSession]())
    let open = OSAllocatedUnfairLock(initialState: false)
    let gate = DispatchSemaphore(value: 0)

    func release() {
        open.withLock { $0 = true }
        gate.signal()
    }
}

extension FolderSuites {
    /// Encrypted folders (FIL-06 MSG-FOLDER-CANCELLED, E23-S4 rounds 5 and 6, C1R4-02,
    /// C1R5-04): a cleanup's result answers only the cancel that asked for it last, with no
    /// newer job started; an older result never changes a newer job's words. The first
    /// cleanup waits before Rust's removal while a second add runs and is cancelled. Its
    /// result lands at a state the test sets, never at a time: once the window has read
    /// the second add's end (`flow.job == nil`), or while the window still follows it
    /// (`flow.job != nil`); or after a newer add ran to its end.
    @MainActor
    @Suite(.serialized)
    struct FolderCleanupTests {
        init() { ParityDemo.setUp() }

        /// The first add and its cancel; its cleanup, the window's own (`real`), starts and
        /// waits before Rust's removal, whose result `firstProven` sets.
        private func firstCancel(
            _ tag: String, firstProven: Bool, _ held: Held, real: @escaping Cleanup
        ) async throws -> (FolderFlow, URL) {
            let window = try ParityDemo.window("folders-" + tag, unlocked: [])
            let top = try FolderDemo.place(tag)
            let flow = try await FolderDemo.created(window.session, in: top)
            let source = top.appending(path: "big.bin")
            try Data(count: 8 << 20).write(to: source)
            let tidy = FolderFlow.tidyCall
            FolderFlow.cleanup = { _, folder in held.folders.withLock { $0.append(folder) } }
            FolderFlow.tidyCall = { folder in
                held.gate.wait()
                return firstProven ? tidy(folder) : false
            }
            flow.add([source])
            try await FolderDemo.checked(flow)
            flow.addNow()
            flow.cancel()
            try await FolderDemo.settled(flow)
            let folder = try #require(held.folders.withLock { $0 }.first)
            real(flow, folder)
            FolderFlow.tidyCall = tidy
            return (flow, source)
        }

        /// Runs the two cancels up to the first cleanup's result. With `secondRead`, the
        /// window reads the second add's end first, so the result lands at `flow.job == nil`;
        /// without it, the result lands while the window still follows the second add, at
        /// `flow.job != nil`.
        private func twoCancels(
            _ tag: String, firstProven: Bool, secondRead: Bool, _ held: Held, real: @escaping Cleanup
        ) async throws -> FolderFlow {
            let (flow, source) = try await firstCancel(tag, firstProven: firstProven, held, real: real)
            let first = try #require(flow.cleaning)
            // The second add and its cancel, at once. Until the test sets `held.open`, the
            // window reads the second add as running (`FolderFlow.progressCall`), so it reads
            // that add's end only after `held.open` (`readSecondEnd`), whenever its loop runs.
            let progress = FolderFlow.progressCall
            FolderFlow.progressCall = { job in
                var now = progress(job)
                if !held.open.withLock({ $0 }) {
                    now.finished = false
                    now.end = nil
                }
                return now
            }
            flow.add([source])
            try await FolderDemo.checked(flow)
            flow.addNow()
            #expect(flow.job != nil, "the second add runs")
            flow.cancel()
            #expect(flow.notice == FolderFlow.stopping, "the second cancel is answered in neutral words")
            if secondRead { try await readSecondEnd(flow, held) }
            held.gate.signal()
            await first.value
            #expect((flow.job == nil) == secondRead, "the first result lands at the state the test set")
            return flow
        }

        /// The window reads the second add's end: the job is gone and its cancel waits, in
        /// neutral words, for its own cleanup, asked but not yet run.
        private func readSecondEnd(_ flow: FolderFlow, _ held: Held) async throws {
            held.open.withLock { $0 = true }
            try await FolderDemo.settled(flow)
            #expect(flow.job == nil, "the window read the second add's end")
            #expect(flow.notice == FolderFlow.stopping, "the second cancel waits for its own cleanup")
            #expect(held.folders.withLock { $0 }.count == 2, "the second end asked for its cleanup")
        }

        /// The second cancel's own cleanup, run for real, and its result.
        private func secondCleanup(_ flow: FolderFlow, _ held: Held, real: @escaping Cleanup) async throws {
            let folder = try #require(held.folders.withLock { $0 }.last)
            real(flow, folder)
            await flow.cleaning?.value
        }

        @Test("FIL-06-T07 C1R5-04: a first proven cleanup landing after the second cancel's end never answers it")
        func olderCleanupNeverAnswersANewerCancel() async throws {
            let (real, tidy, progress) = (FolderFlow.cleanup, FolderFlow.tidyCall, FolderFlow.progressCall)
            let held = Held()
            defer {
                (FolderFlow.cleanup, FolderFlow.tidyCall, FolderFlow.progressCall) = (real, tidy, progress)
                held.release()
            }
            let flow = try await twoCancels("t07o", firstProven: true, secondRead: true, held, real: real)
            #expect(flow.notice == FolderFlow.stopping, "the second cancel's neutral line stays")
            #expect(flow.notice != FolderFlow.cancelled, "never MSG-FOLDER-CANCELLED for a cancel with no result")
            #expect(flow.tidied == nil && !flow.olderUncertain, "the first result is not the second's")
            try await secondCleanup(flow, held, real: real)
            #expect(flow.notice == FolderFlow.cancelled, "the second cancel's words, once its own cleanup is proven")
            try await FolderDemo.locked(flow)
        }

        @Test("FIL-06-T07 C1R5-04: a first proven cleanup landing while the second add runs keeps its words")
        func olderCleanupWhileANewerCancelRuns() async throws {
            let (real, tidy, progress) = (FolderFlow.cleanup, FolderFlow.tidyCall, FolderFlow.progressCall)
            let held = Held()
            defer {
                (FolderFlow.cleanup, FolderFlow.tidyCall, FolderFlow.progressCall) = (real, tidy, progress)
                held.release()
            }
            let flow = try await twoCancels("t07r", firstProven: true, secondRead: false, held, real: real)
            #expect(flow.notice == FolderFlow.stopping, "the second add's words still show")
            #expect(flow.tidied == nil && !flow.olderUncertain, "the first result is not the second's")
            try await readSecondEnd(flow, held)
            try await secondCleanup(flow, held, real: real)
            #expect(flow.notice == FolderFlow.cancelled, "the second cancel's words, once its own cleanup is proven")
            try await FolderDemo.locked(flow)
        }

        @Test("FIL-06-T07 C1R4-02: an earlier cleanup that cannot prove its removal says UNCERTAIN under newer words")
        func olderUncertainKeepsTheNewerWords() async throws {
            let (real, tidy, progress) = (FolderFlow.cleanup, FolderFlow.tidyCall, FolderFlow.progressCall)
            let held = Held()
            defer {
                (FolderFlow.cleanup, FolderFlow.tidyCall, FolderFlow.progressCall) = (real, tidy, progress)
                held.release()
            }
            let flow = try await twoCancels("t07u", firstProven: false, secondRead: false, held, real: real)
            #expect(flow.notice == FolderFlow.stopping, "the second cancel's neutral line is not dropped")
            #expect(flow.olderUncertain, "MSG-FOLDER-UNCERTAIN under it")
            #expect(flow.tidied == nil, "the first result is not the second's")
            try await readSecondEnd(flow, held)
            try await secondCleanup(flow, held, real: real)
            #expect(flow.notice == FolderFlow.cancelled, "the second cancel's own words")
            #expect(flow.olderUncertain, "the earlier removal stays said under them")
            #expect(flow.partialWarnings == [FolderFlow.uncertain], "and in the partial frame")
            try await FolderDemo.locked(flow)
            #expect(!flow.olderUncertain, "a lock clears it with the rest")
        }

        @Test("FIL-06-T07 C1R4-02: an earlier cleanup that lands after a newer add ended changes none of its state")
        func olderCleanupAfterANewerAdd() async throws {
            let (real, tidy) = (FolderFlow.cleanup, FolderFlow.tidyCall)
            let held = Held()
            defer {
                (FolderFlow.cleanup, FolderFlow.tidyCall) = (real, tidy)
                held.release()
            }
            let (flow, source) = try await firstCancel("t07n", firstProven: false, held, real: real)
            let first = try #require(flow.cleaning)
            // A newer add runs to its end while the first cleanup waits.
            let note = source.deletingLastPathComponent().appending(path: "note.txt")
            try Data("demo".utf8).write(to: note)
            flow.add([note])
            try await FolderDemo.checked(flow)
            flow.addNow()
            try await FolderDemo.settled(flow)
            let words = flow.notice
            #expect(flow.screen == .list && flow.tidied == nil, "the newer add ended")
            held.gate.signal()
            await first.value
            #expect(flow.notice == words, "the newer add's own words stay")
            #expect(flow.tidied == nil, "the earlier result is not the newer add's")
            #expect(flow.olderUncertain, "MSG-FOLDER-UNCERTAIN under the newer add's words")
            try await FolderDemo.locked(flow)
        }

        /// What `FolderNotice` shows for the flow now: its labels and values, from a new host
        /// in a never-ordered offscreen window.
        private func shown(_ flow: FolderFlow) -> [String] {
            let host = NSHostingView(rootView: FolderNotice(flow: flow))
            _ = QrDemo.placed(host)
            host.layoutSubtreeIfNeeded()
            return QrDemo.texts(host)
        }

        /// The banner for an earlier cleanup's unproven removal (`olderUncertain`) shows under
        /// the words that show now, whatever they are, and never twice: with the words
        /// MSG-FOLDER-UNCERTAIN themselves it adds nothing. Counted against one banner's own
        /// count, so the test holds however the accessibility tree repeats a text.
        @Test("FIL-06-T07 C1R5 limit 2: an earlier unproven removal shows its banner under the words, once")
        func olderUncertainShowsItsBanner() throws {
            let window = try ParityDemo.window("folders-t07b", unlocked: [])
            let flow = FolderFlow(session: window.session)
            let says = { (words: String) in self.shown(flow).filter { $0.contains(words) }.count }
            flow.notice = FolderFlow.uncertain
            let one = says(FolderFlow.uncertain)
            #expect(one > 0, "MSG-FOLDER-UNCERTAIN as the words")
            flow.olderUncertain = true
            #expect(says(FolderFlow.uncertain) == one, "said once when the words are MSG-FOLDER-UNCERTAIN")
            flow.notice = FolderFlow.stopping
            #expect(says(FolderFlow.stopping) > 0, "the words that show now")
            #expect(says(FolderFlow.uncertain) == one, "MSG-FOLDER-UNCERTAIN under them, once")
            flow.notice = nil
            #expect(says(FolderFlow.uncertain) == one, "under no words, still said, once")
            flow.olderUncertain = false
            flow.notice = FolderFlow.stopping
            #expect(says(FolderFlow.uncertain) == 0, "nothing earlier left: no banner")
        }
    }
}
