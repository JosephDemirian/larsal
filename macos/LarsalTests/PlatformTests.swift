import Darwin
import Foundation
import Testing
import os

/// The Swift parts of card APP-09. These files are compiled into LarsalTests too
/// (target membership in the Xcode project).
struct PlatformTests {
    /// The 10 forms other than `app.larsal.desktop://open` and a file URL
    /// (URLSchemeTests calls the app delegate with them too, E7-S6b).
    static let otherForms = [
        "app.larsal.desktop://other", "app.larsal.desktop://open/", "app.larsal.desktop://open/vault",
        "app.larsal.desktop://open?file=/tmp/spec-app09/a.larsalvault", "app.larsal.desktop://open#top",
        "app.larsal.desktop://user@open", "app.larsal.desktop://open:1", "app.larsal.desktop:open",
        "larsal://open", "https://open/",
    ]

    @Test("APP-09.23, APP-09.25: file URLs become paths in order; other URLs are ignored")
    func fileURLsBecomePaths() {
        let urls = [
            URL(fileURLWithPath: "/tmp/spec-app09/a.larsalvault"),
            URL(string: "larsal://open?file=/tmp/spec-app09/b.larsalvault")!,
            URL(fileURLWithPath: "/tmp/spec-app09/with space.larsalvault"),
        ]
        #expect(FileOpen.paths(urls) == ["/tmp/spec-app09/a.larsalvault", "/tmp/spec-app09/with space.larsalvault"])
        #expect(FileOpen.paths([URL(string: "https://example.org/")!]).isEmpty)
    }

    @Test("LD-557, D-INT11-1 (a): only app.larsal.desktop://open brings Larsal to the front; other forms do nothing")
    func onlyTheOpenURLBringsLarsalToFront() {
        var fronts = 0
        URLOpen.handle([URL(string: "app.larsal.desktop://open")!]) { fronts += 1 }
        #expect(fronts == 1, "APP-09.25: app.larsal.desktop://open brings Larsal to the front")
        for text in Self.otherForms {
            URLOpen.handle([URL(string: text)!]) { fronts += 1 }
        }
        URLOpen.handle([URL(fileURLWithPath: "/tmp/spec-app09/a.larsalvault")]) { fronts += 1 }
        #expect(fronts == 1, "APP-09.25: another host, a path, a query or a fragment does nothing")
    }

    @Test("APP-09.26-a, AT-E06: a drop opens vault files only")
    func dropsOpenVaultFilesOnly() {
        let other = String([0x6B, 0x64, 0x62, 0x78].map { Character(Unicode.Scalar(UInt8($0))) }).uppercased()
        let urls = [
            URL(fileURLWithPath: "/tmp/spec-app09/b.larsalvault"),
            URL(fileURLWithPath: "/tmp/spec-app09/notes.txt"),
            URL(fileURLWithPath: "/tmp/spec-app09/c.\(other)"),
            URL(fileURLWithPath: "/tmp/spec-app09/no-extension"),
        ]
        #expect(FileOpen.droppedVaults(urls) == ["/tmp/spec-app09/b.larsalvault", "/tmp/spec-app09/c.\(other)"])
        #expect(FileOpen.droppedVaults([URL(fileURLWithPath: "/tmp/spec-app09/notes.txt")]).isEmpty)
    }

    /// APP-09.27 apart from the main actor (LD-249 (4)): the sources answer
    /// on the main queue, which the other suites keep busy under load. The
    /// wait, and the test's end, run off it, so the test ends itself well
    /// inside the time limit, whose overrun restarts the whole test process;
    /// the defaults come back only once every signal sent was seen, so one
    /// still on its way finds the signals ignored and cannot end the run.
    nonisolated struct Signals {
        @Test("APP-09.27-a, -b: SIGINT, SIGTERM and SIGQUIT quit; SIGHUP is ignored", .timeLimit(.minutes(1)))
        @concurrent func quitSignals() async throws {
            let seen = OSAllocatedUnfairLock(initialState: 0)
            await QuitSignals.install { seen.withLock { $0 += 1 } }
            let quitting = await QuitSignals.quitting
            kill(getpid(), SIGHUP)
            let deadline = ContinuousClock.now + .seconds(40)
            for (index, number) in quitting.enumerated() {
                kill(getpid(), number)
                while seen.withLock({ $0 }) <= index, ContinuousClock.now < deadline {
                    try await Task.sleep(for: .milliseconds(20))
                }
                #expect(seen.withLock { $0 } > index, "signal \(number)")
            }
            guard seen.withLock({ $0 }) == quitting.count else { return }
            for number in quitting + [SIGHUP] {
                signal(number, SIG_DFL)
            }
        }
    }
}
