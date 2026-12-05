#if DEBUG
    import AppKit
    import LarsalCore

    /// Debug builds only: LD-355's native proof, in Larsal's own process
    /// (xctest holds no bookmark entitlement, so it cannot make or resolve a
    /// security-scoped bookmark). In a hidden launch a test started, with
    /// `LARSAL_TEST_SYNC_PROBE=<file.json>`, Larsal writes what this launch's
    /// bookmark resolution gave, runs one tick inside the links' access,
    /// writes the access counts and quits. With `LARSAL_TEST_SYNC_PROBE_MAKE=1`
    /// it first keeps a security-scoped bookmark for every link (the step Put
    /// on Server takes after its upload), so a test links a vault in its own
    /// process and the app makes the bookmark. Demo data only; nothing is sent.
    enum SyncProbe {
        struct Report: Codable {
            let resolutions: [SyncModel.Resolution]
            /// Links that got a bookmark from this launch's make step.
            let made: Int
            /// Access starts macOS granted, and those without their stop.
            let granted: Int
            let open: Int
        }

        static func startIfAsked(_ sync: SyncModel) {
            let environment = ProcessInfo.processInfo.environment
            guard launchHidden(), environment["LARSAL_TEST_INSTANCE_DIR"] != nil,
                let out = environment["LARSAL_TEST_SYNC_PROBE"]
            else { return }
            // Only the probe's own tick runs, so its counts are that tick's.
            sync.stopTicking()
            var made = 0
            if environment["LARSAL_TEST_SYNC_PROBE_MAKE"] != nil {
                for link in sync.session.syncBookmarks() where (try? sync.keep(file: link.file)) != nil {
                    made += 1
                }
            }
            Task {
                while sync.isTicking { try? await Task.sleep(for: .milliseconds(20)) }
                await sync.tick()
                let report = Report(
                    resolutions: sync.resolutions, made: made, granted: ScopedAccess.granted, open: ScopedAccess.open)
                do {
                    try JSONEncoder().encode(report).write(to: URL(fileURLWithPath: out))
                    exit(0)
                } catch {
                    exit(1)
                }
            }
        }
    }
#endif
