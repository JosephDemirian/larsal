import AppKit
import Foundation
import LarsalCore
import Observation

/// E16-S9: sync with the user's own server in the app (SYN-03.4, SYN-03.13,
/// LD-355). At launch, before the first unlock, `start` connects the device
/// store (`syncStart`, SYN-03.2) and resolves each link's security-scoped
/// bookmark: a link whose bookmark macOS does not resolve never runs in this
/// launch (`syncRequireBookmarks`), and no stored path stands in for it. About
/// once a second, off the main thread, `syncTick` runs what is due, inside
/// balanced access to the links' files. Only states, ids and words cross; the
/// key-file part never leaves Rust.
@Observable
final class SyncModel {
    /// What one link's bookmark gave at launch (LD-355).
    struct Resolution: Equatable, Codable {
        /// The link's file, as the state names it.
        let file: String
        /// Where the bookmark resolved; `nil`: unavailable in this launch.
        let now: String?
        /// macOS asked for a fresh bookmark (the file moved, or the bookmark aged).
        let stale: Bool
    }

    /// A run's alert (C1-03): its message, its vault and its run's number.
    struct Alert: Equatable {
        let vault: UInt64
        let message: SyncMessage
        let run: UInt64
    }

    /// The messages a run shows once as an alert (SYN-03's table).
    static let alerts: Set<String> = [
        "MSG-SYNC-CERT-CHANGED", "MSG-SYNC-OTHER-VAULT", "MSG-SYNC-ROLLBACK", "MSG-SYNC-WENT-BACK",
        "MSG-SYNC-WEAKER", "MSG-SYNC-SIGNED-OUT", "MSG-SYNC-NO-WRITE", "MSG-SYNC-GONE", "MSG-SYNC-TOO-LARGE",
        "MSG-SYNC-OLD-KEY",
    ]

    /// C1-01 (SN-05): whether this core syncs, read once at start; without
    /// it the app shows no part of sync and runs no sync timer.
    static let available = coreHasSync()

    let session: Session
    let bookmarks: Bookmarks
    /// This model's answer to `available` (tests give their own).
    let hasSync: Bool
    /// Each linked open vault's state, by vault id (the status lines).
    var states: [UInt64: SyncState] = [:]
    /// C1-03: the runs' alerts not answered yet, in run order. The first shows
    /// over the main window; the next waits until it is answered.
    private(set) var queue: [Alert] = []
    /// The runs whose alert was queued, by number (one counter of the session
    /// that only moves up): a run's alert is queued once, whoever reads it.
    private var alerted: Set<UInt64> = []
    /// The alert shown now, and its vault.
    var alert: SyncMessage? { queue.first?.message }
    var alertVault: UInt64? { queue.first?.vault }
    /// C1-02 (SYN-03.8): the vault whose server copy waits for the password it
    /// opens with: MSG-SYNC-OTHER-KEY's sheet shows; `nil`: no sheet.
    private(set) var keySheet: UInt64?
    /// The runs whose sheet opened, by number: a run that asks (Rust's
    /// `askKey`: the first to need the password, or one the user asked for,
    /// never a 60-second tick's) opens it once, whoever reads it.
    private var keyRuns: Set<UInt64> = []
    /// SYN-03.9's answer while it runs (Merge anyway runs the KDF).
    private(set) var answering: Task<Void, Never>?
    private(set) var resolutions: [Resolution] = []
    /// C1-15: the open panel of Choose File..., given the vault's file; `nil`
    /// when the user cancels. Tests give their own (AGENTS.md rule 10).
    @ObservationIgnored var choosePanel: (String) -> URL? = { SyncModel.openPanel($0) }
    /// C1-15: Rust's words for a refused Choose File..., by vault.
    var refusals: [UInt64: String] = [:]
    /// The links' files as macOS resolved them, by the link's file.
    private(set) var scoped: [String: URL] = [:]
    private var ticking = false
    private var loop: Task<Void, Never>?

    init(session: Session, bookmarks: Bookmarks = .scoped, hasSync: Bool = SyncModel.available) {
        self.session = session
        self.bookmarks = bookmarks
        self.hasSync = hasSync
    }

    /// Once at launch, before the first unlock (E16-S9); nothing in a core
    /// without sync.
    func start() {
        guard hasSync else { return }
        session.syncStart()
        session.syncRequireBookmarks()
        resolve()
    }

    /// The tick about once a second (SYN-03.4: Rust decides what is due).
    func startTicking() {
        guard hasSync else { return }
        loop?.cancel()
        loop = Task { [weak self] in
            while !Task.isCancelled {
                await self?.tick()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    /// The launch probe's: no regular ticks in that launch.
    func stopTicking() {
        loop?.cancel()
        loop = nil
    }

    var isTicking: Bool { ticking }
    /// The regular tick is on (C1-01: never in a core without sync).
    var isLooping: Bool { loop != nil }

    /// LD-355: each link's bookmark, resolved by macOS. A stale one, or one
    /// that resolved at another path (the file moved), gets a fresh bookmark
    /// and the link follows the file; one that does not resolve is
    /// unavailable: its link does not run in this launch.
    func resolve() {
        resolutions = session.syncBookmarks().map { link in
            guard let found = try? bookmarks.resolve(link.bookmark), let now = Self.canonical(found.url) else {
                session.syncBookmarkUnavailable(file: link.file)
                return Resolution(file: link.file, now: nil, stale: false)
            }
            let fresh: Data? =
                found.stale || now != link.file
                ? ScopedAccess.with(found.url) { try? bookmarks.make(found.url) } : link.bookmark
            guard let fresh, (try? session.syncKeepBookmark(file: link.file, now: now, bookmark: fresh)) != nil
            else {
                session.syncBookmarkUnavailable(file: link.file)
                return Resolution(file: link.file, now: nil, stale: found.stale)
            }
            scoped[link.file] = nil
            scoped[now] = found.url
            return Resolution(file: link.file, now: now, stale: found.stale)
        }
    }

    /// One `syncTick` off the main thread, inside access to every resolved
    /// link file: each start has its stop (LD-355). While it runs, the states
    /// are read again, so a run shows Syncing.
    func tick() async {
        guard !ticking else { return }
        ticking = true
        defer { ticking = false }
        let opened = ScopedAccess.start(Array(scoped.values))
        defer { ScopedAccess.stop(opened) }
        let session = session
        let run = Task.detached { session.syncTick() }
        let watch = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(250))
                self?.refresh()
            }
        }
        let next = await run.value
        watch.cancel()
        publish(next)
    }

    /// The states as they are now, without a run (the 250 ms watch's read):
    /// a run's alert read here is queued here, once (C1-03).
    func refresh() {
        for vault in session.vaults() where !vault.locked {
            if let state = session.syncState(vault: vault.id) {
                states[vault.id] = state
                take(state)
            }
        }
    }

    /// The shown alert's answer, by its button (SYN-03's Buttons column):
    /// MSG-SYNC-SIGNED-OUT's Sign In runs its vault again, which signs in once
    /// (SYN-03.10, SYN-04.6); any other button closes it. The next alert in
    /// the queue shows then (C1-03).
    func answer(_ button: String) {
        guard let shown = queue.first else { return }
        queue.removeFirst()
        switch button {
        case "Sign In": syncNow(shown.vault)
        case "Merge anyway", "Skip": oldKey(shown.vault, mergeAnyway: button == "Merge anyway")
        default: break
        }
    }

    /// SYN-03.9: only the user answers MSG-SYNC-OLD-KEY, never a tick; off the
    /// main thread (Merge anyway runs the KDF). The next tick's run uploads.
    private func oldKey(_ vault: UInt64, mergeAnyway: Bool) {
        let session = session
        answering = Task {
            _ = try? await Task.detached { try session.syncOldKey(vault: vault, mergeAnyway: mergeAnyway) }.value
            refresh()
        }
    }

    /// The status line's Needs password opens the sheet again (SYN-03.8);
    /// Sync now does through its run.
    func openKey(_ vault: UInt64) { keySheet = vault }

    /// The sheet's Cancel: nothing is merged or uploaded; the status stays
    /// Needs password.
    func cancelKey() { keySheet = nil }

    /// The sheet's Open, as APP-06's unlock takes a password: the next run
    /// opens the server copy with it and this Mac's key-file part and
    /// hardware key, then wipes it (`syncOpenCopy`).
    func openCopy(_ vault: UInt64, password: String) {
        keySheet = nil
        guard (try? session.syncOpenCopy(vault: vault, password: password)) != nil else { return }
        refresh()
        Task { await tick() }
    }

    /// MSG-SYNC-OTHER-KEY's words for the sheet, as Rust filled them.
    func keyMessage(_ vault: UInt64) -> String {
        states[vault]?.messages.last { $0.id == "MSG-SYNC-OTHER-KEY" }?.text ?? ""
    }

    /// Sync now (SYN-03.4): due at once; the tick starts now.
    func syncNow(_ vault: UInt64) {
        try? session.syncNow(vault: vault)
        refresh()
        Task { await tick() }
    }

    /// Put on Server (SYN-03.1): uploads the unlocked vault, then keeps its
    /// file as a security-scoped bookmark (the link flow, LD-355).
    func put(_ vault: UInt64, file: String, server: String) async throws {
        let session = session
        let state = try await Task.detached { try session.syncPutVault(vault: vault, address: server) }.value
        states[vault] = state
        try keep(file: file)
    }

    /// LD-355: the file the user chose, as a security-scoped bookmark of its
    /// link, after a put (or a download into the file the save panel gave).
    func keep(file: String) throws {
        let url = URL(fileURLWithPath: file)
        let data = try bookmarks.make(url)
        let resolved = try bookmarks.resolve(data).url
        try session.syncKeepBookmark(file: file, now: file, bookmark: data)
        scoped[file] = resolved
    }

    /// Stop syncing (SYN-03.15): this Mac's link only.
    func stopSyncing(_ vault: UInt64, file: String) throws {
        try session.syncStop(vault: vault)
        scoped[file] = nil
        states[vault] = nil
    }

    private func publish(_ next: [SyncState]) {
        states = Dictionary(next.map { ($0.vault, $0) }, uniquingKeysWith: { $1 })
        for state in next { take(state) }
    }

    /// C1-03: a state's alert joins the queue once, by its run's number,
    /// whichever read sees it first (the tick's states, the watch or a
    /// refresh); the queue keeps run order. R1 (C2R2-F1, SYN-03.10): only a
    /// run whose box Rust says shows (`alert`: the user asked, or the failure
    /// is new), and at most one alert per vault: while one waits or shows, a
    /// newer one of that vault shows in its status line only.
    private func take(_ state: SyncState) {
        guard state.run > 0 else { return }
        // C1-02: the sheet once per asking run.
        if state.askKey, keyRuns.insert(state.run).inserted { keySheet = state.vault }
        guard state.alert, let message = state.messages.last(where: { Self.alerts.contains($0.id) }),
            alerted.insert(state.run).inserted, !queue.contains(where: { $0.vault == state.vault })
        else { return }
        queue.append(Alert(vault: state.vault, message: message, run: state.run))
        queue.sort { $0.run < $1.run }
    }

    /// The path as Rust keeps it (`realpath`, so /tmp reads /private/tmp).
    static func canonical(_ url: URL) -> String? {
        guard let real = realpath(url.path(percentEncoded: false), nil) else { return nil }
        defer { free(real) }
        return String(cString: real)
    }
}

/// C1-15 (LD-355): the way back from File unavailable.
extension SyncModel {
    /// Choose File... of the status line: the open panel at the vault's
    /// folder; the chosen file's bookmark goes to Rust, which keeps it only for
    /// this vault's own file at a place no other link names
    /// (`syncKeepBookmark`). A refusal's words show in the status line and
    /// the link stays; a kept bookmark runs the vault at once.
    func chooseFile(_ vault: UInt64) {
        guard let file = (try? VaultSettings(session: session, vault: vault).view())?.fullPath,
            let url = choosePanel(file)
        else { return }
        do {
            let data = try bookmarks.make(url)
            let found = try bookmarks.resolve(data)
            guard let now = Self.canonical(found.url) else { throw LarsalError.Refused(message: Self.noBookmark) }
            try session.syncKeepBookmark(file: file, now: now, bookmark: data)
            refusals[vault] = nil
            scoped[file] = nil
            scoped[now] = found.url
            syncNow(vault)
        } catch LarsalError.Refused(let message) {
            refusals[vault] = message
        } catch {
            refusals[vault] = Self.noBookmark
        }
    }

    /// Rust's words for a bookmark macOS does not give.
    static let noBookmark = "macOS gave no usable bookmark for this vault's file."

    /// The app's panel for Choose File... (never shown by tests, rule 10).
    static func openPanel(_ file: String) -> URL? {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: file).deletingLastPathComponent()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Choose"
        panel.message = "Choose this vault's file."
        return panel.runModal() == .OK ? panel.url : nil
    }
}

/// LD-355: the links' bookmarks through Foundation's bookmark calls.
struct Bookmarks {
    let make: (URL) throws -> Data
    let resolve: (Data) throws -> (url: URL, stale: Bool)

    /// The app's: app-scoped security bookmarks (the entitlement
    /// com.apple.security.files.bookmarks.app-scope).
    static let scoped = Bookmarks(security: true)
    /// Tests only: xctest holds no bookmark entitlement, so its bookmarks
    /// carry no security scope. A software seam; the native proof is the
    /// app's own launches (SyncProbe, SyncBookmarkLaunchTests).
    static let plain = Bookmarks(security: false)

    private init(security: Bool) {
        make = { url in
            try url.bookmarkData(
                options: security ? .withSecurityScope : [], includingResourceValuesForKeys: nil, relativeTo: nil)
        }
        resolve = { data in
            var stale = false
            let options: URL.BookmarkResolutionOptions =
                security ? [.withSecurityScope, .withoutUI, .withoutMounting] : [.withoutUI, .withoutMounting]
            let url = try URL(
                resolvingBookmarkData: data, options: options, relativeTo: nil, bookmarkDataIsStale: &stale)
            return (url, stale)
        }
    }
}

/// LD-355: access to the links' files, balanced: every start has its stop,
/// and a stop only for a start macOS granted (C1-06: Apple's contract for
/// startAccessingSecurityScopedResource).
enum ScopedAccess {
    /// Starts without their stop yet (tests and the launch probe read it).
    static var open = 0
    /// Starts macOS granted, in all.
    static var granted = 0
    /// macOS's start and stop. C1-06: a test gives a start that macOS
    /// refuses for one file, then puts these back.
    static var begin: (URL) -> Bool = { $0.startAccessingSecurityScopedResource() }
    static var end: (URL) -> Void = { $0.stopAccessingSecurityScopedResource() }

    /// The URLs whose start macOS granted: only those get their stop.
    static func start(_ urls: [URL]) -> [URL] {
        let started = urls.filter { begin($0) }
        open += started.count
        granted += started.count
        return started
    }

    static func stop(_ urls: [URL]) {
        for url in urls { end(url) }
        open -= urls.count
    }

    static func with<Value>(_ url: URL, _ body: () -> Value) -> Value {
        let started = start([url])
        defer { stop(started) }
        return body()
    }
}
