import AppKit
import LarsalCore
import Observation

/// The entry Choose from Vault… uses: the main window's selected entry, by id.
struct FolderEntryChoice: Equatable {
    let vault: UInt64
    let entry: String
    /// "Personal ▸ Trips folder": the vault's name and the entry's title.
    let place: String
}

/// Encrypted folders (FIL-05, E23-S4): the window's state over larsal-ffi
/// `folders.rs`. It holds the chosen paths, opaque item and view numbers,
/// clean names, sizes and storage dates. What the user types goes to Rust
/// (`FolderTyped`) at each keystroke and Swift keeps no copy; a password a
/// vault keeps is read in Rust by the entry's id. No folder key, file key or
/// password is here. An opened file's presentation (a text page, byte rows,
/// one decoded picture) is here only while its view shows it; Close File,
/// Lock Folder and every lock drop it (FIL-05.7, FIL-05.14, FIL-06.15).
@MainActor
@Observable
final class FolderFlow {
    let session: Session
    /// The selected entry of the shown unlocked vault, read when Choose from Vault… is pressed.
    @ObservationIgnored var choice: () -> FolderEntryChoice? = { nil }
    var screen = Screen.unlock
    /// The folder's own location, as chosen.
    private(set) var path: URL?
    private(set) var folder: FolderSession?
    private(set) var crumbs: [Crumb] = []
    private(set) var rows: [FolderRow] = []
    var selected: UInt64?
    var notice: String?
    private(set) var job: FolderJob?
    var progress: FolderProgress?
    var end: FolderEnd?
    let typed = FolderTyped()
    private(set) var length = 0
    private(set) var weak = false
    private(set) var matches = false
    private(set) var hasPassword = false
    private(set) var hasRepeat = false
    private(set) var entry: FolderEntryChoice?
    /// The names of the add that runs or stopped, in order.
    var adding: [String] = []
    /// The chosen items of an add, and what its preflight found (FIL-05.6).
    var addURLs: [URL] = []
    var addItems: [FolderAddItem] = []
    /// True while the add's preflight runs off the screen thread (FIL-05.12, C1R2-04).
    var checkingAdd = false
    /// True while a New Folder or a Rename runs off the screen thread (C2-01).
    @ObservationIgnored var changing = false
    /// The folder whose list Rust reads off the screen thread, nil when none; lists asked
    /// meanwhile wait their turn, in order (C1R2-03). Observed: the window shows no empty
    /// folder's words while the list of the folder it shows is on its way (C1R3-03).
    var listing: UInt64?
    @ObservationIgnored var waiting: [(dir: UInt64, use: @MainActor (FolderFlow, [FolderRow]) -> Void)] = []
    /// Why an add stopped on an error, in FIL-06's words; nil for a cancel (C1R2-01).
    var stopWords: String?
    /// What a cancelled add left: nil until its cleanup has a result, then whether the
    /// cleanup proved it removed only this session's copy (C1R2-03).
    var tidied: Bool?
    /// The cleanups asked for, and the jobs started since: only the last cleanup asked,
    /// with no job started after it, answers the window (C1R4-02).
    @ObservationIgnored var cleanups = 0
    /// The last cleanup asked, for tests to wait on.
    @ObservationIgnored var cleaning: Task<Void, Never>?
    /// An earlier cleanup could not prove its removal while other words showed: the window
    /// says MSG-FOLDER-UNCERTAIN under them, never in their place, until the next job or a
    /// lock (C1R4-02).
    var olderUncertain = false
    /// Delete…'s review: the items at the top of the selected folder; nil when not read.
    var deleteItems: Int?
    /// True while Rust's lock of Lock Folder runs off the screen thread (FIL-05.12).
    private(set) var locking = false
    var destination: URL?
    var savedTo = ""
    /// The running Save Out: its job and the copy's place, for its end's words (C2R3-B).
    @ObservationIgnored var saveJob: (job: FolderJob, place: String)?
    /// The name typed in New Folder and Rename: a plain name, not a secret.
    var newName = ""
    var view: UInt64?
    var viewKind: FolderViewKind?
    var viewName = ""
    var viewSize: UInt64 = 0
    /// The byte view of any opened file (View Bytes…, FIL-05.7).
    var bytes = false
    var page: FolderTextPage?
    var pages: [UInt64] = [0]
    var byteRows: [FolderByteRow] = []
    var offset: UInt64 = 0
    var offsetText = "0"
    var picture: CGImage?
    var pixels = ""
    var pdfPage = 1
    var pdfPages = 0
    var zoom: CGFloat = 1
    @ObservationIgnored var pdf: CGPDFDocument?
    @ObservationIgnored var close: () -> Void = {}

    init(session: Session) {
        self.session = session
    }

    // MARK: Create and unlock (FIL-05.2 to FIL-05.4)

    /// A keystroke in a secure field: its whole text goes to Rust (S2-04).
    func type(_ slot: FolderSlot, _ text: String) {
        let filled = typed.set(slot: slot, text: text)
        switch slot {
        case .password: hasPassword = filled
        case .repeated: hasRepeat = filled
        }
        length = Int(typed.length(slot: .password))
        weak = typed.weak()
        matches = typed.matches()
    }

    /// Open Encrypted Folder…: the folder, chosen in a panel; then its password.
    func chooseFolder() -> Bool {
        guard let url = Self.choose(.folder) else { return false }
        path = url
        screen = .unlock
        return true
    }

    /// New Encrypted Folder…: a new name in a parent, chosen in a save panel;
    /// then the password. Never an existing folder (FIL-05.2).
    func chooseNew() -> Bool {
        guard let url = Self.choose(.create) else { return false }
        path = url
        screen = .own
        return true
    }

    /// Unlock Folder with the password typed.
    func unlock() {
        guard let path else { return }
        start(try? session.folderUnlock(path: path.path(percentEncoded: false), typed: typed))
    }

    /// Choose from Vault…: the main window's selected entry, by its id.
    func chooseEntry() {
        guard let pick = choice() else {
            notice = Self.selectEntry
            return
        }
        entry = pick
        notice = nil
        screen = .vault
    }

    /// Use Selected Password: Rust reads the entry; Swift never sees the value.
    func unlockWithEntry() {
        guard let path, let entry else { return }
        start(
            try? session.folderUnlockEntry(
                path: path.path(percentEncoded: false), vault: entry.vault, entry: entry.entry))
    }

    /// Create Encrypted Folder; a weak password asks first, Cancel the default.
    func create(acceptWeak: Bool = false) {
        guard let path else { return }
        let started = try? session.folderCreate(
            parent: path.deletingLastPathComponent().path(percentEncoded: false), name: path.lastPathComponent,
            typed: typed, acceptWeak: acceptWeak)
        if case .refused("MSG-FOLDER-WEAK", _) = started {
            screen = .weak
            return
        }
        if case .refused(_, let text) = started {
            notice = text
            return
        }
        start(started)
    }

    // MARK: The list (FIL-05.5)

    /// The rows of the folder shown: folders first, then by name, read off the screen
    /// thread (C1R2-03); an answer for a folder the window no longer shows is dropped.
    func refresh() {
        guard let here else { return }
        list(here) { flow, rows in
            guard flow.here == here else { return }
            flow.rows = rows.sorted {
                ($0.kind == .folder ? 0 : 1, $0.name) < ($1.kind == .folder ? 0 : 1, $1.name)
            }
            if !flow.rows.contains(where: { $0.item == flow.selected }) { flow.selected = nil }
        }
    }

    // MARK: Lock (FIL-05.14)

    /// Lock Folder and every lock: the work is revoked, names, pages and the
    /// picture go now; Rust closes every view and wipes the keys off the
    /// screen thread, while the window shows it locking (FIL-05.12, FIL-05.14).
    func lock() {
        job?.revoke()
        job = nil
        dropView()
        rows = []
        crumbs = []
        selected = nil
        entry = nil
        adding = []
        addURLs = []
        addItems = []
        checkingAdd = false
        changing = false
        listing = nil
        waiting = []
        stopWords = nil
        tidied = nil
        olderUncertain = false
        clearTyped()
        notice = nil
        screen = .locked
        guard let folder else { return }
        self.folder = nil
        lockOff(folder)
    }

    private func lockOff(_ folder: FolderSession) {
        locking = true
        let call = Self.lockCall
        Task { @MainActor in
            await Task.detached { call(folder) }.value
            self.locking = false
        }
    }

    /// Rust locked the folder already (Lock All, quit, sleep, or a lock of
    /// the vault that gave its password): the window follows.
    func sessionChanged() {
        if let folder, folder.locked() { lock() }
    }

    /// Cancel and Escape: a running job is revoked and ends in its own time; a running
    /// New Folder or Rename ends first; a question goes back; before an unlock, the window closes.
    func cancel() {
        if let job {
            job.revoke()
            // C1R3-03: answered at once, in neutral words, until the end and its
            // cleanup have a result.
            notice = Self.stopping
            return
        }
        guard idle() else { return }
        notice = nil
        switch screen {
        case .weak:
            clearTyped()
            screen = .own
        case .vault:
            screen = .unlock
        case .view:
            closeView()
        default:
            clearTyped()
            addURLs = []
            addItems = []
            checkingAdd = false
            if folder == nil { return close() }
            screen = .list
        }
    }

    private func clearTyped() {
        typed.clear()
        length = 0
        weak = false
        matches = false
        hasPassword = false
        hasRepeat = false
    }
}

// MARK: Jobs

extension FolderFlow {
    private func start(_ started: FolderStart?) {
        clearTyped()
        run(started)
    }

    func run(_ started: FolderStart?) {
        switch started {
        case .started(let job):
            self.job = job
            end = nil
            notice = nil
            stopWords = nil
            tidied = nil
            olderUncertain = false
            // C1R4-02: a cleanup asked before this job no longer answers the window.
            cleanups += 1
            progress = job.progress()
            screen = .progress
            Task { await follow(job) }
        case .refused(_, let text):
            notice = text
        case nil:
            notice = Self.failed
        }
    }

    /// Reads the job until it ends.
    func follow(_ job: FolderJob) async {
        while true {
            let now = Self.progressCall(job)
            if self.job === job { progress = now }
            if now.finished { return finished(job, now.end) }
            await Self.pause()
        }
    }

    /// A job's end, as `follow` reads it; tests give a real job its end (C2R3-B).
    func finished(_ job: FolderJob, _ last: FolderEnd?) {
        let place = savedOut(job)
        // A lock came first: what the job opened goes too; a Save Out's words wait.
        guard self.job === job else {
            if let opened = job.takeFolder() { lockOff(opened) }
            return hold(last, at: place)
        }
        self.job = nil
        end = last
        // The neutral line belongs to the running job (C1R3-03).
        if notice == Self.stopping { notice = nil }
        if let opened = job.takeFolder() {
            folder = opened
            if let top = try? opened.top() { crumbs = [Crumb(item: top, name: folderName)] }
        }
        if let folder, let opened = job.view() {
            return show(opened, in: folder)
        }
        switch last {
        case .done:
            notice = nil
            screen = progress?.step == .savingCopy ? .complete : .list
        case .failed(let id, let text):
            failedEnd(id, place.map { Self.savedOutWords(id, text, at: $0) } ?? text)
        case nil:
            screen = folder == nil ? .error : .list
        }
        heldWords()
        refresh()
    }
}

extension FolderFlow {
    /// The e23-s1 frames this window shows.
    enum Screen: Equatable {
        case own, weak, unlock, vault, list, newFolder, rename, delete, saveOut, complete, progress, partialAdd
        case error, locked, details, view, add, openAsk
    }

    /// The panels the flow asks for; tests answer them (AGENTS.md rule 10;
    /// W-08 carries the real panels to the owner's Mac QA).
    enum Panel: Equatable {
        case folder
        case create
        case destination(name: String)
    }

    /// One crumb of the path from the top: its item number and name.
    struct Crumb: Equatable {
        let item: UInt64
        let name: String
    }

    /// MSG-FOLDER's words the window shows itself.
    static let running = "A folder operation is already running."
    static let failed = "The files could not be read or saved. Check access and try again."
    static let selectEntry = "Select the entry that keeps this folder's password in an unlocked vault first."
    static let later = "Generate and Save in Vault comes later. Use your own password for now."
    /// MSG-FOLDER-INPUT, MSG-FOLDER-EXISTS and MSG-FOLDER-UNCERTAIN (FIL-06).
    static let input = "Choose local files or a folder. Links and special files cannot be added."
    static let exists = "An item already has this name. Keep both or choose a different name."
    static let uncertain =
        "Larsal could not confirm that this change was saved safely. Keep the source and review the recovery copies."
    /// MSG-FOLDER-CANCELLED (FIL-06), shown once the cancel's cleanup is proven.
    static let cancelled = "Cancelled. Nothing was changed."
    /// C1R3-03: the neutral line from Cancel until the cleanup has a result, as the
    /// system's own file copy says while it stops.
    static let stopping = "Stopping…"

    /// Enter and Up: the folder `path` ends in, nothing selected, no rows until its list comes.
    func show(_ path: [Crumb]) {
        crumbs = path
        selected = nil
        rows = []
        refresh()
    }
}
