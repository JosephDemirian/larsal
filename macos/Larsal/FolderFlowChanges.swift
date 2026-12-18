import AppKit
import LarsalCore

// Changes (FIL-05.6, FIL-05.10, FIL-05.11): add, new folder, rename, delete
// and Save Out, each one call into Rust that answers in fixed words.

extension FolderFlow {
    /// Add Files…, Choose Files… or a drop on the window: each item's name,
    /// type and collision, with the count and size, show before any copy
    /// starts (FIL-05.6, e23-s1 `add`). The preflight runs off the screen
    /// thread while the frame says it is checking (C1R2-04); a lock or a
    /// Cancel meanwhile drops its answer.
    func add(_ urls: [URL]) {
        guard let folder, let here, !urls.isEmpty, idle() else { return }
        // FIL-05.6 (C1R2-10): local files only; any other address fails visibly.
        guard let files = Self.fileURLs(urls) else {
            notice = Self.input
            return
        }
        addURLs = files
        addItems = []
        notice = nil
        checkingAdd = true
        screen = .add
        let sources = files.map { $0.path(percentEncoded: false) }
        let check = Self.addCheckCall
        Task { @MainActor in
            let checked = await Task.detached { Result { try check(folder, here, sources) } }.value
            guard self.checkingAdd, self.addURLs == files, self.folder === folder else { return }
            self.checkingAdd = false
            switch checked {
            case .success(let items):
                self.addItems = items
            case .failure(let error):
                self.addURLs = []
                self.notice = Self.words(error)
                self.screen = .list
            }
        }
    }

    /// The URLs of a drop or a panel when every one is a local file's; nil
    /// when any is not, such as a web address (FIL-05.6, C1R2-10).
    static func fileURLs(_ urls: [URL]) -> [URL]? {
        urls.allSatisfy(\.isFileURL) ? urls : nil
    }

    /// A drop on the window or the add frame: false, with MSG-FOLDER-INPUT, when it
    /// holds anything but local files.
    func drop(_ urls: [URL]) -> Bool {
        add(urls)
        return Self.fileURLs(urls) != nil
    }

    /// Done in partialadd: back to the list. MSG-FOLDER-UNCERTAIN stays
    /// there, whether it showed here or comes after (C1R2-03).
    func donePartial() {
        notice = tidied == false ? Self.uncertain : nil
        stopWords = nil
        screen = .list
        refresh()
    }

    /// partialadd's note: the originals, and the incomplete copy only once its
    /// cleanup is proven (C1R2-03).
    var partialNote: String {
        let originals = "Originals stay where they are. "
        let place = "remain in " + crumbLine + "."
        guard stopWords == nil && tidied == true else { return originals + "Completed items " + place }
        return originals + "The active incomplete encrypted item was removed; completed items " + place
    }

    /// partialadd's warnings: why the add stopped, and MSG-FOLDER-UNCERTAIN in
    /// place of the cancelled words when the cleanup was not proven.
    var partialWarnings: [String] {
        var lines = stopWords.map { [$0] } ?? []
        if (tidied == false || olderUncertain) && !lines.contains(Self.uncertain) { lines.append(Self.uncertain) }
        return lines
    }

    /// Add Encrypted Copies, or Keep Both for a taken name: Rust takes regular
    /// local files only, one at a time, originals unchanged; Keep Both gives
    /// the first free "name 2.ext" (FIL-05.6).
    func addNow(keepBoth: Bool = false) {
        guard let folder, let here, !addURLs.isEmpty, !checkingAdd else { return }
        let sources = addURLs.map { $0.path(percentEncoded: false) }
        adding = addURLs.map(\.lastPathComponent)
        addURLs = []
        addItems = []
        run(folder.add(parent: here, sources: sources, keepBoth: keepBoth))
    }

    /// What the add refuses: links, folders, special files, gone, unsafe names.
    var addRefused: [FolderAddItem] { addItems.filter { $0.kind != .file } }
    var addTaken: Bool { addItems.contains { $0.taken } }

    /// "3 files · 14.2 MB · originals stay where they are."
    var addLine: String {
        let files = addItems.filter { $0.kind == .file }
        let size = files.reduce(UInt64(0)) { $0 > UInt64.max - $1.size ? UInt64.max : $0 + $1.size }
        return "\(files.count) file\(files.count == 1 ? "" : "s") · \(FolderTable.size(size)) · "
            + "originals stay where they are."
    }

    /// "link.txt · link, not added": each refused item and why.
    var refusedLine: String {
        addRefused.map { item in
            let why =
                switch item.kind {
                case .folder: "folder, not added"
                case .link: "link, not added"
                case .special: "special file, not added"
                case .missing: "not found"
                case .badName: "name not safe here"
                case .file: ""
                }
            return item.name + " · " + why
        }
        .joined(separator: " · ")
    }

    func chooseFilesToAdd() {
        add(Self.chooseFiles())
    }

    func askNewFolder() {
        newName = ""
        notice = nil
        screen = .newFolder
    }

    func makeFolder() {
        guard let here else { return }
        let name = newName
        change { $0.makeFolder(parent: here, name: name) }
    }

    func askRename() {
        guard let row = selectedRow else { return }
        newName = row.name
        notice = nil
        screen = .rename
    }

    func rename() {
        guard let here, let selected else { return }
        let name = newName
        change { $0.rename(item: selected, parent: here, name: name) }
    }

    /// New Folder's and Rename's call, off the screen thread (C2-01): storage decides how
    /// long one takes, and a lock must get through meanwhile (FIL-05.14). The question stays
    /// until the answer; a lock or a closed window drops a late one.
    private func change(_ call: @escaping @Sendable (FolderSession) -> FolderOutcome) {
        guard let folder, idle() else { return }
        changing = true
        let run = Self.changeCall
        Task { @MainActor in
            let outcome = await Task.detached { run { call(folder) } }.value
            guard self.folder === folder else { return }
            self.changing = false
            self.answer(outcome)
        }
    }

    /// False, in MSG-FOLDER-BUSY's words, while such a call runs: one change at a time.
    func idle() -> Bool {
        if changing { notice = Self.running }
        return !changing
    }

    /// Delete…: the review names the item and its scope; an unsupported item
    /// is never deleted from here (FIL-05.11).
    func askDelete() {
        guard folder != nil, let row = selectedRow, row.kind != .other else { return }
        deleteItems = nil
        guard row.kind == .folder else {
            notice = nil
            screen = .delete
            return
        }
        // No review without its count, read off the screen thread (C1R2-03): a folder that
        // cannot be read is not deleted from here, and a count that comes after the window
        // moved on shows nothing.
        list(row.item) { flow, items in
            guard flow.selected == row.item, flow.screen == .list else { return }
            flow.deleteItems = items.count
            flow.notice = nil
            flow.screen = .delete
        }
    }

    /// Delete: an empty folder alone, or a folder with all it holds, after
    /// the review (FIL-05.11).
    func delete() {
        guard let folder, let row = selectedRow, row.kind != .other, idle() else { return }
        run(folder.delete(item: row.item, tree: row.kind == .folder && deleteItems != 0))
    }

    /// The review's sentence: the item, its kind and scope, and where.
    var deleteLine: String {
        selectedRow.flatMap { Self.deleteLine($0, items: deleteItems, in: crumbLine) } ?? ""
    }

    /// "Remove 1 file, “Travel notes.txt”, from Trips / Summer.": a file, an
    /// empty folder, or a folder with its count; nil for an unsupported item
    /// and for a folder whose items were not counted.
    static func deleteLine(_ row: FolderRow, items: Int?, in place: String) -> String? {
        let name = "“" + row.name + "”, "
        let from = "from " + place + "."
        switch (row.kind, items) {
        case (.file, _): return "Remove 1 file, " + name + from
        case (.folder, 0): return "Remove 1 empty folder, " + name + from
        case (.folder, let count?):
            let top = count == 1 ? "1 item" : "\(count) items"
            return "Remove 1 folder, " + name + "with everything in it (" + top + " at its top level), " + from
        case (.other, _), (.folder, nil): return nil
        }
    }

    func askSaveOut() {
        guard selectedRow?.kind == .file else { return }
        destination = nil
        notice = nil
        screen = .saveOut
    }

    /// Choose Destination…: a new file name and place (FIL-05.10).
    func chooseDestination() {
        guard let row = selectedRow else { return }
        destination = Self.choose(.destination(name: row.name))
    }

    /// "Documents / Travel notes.txt": the folder the copy went to and its name (e23-s1 `complete`).
    var savedPlace: String {
        let url = URL(fileURLWithPath: savedTo)
        return url.deletingLastPathComponent().lastPathComponent + " / " + url.lastPathComponent
    }

    /// Save Readable Copy: never over an existing file.
    func saveOut() {
        guard let folder, let row = selectedRow, let destination else { return }
        savedTo = destination.path(percentEncoded: false)
        run(
            folder.saveOut(
                item: row.item, folder: destination.deletingLastPathComponent().path(percentEncoded: false),
                name: destination.lastPathComponent))
        saveJob = job.map { (job: $0, place: savedTo) }
    }

    func answer(_ outcome: FolderOutcome) {
        switch outcome {
        case .done:
            notice = nil
            screen = .list
            refresh()
        case .failed(_, let text):
            notice = text
        }
    }

    static func words(_ error: Error) -> String {
        if case FolderFailure.Failed(_, let text) = error { return text }
        return failed
    }
}

// MARK: Ends (C1R2-01, C1R3-03, C2R3-B)

extension FolderFlow {
    /// A job that failed: before an unlock, the error frame, or the question again after
    /// a cancel; after it, the words, and what an add left (C1R2-01, F-436).
    func failedEnd(_ id: String, _ text: String) {
        notice = text
        let cancelled = id == "MSG-FOLDER-CANCELLED" || id == "MSG-FOLDER-DELETE-CANCELLED"
        guard let folder else {
            // Before an unlock nothing of the folder was kept: the end is the result.
            screen = cancelled ? .unlock : .error
            return
        }
        let step = progress?.step
        let added = (progress?.completed ?? 0) > 0 && (step == .adding || step == .preparing)
        // C1R2-01: an add that stops on any error lists what was added, what was
        // not, and why; a cancel with nothing added says so in the list.
        let stopped = step == .adding && !adding.isEmpty && (added || !cancelled)
        screen = stopped ? .partialAdd : .list
        // C1R3-03: a cancel's words wait for its cleanup's result (`cleanup`); until
        // then the neutral line shows. partialadd says what was kept instead.
        if cancelled { notice = stopped ? nil : Self.stopping }
        if stopped && !cancelled {
            // An error's own cleanup ran before its answer; MSG-FOLDER-UNCERTAIN
            // says it could not be proven (C1R2-03).
            stopWords = text
            tidied = id != "MSG-FOLDER-UNCERTAIN"
        }
        // F-436: the answer shows first; what the cancelled write left goes after.
        if cancelled { Self.cleanup(self, folder) }
    }

    /// The words the cancelled job ended with, for its cleanup's result: a delete's say that
    /// some items already went (C2-09).
    var cancelWords: String {
        if case .failed(_, let text) = end { text } else { Self.cancelled }
    }

    /// C2R3-B: the copy's place when `job` is the running Save Out's; that Save Out
    /// ends here. Empty when Rust did not find the copy under its staged name at the end:
    /// the words then name no place (C2R2-05).
    func savedOut(_ job: FolderJob) -> String? {
        guard let saveJob, saveJob.job === job else { return nil }
        self.saveJob = nil
        return Self.leftCall(job) ? saveJob.place : ""
    }

    /// C2R3-B: a Save Out a lock stopped whose readable copy was not proven gone keeps
    /// its words, with the copy's place, for this folder's next unlock in this app
    /// run, or shows them now if it is unlocked again already. Memory only: quit loses
    /// them.
    func hold(_ last: FolderEnd?, at place: String?) {
        guard let place, case .failed(let id, let text) = last, id == "MSG-FOLDER-UNCERTAIN",
            let key = path?.path(percentEncoded: false)
        else { return }
        let words = Self.savedOutWords(id, text, at: place)
        if folder != nil { notice = words } else { Self.copiesLeft[key] = words }
    }

    /// C2R3-B: what a lock held for this folder shows once it is unlocked again.
    func heldWords() {
        guard folder != nil, let key = path?.path(percentEncoded: false) else { return }
        if let words = Self.copiesLeft.removeValue(forKey: key) { notice = words }
    }

    /// C2R3-B: a Save Out's end in words. MSG-FOLDER-UNCERTAIN names, as plain text under the
    /// words, where a readable copy may be: the chosen folder and Rust's staged name (C2-08),
    /// only when Rust found it there (C2R2-05).
    static func savedOutWords(_ id: String, _ text: String, at place: String) -> String {
        guard id == "MSG-FOLDER-UNCERTAIN", !place.isEmpty else { return text }
        let folder = URL(fileURLWithPath: place).deletingLastPathComponent().path(percentEncoded: false)
        return text + "\n" + "A readable copy may remain in " + folder
            + ", in a hidden file whose name starts with .larsal-incomplete-."
    }

    /// C2R3-B: the words of a Save Out a lock stopped, by the folder's path.
    static var copiesLeft: [String: String] = [:]
}
