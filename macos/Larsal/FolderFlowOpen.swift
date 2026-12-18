import AppKit
import ImageIO
import LarsalCore

// Open (FIL-05.7, FIL-05.8): the opened file's view, its pages and bytes, and
// the named image and PDF route over bounded reads.

extension FolderFlow {
    /// Open: the file is checked whole first; then its view shows here.
    func open(_ row: FolderRow? = nil) {
        guard let folder, let row = row ?? selectedRow, row.kind == .file else { return }
        selected = row.item
        viewName = row.name
        destination = nil
        run(folder.open(item: row.item))
    }

    func show(_ opened: UInt64, in folder: FolderSession) {
        view = opened
        viewKind = folder.viewKind(view: opened)
        viewSize = folder.viewSize(view: opened) ?? 0
        bytes = viewKind == .binary
        pages = [0]
        zoom = 1
        switch viewKind {
        case .text:
            page = folder.viewText(view: opened, offset: 0)
        case .image:
            if let shown = FolderRender.image(folder, view: opened, size: viewSize) {
                picture = shown.image
                pixels = "\(shown.width) × \(shown.height) pixels"
            } else {
                bytes = true
            }
        case .pdf:
            pdf = FolderRender.pdf(folder, view: opened, size: viewSize)
            pdfPages = pdf?.numberOfPages ?? 0
            pdfPage = 1
            picture = pdf.flatMap { FolderRender.page($0, 1) }
            if picture == nil { bytes = true }
        default:
            break
        }
        go(0)
        screen = .view
    }

    /// The text page after this one, or before it.
    func turnText(forward: Bool) {
        guard let folder, let view else { return }
        if forward, let next = page?.next {
            pages.append(next)
        } else if !forward, pages.count > 1 {
            pages.removeLast()
        } else {
            return
        }
        page = folder.viewText(view: view, offset: pages.last ?? 0)
    }

    /// The PDF page after or before this one, drawn in a bounded viewport.
    func turnPdf(forward: Bool) {
        guard let pdf else { return }
        let next = pdfPage + (forward ? 1 : -1)
        guard next >= 1, next <= pdfPages else { return }
        pdfPage = next
        picture = FolderRender.page(pdf, next)
    }

    /// View Bytes… and back.
    func showBytes(_ shown: Bool) {
        bytes = shown || viewKind == .binary
        go(offset)
    }

    /// One byte page: 8 rows of 16 bytes, drawn as 16 lines of 8.
    static let bytePage: UInt64 = 128

    /// The byte page at `start`.
    func go(_ start: UInt64) {
        guard let folder, let view else { return }
        offset = viewSize == 0 ? 0 : min(start, viewSize - 1) / 16 * 16
        offsetText = String(offset)
        byteRows = bytes ? folder.viewBytes(view: view, offset: offset, rows: UInt32(Self.bytePage / 16)) : []
    }

    /// Go to Offset: a decimal offset as typed.
    func goTyped() {
        guard let start = UInt64(offsetText.trimmingCharacters(in: .whitespaces)) else {
            offsetText = String(offset)
            return
        }
        go(start)
    }

    /// Close File: every presentation of the view goes, in Rust and here.
    func closeView() {
        if let view { folder?.closeView(view: view) }
        dropView()
        screen = .list
        refresh()
    }

    func dropView() {
        view = nil
        viewKind = nil
        viewSize = 0
        bytes = false
        page = nil
        pages = [0]
        byteRows = []
        offset = 0
        offsetText = "0"
        picture = nil
        pixels = ""
        pdf = nil
        pdfPage = 1
        pdfPages = 0
        zoom = 1
    }

    /// FIL-05.3: the live length and rating of the password.
    var passwordHelp: String {
        guard length > 0 else { return "Use a long, unique password." }
        return weak ? "\(length) characters · Weak · choose a longer, unique password" : "\(length) characters"
    }

    /// FIL-05.3: the live match of the repeat.
    var repeatHelp: String? {
        guard hasRepeat else { return nil }
        return matches ? "Passwords match." : "The passwords do not match."
    }

    /// FIL-05.12's named phases.
    static func title(of step: FolderStep) -> String {
        switch step {
        case .unlocking: "Unlocking folder"
        case .creating: "Creating encrypted folder"
        case .preparing: "Preparing encrypted copy"
        case .checking: "Checking file"
        case .adding: "Adding encrypted file"
        case .savingCopy: "Saving readable copy"
        case .deleting: "Deleting"
        }
    }

    /// The bar's part, when the phase's size is known.
    var fraction: Double? {
        guard let progress, progress.total > 0 else { return nil }
        return min(1, Double(progress.done) / Double(progress.total))
    }

    var progressLine: String {
        guard let progress, progress.total > 0 else { return "Working · the time this takes is unknown" }
        let done = ByteCountFormatter.string(fromByteCount: Int64(clamping: progress.done), countStyle: .decimal)
        let total = ByteCountFormatter.string(fromByteCount: Int64(clamping: progress.total), countStyle: .decimal)
        let verb =
            switch progress.step {
            case .checking: " checked"
            case .savingCopy: " saved"
            case .adding: " added"
            default: ""
            }
        return "\(done) of \(total)\(verb)"
    }
}

/// A decoded picture and the image's own size in pixels.
struct FolderPicture {
    let image: CGImage
    let width: Int
    let height: Int
}

/// FIL-05.7's named image and PDF route: a direct data provider whose every
/// read is one bounded `view_range` call on the opened view. No whole-file
/// data, no file URL, no decoded-image cache; one bounded picture at a time.
enum FolderRender {
    /// The longest side of a drawn picture, in pixels.
    static let side: CGFloat = 1_024

    static func provider(_ folder: FolderSession, view: UInt64, size: UInt64) -> CGDataProvider? {
        var callbacks = CGDataProviderDirectCallbacks(
            version: 0, getBytePointer: nil, releaseBytePointer: nil, getBytesAtPosition: folderBytesAt,
            releaseInfo: folderBytesRelease)
        let info = Unmanaged.passRetained(FolderBytes(folder: folder, view: view)).toOpaque()
        // ponytail: a provider that fails to make keeps its info (no double release); a leak of one handle.
        return CGDataProvider(directInfo: info, size: off_t(size), callbacks: &callbacks)
    }

    /// An image's thumbnail at most `side` pixels long, and its size.
    static func image(_ folder: FolderSession, view: UInt64, size: UInt64) -> FolderPicture? {
        guard let provider = provider(folder, view: view, size: size) else { return nil }
        let quiet = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithDataProvider(provider, quiet) else { return nil }
        let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, quiet) as? [CFString: Any]
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true, kCGImageSourceThumbnailMaxPixelSize: side,
            kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceShouldCache: false,
            kCGImageSourceShouldCacheImmediately: false,
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else { return nil }
        let width = properties?[kCGImagePropertyPixelWidth] as? Int ?? image.width
        let height = properties?[kCGImagePropertyPixelHeight] as? Int ?? image.height
        return FolderPicture(image: image, width: width, height: height)
    }

    static func pdf(_ folder: FolderSession, view: UInt64, size: UInt64) -> CGPDFDocument? {
        provider(folder, view: view, size: size).flatMap { CGPDFDocument($0) }
    }

    /// Page `number` drawn into a bounded viewport.
    static func page(_ document: CGPDFDocument, _ number: Int) -> CGImage? {
        guard let page = document.page(at: number) else { return nil }
        let box = page.getBoxRect(.mediaBox)
        guard box.width > 0, box.height > 0 else { return nil }
        let scale = min(side / box.width, side / box.height, 2)
        let width = Int(box.width * scale)
        let height = Int(box.height * scale)
        guard width > 0, height > 0, let space = CGColorSpace(name: CGColorSpace.sRGB),
            let context = CGContext(
                data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        else { return nil }
        context.setFillColor(CGColor(gray: 1, alpha: 1))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        context.scaleBy(x: scale, y: scale)
        context.translateBy(x: -box.minX, y: -box.minY)
        context.drawPDFPage(page)
        return context.makeImage()
    }
}

/// One provider's view: each read asks Rust again, so a closed or locked
/// view gives nothing more (FIL-05.14).
nonisolated final class FolderBytes: @unchecked Sendable {
    let folder: FolderSession
    let view: UInt64

    init(folder: FolderSession, view: UInt64) {
        self.folder = folder
        self.view = view
    }
}

private nonisolated func folderBytesAt(
    _ info: UnsafeMutableRawPointer?, _ buffer: UnsafeMutableRawPointer, _ position: off_t, _ count: Int
) -> Int {
    guard let info, position >= 0, count > 0 else { return 0 }
    let source = Unmanaged<FolderBytes>.fromOpaque(info).takeUnretainedValue()
    let len = UInt32(min(count, 1 << 20))
    guard let bytes = source.folder.viewRange(view: source.view, offset: UInt64(position), len: len) else {
        return 0
    }
    return bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Int in
        guard let base = raw.baseAddress else { return 0 }
        buffer.copyMemory(from: base, byteCount: min(raw.count, count))
        return min(raw.count, count)
    }
}

private nonisolated func folderBytesRelease(_ info: UnsafeMutableRawPointer?) {
    guard let info else { return }
    Unmanaged<FolderBytes>.fromOpaque(info).release()
}

/// The flow's seams, the names it shows, and Open's and Unlock's questions.
extension FolderFlow {
    static var choose: (Panel) -> URL? = { FolderPanels.run($0) }
    static var chooseFiles: () -> [URL] = { FolderPanels.files() }
    /// While a job runs or a cancel waits, the window reads it at least this often (F-436).
    static var tick: Duration = .milliseconds(50)
    static var pause: @MainActor () async -> Void = { try? await Task.sleep(for: FolderFlow.tick) }
    /// Rust's progress of a running job, as the window reads it; tests hold a job's end
    /// back from the window until they let it see it (C1R5-04).
    static var progressCall: @MainActor (FolderJob) -> FolderProgress = { $0.progress() }
    /// Rust's lock: it waits for the chunk in hand, so it runs off the screen thread
    /// (FIL-05.12); tests see where it runs.
    static var lockCall: @Sendable (FolderSession) -> Void = { $0.lock() }
    /// F-436: what a cancelled write left goes once its answer shows, off the screen
    /// thread; a removal that cannot prove it ours shows MSG-FOLDER-UNCERTAIN, and
    /// partialadd says nothing of the incomplete copy before the result (C1R2-03). The
    /// cancel's own words come only with a proven result (C1R3-03), and only for the
    /// cleanup the window's cancel asked last: a result that lands after a newer job
    /// started never changes that job's words; unproven, it says MSG-FOLDER-UNCERTAIN
    /// under them (C1R4-02). Tests hold it to see the neutral answer first.
    static var cleanup: @MainActor (FolderFlow, FolderSession) -> Void = { flow, folder in
        let tidy = FolderFlow.tidyCall
        flow.cleanups += 1
        let mine = flow.cleanups
        flow.cleaning = Task { @MainActor in
            let whole = await Task.detached { tidy(folder) }.value
            let current = flow.cleanups == mine && flow.job == nil
            if current { flow.tidied = whole }
            if !whole {
                if current, flow.notice == nil || flow.notice == FolderFlow.stopping {
                    flow.notice = FolderFlow.uncertain
                } else if flow.notice != FolderFlow.uncertain {
                    flow.olderUncertain = true
                }
            } else if flow.cleanups == mine, flow.job == nil, flow.notice == FolderFlow.stopping {
                flow.notice = flow.cancelWords
            }
        }
    }
    /// Rust's removal of a cancelled write's copy; tests make it fail (C1R2-03).
    static var tidyCall: @Sendable (FolderSession) -> Bool = { $0.tidy() }
    /// FIL-05.6's preflight in Rust: it reads the folder once and runs off the screen
    /// thread (C1R2-04); tests see where it runs.
    static var addCheckCall: @Sendable (FolderSession, UInt64, [String]) throws -> [FolderAddItem] = {
        try $0.addCheck(parent: $1, sources: $2)
    }
    /// New Folder's and Rename's call into Rust, off the screen thread (C2-01); tests see
    /// where it runs and hold it.
    static var changeCall: @Sendable (@Sendable () -> FolderOutcome) -> FolderOutcome = { $0() }
    /// Rust's list, off the screen thread (C1R2-03); tests see where it runs and hold it.
    static var listCall: @Sendable (FolderSession, UInt64) throws -> [FolderRow] = { try $0.list(dir: $1) }
    /// Whether a Save Out left its copy under its staged name (C2R2-05); tests answer it.
    static var leftCall: @MainActor (FolderJob) -> Bool = { $0.leftStaged() }

    var folderName: String { path?.lastPathComponent ?? "" }
    var title: String { folderName + " · Encrypted Folder" }
    var crumbLine: String { ([folderName] + crumbs.dropFirst().map(\.name)).joined(separator: " / ") }
    var here: UInt64? { crumbs.last?.item }
    var selectedRow: FolderRow? { rows.first { $0.item == selected } }
    var countLine: String {
        guard rows.isEmpty else {
            return "\(rows.count) item\(rows.count == 1 ? "" : "s") · storage dates are not authenticated"
        }
        return listingHere ? "" : "0 items"
    }
    /// A list of the folder shown is on its way, running or waiting its turn (C1R3-03).
    var listingHere: Bool { here.map { dir in listing == dir || waiting.contains { $0.dir == dir } } ?? false }
    /// The empty folder's frame: no rows, and no list of the folder shown on its way.
    var showsEmpty: Bool { rows.isEmpty && !listingHere }

    /// Open…: the question first (e23-s1 `open`, FIL-05.7); Open File opens.
    func askOpen(_ row: FolderRow? = nil) {
        guard let row = row ?? selectedRow, row.kind == .file else { return }
        selected = row.item
        notice = nil
        screen = .openAsk
    }

    /// Unlock Folder in the locked frame.
    func again() {
        notice = nil
        screen = .unlock
    }
}

// MARK: Moving in the list (FIL-05.5, C1R2-03)

extension FolderFlow {
    /// A double click: into a folder, or Open's question for a file.
    func enter(_ row: FolderRow) {
        guard row.kind == .folder else { return askOpen(row) }
        show(crumbs + [Crumb(item: row.item, name: row.name)])
    }

    func up() {
        guard crumbs.count > 1 else { return }
        show(Array(crumbs.dropLast()))
    }

    /// Rust's list, off the screen thread as `change` runs its call: storage decides how
    /// long it takes, and a lock must get through meanwhile (FIL-05.14). One at a time; one
    /// asked meanwhile waits its turn. A lock or a closed window drops a late answer, and
    /// `use` drops one the window no longer wants.
    func list(_ dir: UInt64, _ use: @escaping @MainActor (FolderFlow, [FolderRow]) -> Void) {
        guard let folder else { return }
        guard listing == nil else { return waiting.append((dir, use)) }
        listing = dir
        let call = Self.listCall
        Task { @MainActor in
            let listed = await Task.detached { Result { try call(folder, dir) } }.value
            guard self.folder === folder else { return }
            self.listing = nil
            switch listed {
            case .success(let rows): use(self, rows)
            case .failure(let error): self.notice = Self.words(error)
            }
            guard !self.waiting.isEmpty else { return }
            let next = self.waiting.removeFirst()
            self.list(next.dir, next.use)
        }
    }
}
