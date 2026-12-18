import AppKit
import ImageIO
import LarsalCore
import SwiftUI
import Testing

/// Encrypted folders (FIL-05, E23-S4) over the real Rust engine, with demo
/// files only. No panel and no window is shown: `FolderFlow.choose` answers
/// and `AuxWindows.present` shows nothing (AGENTS.md rule 10).
@MainActor
enum FolderDemo {
    /// Long enough to rate Excellent; demo only.
    static let password = "demo folder password: seven quiet harbours at dusk"

    /// The app's folder stores of a memory-only session (larsal-ffi `folder_stores`).
    static var stores: URL {
        FileManager.default.temporaryDirectory.appending(path: "larsal-folder-stores-\(getpid())")
    }

    /// A fresh place under target/ for one test's folder and files.
    static func place(_ name: String) throws -> URL {
        let top = ParityDemo.root.appending(path: "target/option-a/folders-" + name)
        try? FileManager.default.removeItem(at: top)
        try FileManager.default.createDirectory(at: top, withIntermediateDirectories: true)
        return top
    }

    /// Answers every panel with `answer`; restores the real ones.
    static func panels(_ answer: @escaping (FolderFlow.Panel) -> URL?) -> () -> Void {
        let real = FolderFlow.choose
        FolderFlow.choose = answer
        return { FolderFlow.choose = real }
    }

    /// Waits until the flow's job ended (a key derivation under load included), and the
    /// list it asked for answered (C1R2-03).
    static func settled(_ flow: FolderFlow) async throws {
        for _ in 0..<12_000 where flow.job != nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(flow.job == nil)
        try await listed(flow)
    }

    /// Waits until the lists asked, off the screen thread, answered (C1R2-03).
    static func listed(_ flow: FolderFlow) async throws {
        for _ in 0..<12_000 where flow.listing != nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(flow.listing == nil)
    }

    /// A new folder "Trips" in `top`, made and unlocked by a new flow.
    static func created(_ session: Session, in top: URL, password: String = password) async throws -> FolderFlow {
        let flow = FolderFlow(session: session)
        let restore = panels { _ in top.appending(path: "Trips") }
        defer { restore() }
        #expect(flow.chooseNew())
        flow.type(.password, password)
        flow.type(.repeated, password)
        flow.create(acceptWeak: true)
        try await settled(flow)
        #expect(flow.screen == .list, "\(String(describing: flow.notice))")
        #expect(flow.folder != nil)
        return flow
    }

    /// Selects `name`, answers Open's question (e23-s1 `open`) and opens it.
    static func open(_ flow: FolderFlow, _ name: String) async throws {
        let row = try #require(flow.rows.first { $0.name == name })
        flow.selected = row.item
        flow.askOpen()
        #expect(flow.screen == .openAsk)
        flow.open()
        try await settled(flow)
        #expect(flow.screen == .view, "\(String(describing: flow.notice))")
    }

    /// An add of `urls`: its preflight first (e23-s1 `add`), then Add Encrypted
    /// Copies, or Keep Both.
    static func add(_ flow: FolderFlow, _ urls: [URL], keepBoth: Bool = false) async throws {
        flow.add(urls)
        try await checked(flow)
        #expect(flow.screen == .add, "\(String(describing: flow.notice))")
        flow.addNow(keepBoth: keepBoth)
        try await settled(flow)
    }

    /// Waits until the add's preflight, off the screen thread, answered (C1R2-04).
    static func checked(_ flow: FolderFlow) async throws {
        for _ in 0..<12_000 where flow.checkingAdd { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!flow.checkingAdd)
    }

    /// Waits until New Folder's or Rename's call, off the screen thread, answered (C2-01),
    /// and the list it asked for (C1R2-03).
    static func changed(_ flow: FolderFlow) async throws {
        for _ in 0..<12_000 where flow.changing || flow.listing != nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!flow.changing && flow.listing == nil)
    }

    /// Lock Folder, then waits until Rust's lock, off the screen thread, ended.
    static func locked(_ flow: FolderFlow) async throws {
        flow.lock()
        for _ in 0..<12_000 where flow.locking { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!flow.locking)
    }

    /// The staging folders at the top of a folder's storage.
    static func staging(_ folder: URL) -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path(percentEncoded: false))) ?? []
        return names.filter { $0.hasPrefix(".larsal-staging-") }
    }

    static let notes = "Summer travel notes\nTuesday: take the morning train.\nMeet at the station at 09:30.\n"
    static let archive: [UInt8] = [
        0x00, 0x01, 0x7F, 0x80, 0xFF, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x00, 0x10, 0x20, 0x30, 0x40,
    ]

    /// Demo files: text, a 640 × 480 JPEG, a three-page PDF and bytes.
    static func files(in top: URL) throws -> [URL] {
        let place = top.appending(path: "Documents")
        try FileManager.default.createDirectory(at: place, withIntermediateDirectories: true)
        let text = place.appending(path: "Travel notes.txt")
        try Data(notes.utf8).write(to: text)
        let photo = place.appending(path: "Mountain photo.jpg")
        try jpeg(width: 640, height: 480).write(to: photo)
        let map = place.appending(path: "Map.pdf")
        try pdf(pages: 3).write(to: map)
        let bin = place.appending(path: "Archive.bin")
        try Data(archive + (0..<300).map { UInt8($0 % 256) }).write(to: bin)
        return [text, photo, map, bin]
    }

    static func jpeg(width: Int, height: Int) throws -> Data {
        let space = try #require(CGColorSpace(name: CGColorSpace.sRGB))
        let context = try #require(
            CGContext(
                data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        context.setFillColor(CGColor(red: 0.35, green: 0.6, blue: 0.85, alpha: 1))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        context.setFillColor(CGColor(red: 0.2, green: 0.45, blue: 0.4, alpha: 1))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height / 3))
        let image = try #require(context.makeImage())
        let data = NSMutableData()
        let out = try #require(CGImageDestinationCreateWithData(data, "public.jpeg" as CFString, 1, nil))
        CGImageDestinationAddImage(out, image, nil)
        #expect(CGImageDestinationFinalize(out))
        return data as Data
    }

    static func pdf(pages: Int) throws -> Data {
        let data = NSMutableData()
        var box = CGRect(x: 0, y: 0, width: 420, height: 297)
        let consumer = try #require(CGDataConsumer(data: data as CFMutableData))
        let context = try #require(CGContext(consumer: consumer, mediaBox: &box, nil))
        for page in 0..<pages {
            context.beginPDFPage(nil)
            context.setFillColor(CGColor(red: 0.2, green: 0.5, blue: 0.4, alpha: 1))
            context.fill(CGRect(x: 40, y: 60 + page * 40, width: 300, height: 6))
            context.endPDFPage()
        }
        context.closePDF()
        return data as Data
    }

    /// Every file and folder under `top`, sorted.
    static func listing(_ top: URL) -> [String] {
        let all = FileManager.default.enumerator(atPath: top.path(percentEncoded: false))?.allObjects as? [String]
        return (all ?? []).sorted()
    }

    /// True when a file under one of `places` holds `marker`'s bytes.
    static func holds(_ places: [URL], _ marker: String) -> Bool {
        let needle = Data(marker.utf8)
        for place in places {
            for name in listing(place) {
                let url = place.appending(path: name)
                guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { continue }
                if data.range(of: needle) != nil { return true }
            }
        }
        return false
    }
}

/// Every folder suite in one serialized tree: the panels seam and the
/// window are process-wide, and each key derivation takes 256 MiB.
@MainActor
@Suite(.serialized)
enum FolderSuites {}

extension FolderSuites {
    @MainActor
    @Suite(.serialized)
    struct FolderFlowTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-05-T01: with no vault open both folder actions are in File and on; Open shows the unlock frame")
        func entryPoints() async throws {
            let window = MainWindowModel(session: Session())
            let file = await MenuBarTests.read("File", window)
            #expect(file.line("New Encrypted Folder…")?.enabled == true)
            #expect(file.line("Open Encrypted Folder…")?.enabled == true)
            let top = try FolderDemo.place("t01")
            let present = AuxWindows.present
            AuxWindows.present = { _ in }
            defer { AuxWindows.present = present }
            let restore = FolderDemo.panels { _ in top }
            defer { restore() }
            FolderWindow.open(window, create: false)
            let shown = try #require(FolderWindow.shown)
            #expect(shown.flow.screen == .unlock)
            #expect(shown.flow.title == "folders-t01 · Encrypted Folder")
            #expect(!shown.window.isVisible)
            // A second start answers in place; no second window.
            FolderWindow.open(window, create: true)
            #expect(FolderWindow.shown?.window === shown.window)
            #expect(shown.flow.notice == FolderFlow.running)
            shown.flow.cancel()
            #expect(FolderWindow.shown == nil)
        }

        @Test("FIL-05-T02 FIL-05-T03: create asks a match and consent to a weak password; never an existing folder")
        func create() async throws {
            let window = try ParityDemo.window("folders-t02", unlocked: [])
            let top = try FolderDemo.place("t02")
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            let flow = FolderFlow(session: window.session)
            #expect(flow.chooseNew())
            #expect(flow.screen == .own)
            flow.type(.password, "abc")
            flow.type(.repeated, "abd")
            #expect(flow.repeatHelp == "The passwords do not match.")
            flow.create()
            #expect(flow.notice == "The passwords do not match.")
            #expect(flow.screen == .own)
            flow.type(.repeated, "abc")
            #expect(flow.repeatHelp == "Passwords match.")
            #expect(flow.passwordHelp == "3 characters · Weak · choose a longer, unique password")
            flow.create()
            #expect(flow.screen == .weak)
            // Cancel is the default and forgets what was typed.
            flow.cancel()
            #expect(flow.screen == .own)
            #expect(!flow.hasPassword && !flow.hasRepeat)
            flow.type(.password, "abc")
            flow.type(.repeated, "abc")
            flow.create()
            #expect(flow.screen == .weak)
            flow.create(acceptWeak: true)
            try await FolderDemo.settled(flow)
            #expect(flow.screen == .list)
            #expect(flow.rows.isEmpty)
            #expect(FileManager.default.fileExists(atPath: top.appending(path: "Trips").path(percentEncoded: false)))
            flow.lock()
            // The same place again: never used, nothing opens.
            let again = FolderFlow(session: window.session)
            #expect(again.chooseNew())
            again.type(.password, FolderDemo.password)
            again.type(.repeated, FolderDemo.password)
            again.create()
            try await FolderDemo.settled(again)
            #expect(again.folder == nil)
            #expect(again.screen == .error)
        }

        @Test("FIL-05-T04: own password with every vault closed; Choose from Vault by entry; the vault's lock locks it")
        func unlockBothWays() async throws {
            let window = try ParityDemo.window("folders-t04")
            let main = try #require(window.main)
            let id = try #require(main.rows.first { $0.title == "Google" }?.id)
            main.select(id)
            // The test learns the demo value as Show would; the flow never does.
            let kept = try window.session.showField(vault: main.vault.id, entry: id, field: "Password")
            let top = try FolderDemo.place("t04")
            let made = try await FolderDemo.created(window.session, in: top, password: kept)
            made.lock()
            let restore = FolderDemo.panels { _ in top.appending(path: "Trips") }
            defer { restore() }
            let flow = FolderFlow(session: window.session)
            #expect(flow.chooseFolder())
            flow.type(.password, "not the password")
            flow.unlock()
            try await FolderDemo.settled(flow)
            #expect(flow.screen == .error)
            #expect(flow.folder == nil)
            flow.again()
            #expect(flow.screen == .unlock)
            flow.chooseEntry()
            #expect(flow.notice == FolderFlow.selectEntry, "no choice yet: nothing is guessed")
            flow.choice = { FolderEntryChoice(vault: main.vault.id, entry: id, place: "Personal ▸ Google") }
            flow.chooseEntry()
            #expect(flow.screen == .vault)
            flow.unlockWithEntry()
            try await FolderDemo.settled(flow)
            #expect(flow.screen == .list)
            #expect(flow.folder != nil)
            window.lock(main.vault.id)
            flow.sessionChanged()
            #expect(flow.screen == .locked)
            #expect(flow.folder == nil)
            #expect(flow.rows.isEmpty)
        }

        @Test("FIL-05-T05 FIL-05-T06: an empty folder takes a drop; rows show kind, size, storage date; no links")
        func rowsAndAdd() async throws {
            let window = try ParityDemo.window("folders-t05", unlocked: [])
            let top = try FolderDemo.place("t05")
            let flow = try await FolderDemo.created(window.session, in: top)
            #expect(flow.rows.isEmpty)
            #expect(flow.countLine == "0 items")
            let files = try FolderDemo.files(in: top)
            let before = try files.map { try Data(contentsOf: $0) }
            try await FolderDemo.add(flow, files)
            #expect(flow.rows.map(\.name) == ["Archive.bin", "Map.pdf", "Mountain photo.jpg", "Travel notes.txt"])
            #expect(flow.rows.allSatisfy { $0.kind == .file && $0.stored != nil })
            let sizes = flow.rows.compactMap(\.size)
            #expect(sizes == [316, UInt64(before[2].count), UInt64(before[1].count), UInt64(before[0].count)])
            #expect(flow.countLine == "4 items · storage dates are not authenticated")
            // A link is refused by name before any copy; nothing is added.
            let link = top.appending(path: "link.txt")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: files[0])
            flow.add([link])
            try await FolderDemo.checked(flow)
            #expect(flow.screen == .add)
            #expect(flow.addRefused.map(\.kind) == [.link])
            #expect(flow.refusedLine == "link.txt · link, not added")
            flow.cancel()
            #expect(flow.screen == .list)
            #expect(flow.rows.count == 4)
            #expect(try files.map { try Data(contentsOf: $0) } == before, "originals stay as they were")
            flow.lock()
        }

        @Test("FIL-05-T07: Open shows text pages, a real image, PDF pages and exact bytes, from bounded reads")
        func openEveryKind() async throws {
            let window = try ParityDemo.window("folders-t07", unlocked: [])
            let top = try FolderDemo.place("t07")
            let flow = try await FolderDemo.created(window.session, in: top)
            try await FolderDemo.add(flow, try FolderDemo.files(in: top))
            try await FolderDemo.open(flow, "Travel notes.txt")
            #expect(flow.viewKind == .text)
            #expect(flow.page?.text == FolderDemo.notes)
            flow.closeView()
            try await FolderDemo.open(flow, "Mountain photo.jpg")
            #expect(flow.viewKind == .image)
            #expect(flow.picture != nil)
            #expect(flow.pixels == "640 × 480 pixels")
            flow.showBytes(true)
            #expect(flow.byteRows.first?.hex.hasPrefix("ff d8 ff") == true)
            flow.closeView()
            try await FolderDemo.open(flow, "Map.pdf")
            #expect(flow.viewKind == .pdf)
            #expect(flow.pdfPages == 3)
            #expect(flow.picture != nil)
            flow.turnPdf(forward: true)
            #expect(flow.pdfPage == 2)
            #expect(flow.picture != nil)
            flow.closeView()
            try await FolderDemo.open(flow, "Archive.bin")
            #expect(flow.viewKind == .binary)
            #expect(flow.byteRows.first?.hex == "00 01 7f 80 ff 41 42 43 44 45 46 00 10 20 30 40")
            #expect(flow.byteRows.first?.text == ".....ABCDEF.. 0@")
            #expect(flow.byteRows.count == 8, "one page: 8 rows of 16 bytes")
            // As the e23-s1 frame draws them: 8 bytes a line, the text column whole.
            #expect(
                Array(FolderBytesView.lines(flow.byteRows).prefix(2)) == [
                    "00000000  00 01 7f 80 ff 41 42 43  .....ABC", "00000008  44 45 46 00 10 20 30 40  DEF.. 0@",
                ])
            flow.offsetText = "300"
            flow.goTyped()
            #expect(flow.byteRows.first?.offset == 288)
            #expect(flow.byteRows.count == 2)
            #expect(
                FolderBytesView.lines(flow.byteRows).last
                    == "00000138  28 29 2a 2b" + String(repeating: " ", count: 12) + "  ()*+")
            flow.closeView()
            #expect(flow.folder?.openViews() == 0)
            flow.lock()
        }
    }
}
