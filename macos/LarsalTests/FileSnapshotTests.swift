import AppKit
import LarsalCore
import SwiftUI
import Testing

/// The e22-s1 frames FIL-02-T16 renders.
enum FileFrame: String, CaseIterable, CustomTestStringConvertible {
    case entry = "e22-s1-entry"
    case encrypt = "e22-s1-encrypt"
    case manual = "e22-s1-manual"
    case recipients = "e22-s1-recipients"
    case recipientsQuantum = "e22-s1-recipients-quantum"
    case recipientsMixed = "e22-s1-recipients-mixed"
    case key = "e22-s1-key"
    case decrypt = "e22-s1-decrypt"
    case progress = "e22-s1-progress"
    case complete = "e22-s1-complete"
    case error = "e22-s1-error"
    case collision = "e22-s1-collision"
    case cleanup = "e22-s1-cleanup"
    case locked = "e22-s1-locked"
    case weakFile = "e22-s1-weak"
    case unprotected = "e22-s1-unprotected"

    /// A demo hybrid recipient, made once by the approved peer tool's
    /// `age-keygen -pq` (E25-S4): public text only.
    static let quantumDemo = quantumDemoParts.joined()
    /// Its text in lines of 90 characters.
    private static let quantumDemoParts = [
        "age1pq1p4gqp8pfp3fkj6cmffefrpqsrmsjclysy6ju5rxkexx87zvtkvvnmakxqdfrc75tnxf7nuqqkemca82sw",
        "s72ca7f2qenx7wy7tnsstnukgd9rzht8y32y3xxy55c8xusvrgk55qw7dd43890ytp4lwup352ls35xmglqewyqe",
        "4ms2dvq2nwrkprpwyc4w4f2hwpv2s3cyw02rssj5u6dlmp05scxuxz5ts92c8zzcry4fsdg977qzseg4ghlggd3u",
        "j8p4dpk5fdf79tm5ltcwnwml2kjtydfuckzqz362lg7knrj7vrwagend5nhcz0h08epg38tkd452y9puk6c6lasr",
        "hyn5ztsz7wrg7j5qtfzvw5q4qfmc9czq3896tpkvkm4hnxnkdpagr5n9308ufehs6tjcv2x9c3hsst0xryujc54e",
        "x9n8e589zrcq6g5gamhyuykm5fhdf5necpzr3rjc4wy2kp6tadxqfj8glmz02209g5s0kxwvnrzlkgqwf27q3amw",
        "z5d89tzv6nnkscypnkdgttwywns3js20pvpdehgpk962yqcwjfvy3zacycq3exk2czk20w63yx2n7fd7ddf4zu8r",
        "f5gqhnnz8ylkcg34yvxqa6u3e9h2ygnyuv57valncqvrly4tq9xxvc97cud76nljpue25ge9spw5qx4mx85jpd0q",
        "vzkxgzm2l86sa9nku2mtspq0pm8dcajhm34vnel6kevwx7wwgjspy0ufqf92zhy2jh48psd2cdejhxj4z7vcq8u2",
        "yj9eez3tpzp5tlmkp4323sux2kxcv65nhpquulc56qqvy3vqqcce24te8ue0ncfd4ghy49f4wcwfysqfk5x4clgf",
        "fqqkydwsv0cgc3ssjfs8nnnpzp6vxcxpykftjqsajeq5mzz97p0qrctydqc40rekap3qtzmt49xswhf4sluavuqp",
        "ss6hjxp96vqh9w88zjpaugwrpdsnkzkp5f4cd5frgdp56g6k4chw2l58ppukhzyrny2ndza0vdz62zjz3ptqdyhp",
        "vuaaxz8clesm2def4ksqpe68pw3yn9d69fr56j32ay29wgec9cyjwqrksnstztkt76zkgm7yg37g5xw7v68vuquw",
        "kzd99vvq5wfnztecvufh5lsctmyju4mesm33vpm55t6jf0mhwk8095nfzph0748v6ju7p69wuhwh08srsxkhsm82",
        "a44p7sp94qm5c2phzv602zek4k2qhluep7ww0f5ezmgdlr6qpky0upppqh9dqtaagn7m5wxfef8560h4645v9gt2",
        "v0zlkalpc9mcqg5pl6wr93089ug5qgwq4eecerh23nuzy99jglatcaw5hm6a7fnvgt79wr3c5kgt5y2yk6q4cgen",
        "jfvxmmckxu4t9qt75tnykue4wyuy4fecc3jsqsz6e3hwszm25d09r9mp2z7uagwd6wf4ryp9tkz3ykz2ur90kphx",
        "cqfgck80p9fefw78qu85ef9lw3pzqhuy6npvza2xhr6qk3rphczurrpjc4tzz3l4vfe84cvn74jkue3pwz0twzmd",
        "v6ff2f0h06ctj059haw4zu2t3wwe4eplmf9mrd3ta2sgjggqjl2rvdq8fwyvxpyp50ud0c92pldjkucwzeqznlft",
        "s2jslvvxv5cnzkf4vctjjwk2pm0zdh98w9swf2yccyulcd65yaywgy32n8pgfe3h6z23shr9dsypqjjxmzjejgxl",
        "j2hl52qfpskqsdpfz700cf00sd8mtpcqmmt2lsld9rcaec6cctmzkkhna8xengy2zy8sagx3gwv58gf40500gr88",
        "3nmx7z4lvdu8pu3wy5qp6892l37v9zzwmxrlglq234m59j4jkwpzhn2qyu5xlra448fav4ugdj0ygtgygy6pkqkx",
        "2ma2e9jaqcjrc5myyks20dm",
    ]
    /// A demo classical X25519 recipient.
    static let classicalDemo = "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"

    var testDescription: String { rawValue }
}

extension FileSuites {
    /// The e22-s1 frames (design/option-a/proposals.html), offscreen, never
    /// ordered in, light and dark (BUILD-AND-VERIFY.md).
    @MainActor
    @Suite(.serialized)
    struct FileSnapshotTests {
        init() { ParityDemo.setUp() }

        @Test("FIL-02-T16 frames E22-S1, offscreen, light and dark", arguments: FileFrame.allCases)
        func frame(_ frame: FileFrame) async throws {
            let window = try ParityDemo.window("files-shot-" + frame.rawValue)
            defer { window.lockAll() }
            let readable: [FileFrame] = [.decrypt, .progress, .complete, .error, .collision, .cleanup]
            let encrypt = !readable.contains(frame)
            let file = encrypt ? "Mountain photo.jpg" : "Mountain photo.jpg.age"
            let (_, source) = try FileDemo.folder("shot-" + frame.rawValue, bytes: 12_400_000, file: file)
            let flow = FileFlow(session: window.session, vault: (window.main!.vault.id, "Personal"))
            flow.dropped([source], encrypt: encrypt)
            state(frame, flow)
            let host = NSHostingView(rootView: FileDialog(flow: flow).font(.sans(14)).foregroundStyle(Tok.text))
            host.frame = NSRect(origin: .zero, size: host.fittingSize)
            let offscreen = NSWindow(
                contentRect: host.frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless],
                backing: .buffered, defer: false)
            offscreen.colorSpace = .sRGB
            offscreen.backgroundColor = .clear
            offscreen.contentView = host
            let shots = SnapshotTests()
            for (folder, look) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                offscreen.appearance = NSAppearance(named: look)
                host.layoutSubtreeIfNeeded()
                host.frame = NSRect(origin: .zero, size: host.fittingSize)
                try await Task.sleep(for: .milliseconds(200))
                host.layoutSubtreeIfNeeded()
                let rep = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
                host.cacheDisplay(in: host.bounds, to: rep)
                let png = try #require(rep.retagging(with: .sRGB)?.representation(using: .png, properties: [:]))
                let out = ParityDemo.shotsDirectory.appending(path: "\(folder)/\(frame.rawValue).png")
                try FileManager.default.createDirectory(
                    at: out.deletingLastPathComponent(), withIntermediateDirectories: true)
                try png.write(to: out)
                #expect(png.count > 2_000, "\(out.path)")
                let tree = out.deletingPathExtension().appendingPathExtension("ax.json")
                try shots.accessibilityTree(host).write(to: tree)
            }
            offscreen.contentView = nil
        }

        /// The screen of each frame, and the failure the end frames show.
        static let screens: [FileFrame: FileFlow.Screen] = [
            .entry: .entry, .manual: .manual, .recipients: .recipients, .key: .key, .progress: .progress,
            .complete: .complete, .error: .error, .collision: .collision, .cleanup: .cleanup, .locked: .locked,
            .weakFile: .weakFile, .unprotected: .unprotectedFile, .recipientsQuantum: .recipients,
            .recipientsMixed: .recipients,
        ]
        static let failures: [FileFrame: String] = [
            .error: "MSG-FILE-DECRYPT", .collision: "MSG-FILE-EXISTS", .cleanup: "MSG-FILE-CLEANUP",
        ]

        private func state(_ frame: FileFrame, _ flow: FileFlow) {
            let checked: [FileFrame] = [.progress, .complete, .error, .collision, .cleanup]
            if checked.contains(frame) {
                flow.progress = FileProgress(
                    step: .checking, done: 2_480_000_000, total: 4_000_000_000, end: nil, finished: false)
            }
            if let id = Self.failures[frame] {
                flow.end = .failed(id: id, text: Self.words(id), savedKey: false)
            }
            if frame == .complete {
                flow.end = .done(savedTo: "Documents / Mountain photo.jpg", bytes: 12_400_000)
            }
            if frame == .manual {
                flow.screen = .manual
                flow.type(.passphrase, "illustration")
                flow.type(.repeated, "illustration")
                flow.encrypt()
                flow.saveManual = true
            }
            if frame == .recipients { flow.recipients = [FileFrame.classicalDemo] }
            // CRY-05.12: W-QS-05 by a hybrid recipient; W-QS-07 on a mixed list.
            if frame == .recipientsQuantum { flow.recipients = [FileFrame.quantumDemo] }
            if frame == .recipientsMixed { flow.recipients = [FileFrame.quantumDemo, FileFrame.classicalDemo] }
            // The frames' two boxes are checked (e22Check): only a mixed list
            // keeps Encrypt File disabled, and it looks it.
            if [.recipients, .recipientsQuantum, .recipientsMixed].contains(frame) {
                flow.checkedWithOwner = true
                flow.mayNotDecrypt = true
            }
            if let screen = Self.screens[frame] { flow.screen = screen }
        }

        /// FIL-02.8, CRY-05-T22 (C1-F2): a disabled Encrypt File is drawn
        /// dimmed, once, by Btn (LD-943), with no focus ring; an enabled one
        /// keeps its ring. Offscreen, never ordered in.
        @Test("FIL-02.8 CRY-05-T22 a disabled Encrypt File never looks ready, light and dark")
        func disabledEncryptFileLooksDisabled() async throws {
            for look in [NSAppearance.Name.aqua, .darkAqua] {
                let ring = try await Self.drawn(FileButton(title: "Encrypt File", primary: true, focus: true) {}, look)
                let plain = try await Self.drawn(FileButton(title: "Encrypt File", primary: true) {}, look)
                let off = try await Self.drawn(
                    FileButton(title: "Encrypt File", primary: true, focus: true) {}.disabled(true), look)
                let offPlain = try await Self.drawn(
                    FileButton(title: "Encrypt File", primary: true) {}.disabled(true), look)
                #expect(ring != plain, "an enabled button with the focus has its ring: \(look.rawValue)")
                #expect(off == offPlain, "a disabled button has no ring: \(look.rawValue)")
                #expect(off != plain, "a disabled button is dimmed: \(look.rawValue)")
                // Control, F-955: Btn itself dims a disabled button, and FileButton dims it
                // no further, so it is dimmed once.
                let bare = Button("Encrypt File") {}.buttonStyle(Btn(kind: .primary, size: .large))
                let bareOff = try await Self.drawn(bare.disabled(true), look)
                let bareOn = try await Self.drawn(bare, look)
                #expect(bareOff != bareOn, "Btn dims a disabled button: \(look.rawValue)")
                #expect(offPlain == bareOff, "FileButton is dimmed once, by Btn: \(look.rawValue)")
            }
        }

        /// A PNG of `view` on a 220 by 64 clear canvas in `look`, offscreen,
        /// settled as the frames are (`frame(_:)`).
        private static func drawn(_ view: some View, _ look: NSAppearance.Name) async throws -> Data {
            let size = NSRect(x: 0, y: 0, width: 220, height: 64)
            let host = NSHostingView(rootView: view.frame(width: size.width, height: size.height))
            host.frame = size
            let offscreen = NSWindow(
                contentRect: size.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless], backing: .buffered,
                defer: false)
            offscreen.colorSpace = .sRGB
            offscreen.backgroundColor = .clear
            offscreen.contentView = host
            offscreen.appearance = NSAppearance(named: look)
            host.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(200))
            host.layoutSubtreeIfNeeded()
            let rep = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: rep)
            let png = try #require(rep.retagging(with: .sRGB)?.representation(using: .png, properties: [:]))
            offscreen.contentView = nil
            #expect(png.count > 500)
            return png
        }

        /// FIL-03's words, as Rust gives them.
        static func words(_ id: String) -> String {
            switch id {
            case "MSG-FILE-DECRYPT": "This file could not be decrypted. Check the passphrase or file key and try again."
            case "MSG-FILE-EXISTS": "A file already exists with this name. Choose a different name."
            default:
                "Larsal could not remove an incomplete file. It may contain readable data. "
                    + "Check the destination before you leave."
            }
        }
    }
}
