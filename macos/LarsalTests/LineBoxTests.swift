import AppKit
import SwiftUI
import Testing

/// F-217 (E5-S12 C1): text set in `lineBox(size, lineHeight)` is n times the
/// mockup's line height, for 1, 2 and 3 lines, at every size and line height
/// the app sets, in each face it sets them in: IBM Plex Sans 400, 500 and
/// 600, and IBM Plex Mono 400 and 500.
@MainActor
@Suite(.serialized)
struct LineBoxTests {
    init() { Fonts.register() }

    /// Every pair the app's `lineBox` calls pass, and the detail title's
    /// 18/24 (`.rhead h2`).
    nonisolated static let boxes: [[CGFloat]] = [
        [12, 16], [12, 18], [12, 20], [13, 18], [14, 20], [16, 22], [18, 24],
    ]
    static let names = [
        "IBMPlexSans-Regular", "IBMPlexSans-Medium", "IBMPlexSans-SemiBold",
        "IBMPlexMono-Regular", "IBMPlexMono-Medium",
    ]

    @Test("F-217: lineBox text is n times the mockup's line height, 1 to 3 lines, every face", arguments: boxes)
    func lines(_ box: [CGFloat]) throws {
        let (size, lineHeight) = (box[0], box[1])
        for name in Self.names {
            try #require(NSFont(name: name, size: size) != nil, "\(name) is registered")
        }
        let faces: [(String, Font)] = [
            ("Sans 400", .sans(size)), ("Sans 500", .sans(size, .medium)), ("Sans 600", .sans(size, .semibold)),
            ("Mono 400", .mono(size)), ("Mono 500", .mono(size, .medium)),
        ]
        for (face, font) in faces {
            for count in 1...3 {
                let text = Array(repeating: "Organization", count: count).joined(separator: "\n")
                let set = Text(verbatim: text).font(font).lineBox(size, lineHeight).fixedSize()
                let height = NSHostingView(rootView: set).fittingSize.height
                #expect(
                    abs(height - CGFloat(count) * lineHeight) <= 0.1,
                    "\(face) \(size)/\(lineHeight), \(count) lines: \(height) pt, not \(CGFloat(count) * lineHeight)")
            }
        }
    }
}
