import AppKit
import SwiftUI
import Testing

/// F-640 (E5-S12 R3) and the marks' places (R5): the check box's tick and its
/// unchecked border, the radio's, where both sit in their rows, and where a
/// plain field's text starts, as the mockup's `.cb`, `.rb`, `.chkrow`,
/// `.choice` and `.inp input` draw them, light and dark.
@MainActor
@Suite(.serialized)
struct CheckFieldLookTests {
    init() { Fonts.register() }

    /// A look and its tokens (app.css `.win.light`, `.win.dark`).
    struct Look {
        let name: NSAppearance.Name
        let accent: String
        let control: String
        let field: String
    }

    static let looks = [
        Look(name: .aqua, accent: "#1b6c80", control: "#cdd0d3", field: "#ffffff"),
        Look(name: .darkAqua, accent: "#52b6c9", control: "#3a3a40", field: "#19191c"),
    ]
    static let mark = CGSize(width: 18, height: 18)

    @Test("F-640: the check is the CSS tick, a 9 by 5 box's 2-point left and bottom borders turned -45 degrees")
    func tick() async throws {
        for look in Self.looks {
            let drawn = try await Drawn.of(CheckMark(isOn: true), size: Self.mark, look.name)
            let ground = Int(look.accent.dropFirst().prefix(2), radix: 16) ?? 0
            var area = 0.0
            var sumX = 0.0
            var sumY = 0.0
            for row in 3..<33 {
                for col in 3..<33 {
                    // How much of the pixel the white tick covers: its red over the accent's.
                    let cover = min(max(Double(drawn.at(col, row)[0] - ground) / Double(255 - ground), 0), 1)
                    area += cover
                    sumX += cover * (Double(col) + 0.5)
                    sumY += cover * (Double(row) + 0.5)
                }
            }
            // 32 square points (128 device pixels), centred 0.57 points below the mark's middle.
            #expect(abs(area - 128) <= 13, "tick area \(area) px, \(look.name.rawValue)")
            #expect(abs(sumX / area - 18) <= 0.5, "tick centre x \(sumX / area) px, \(look.name.rawValue)")
            #expect(abs(sumY / area - 19.15) <= 0.5, "tick centre y \(sumY / area) px, \(look.name.rawValue)")
        }
    }

    @Test("F-640, R5: unchecked, the check box's and the radio's border is 1 point of --control, as drawn")
    func uncheckedBorders() async throws {
        for look in Self.looks {
            let box = try await Drawn.of(CheckMark(isOn: false), size: Self.mark, look.name)
            let radio = try await Drawn.of(RadioMark(isOn: false), size: Self.mark, look.name)
            for (drawn, name) in [(box, "check box"), (radio, "radio")] {
                // The middle row: two device pixels of border at each side, then the field.
                let edge = [0, 1, 34, 35].allSatisfy { Drawn.isColor(drawn.at($0, 18), look.control) }
                let inside = [2, 33].allSatisfy { Drawn.isColor(drawn.at($0, 18), look.field) }
                #expect(edge && inside, "\(name): \((0..<36).map { drawn.at($0, 18) }), \(look.name.rawValue)")
            }
        }
    }

    @Test("R5: a check box sits at its row's top (.chkrow), a radio 15 points into its choice (.choice)")
    func marksAtRowTop() async throws {
        for look in Self.looks {
            let row = try await Drawn.of(CheckRow(title: "Remember", isOn: .constant(false)), look.name)
            let choice = try await Drawn.of(
                Choice(isOn: false, title: "Custom") {}, size: CGSize(width: 200, height: 70), look.name)
            #expect(Self.top(row, col: 18, from: 0, look.control) == 12, "check box, \(look.name.rawValue)")
            #expect(Self.top(choice, col: 48, from: 4, look.control) == 30, "radio, \(look.name.rawValue)")
        }
    }

    /// The first device row from `from` down column `col` that is `hex`.
    static func top(_ drawn: Drawn, col: Int, from: Int, _ hex: String) -> Int? {
        (from..<drawn.height).first { Drawn.isColor(drawn.at(col, $0), hex) }
    }

    @Test("F-640: a plain field's text starts 15 points into its box: .inp's border and padding, the input's own 2")
    func fieldTextStart() async throws {
        let size = CGSize(width: 300, height: 36)
        for look in Self.looks {
            let field = try await Drawn.of(
                InputBox { PlainField(prompt: "", text: .constant("Hamburg"), label: "Name") }, size: size, look.name)
            // The same word as Text, set 15 points in on the field's ground: where the mockup's text starts.
            let set = Text(verbatim: "Hamburg").font(.sans(14)).foregroundStyle(Tok.text).padding(.leading, 15)
                .frame(width: size.width, height: size.height, alignment: .leading).background(Tok.field)
            let text = try await Drawn.of(set, size: size, look.name)
            let (start, want) = (Self.firstInk(field, look.field), Self.firstInk(text, look.field))
            #expect(
                start != nil && want != nil && abs((start ?? 0) - (want ?? 0)) <= 1,
                "the text starts at device column \(start ?? -1), not \(want ?? -1), \(look.name.rawValue)")
        }
    }

    /// The first device column past the box's border whose middle rows hold
    /// a pixel far from `ground` (`#rrggbb`): the first glyph's left edge.
    static func firstInk(_ drawn: Drawn, _ ground: String) -> Int? {
        let base = [1, 3, 5].map { Int(ground.dropFirst($0).prefix(2), radix: 16) ?? 0 }
        return (6..<drawn.width).first { col in
            (16..<56).contains { row in
                zip(drawn.at(col, row).prefix(3), base).map { abs($0 - $1) }.reduce(0, +) > 240
            }
        }
    }
}
