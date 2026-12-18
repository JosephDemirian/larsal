import AppKit
import SwiftUI
import Testing

/// A view drawn offscreen at 2x on a clear canvas, never ordered in: alpha
/// premultiplied red, green, blue and alpha, rows from the top (E5-S12's look
/// checks).
struct Drawn: Equatable {
    let width: Int
    let height: Int
    let bytes: [Int]

    /// `view` at the top left of a `size` canvas, in `look`.
    static func of(
        _ view: some View, size: CGSize = CGSize(width: 140, height: 56), _ look: NSAppearance.Name
    ) async throws -> Drawn {
        let frame = NSRect(origin: .zero, size: size)
        let host = NSHostingView(rootView: view.frame(width: size.width, height: size.height, alignment: .topLeading))
        host.frame = frame
        let window = NSWindow(
            contentRect: frame.offsetBy(dx: -20_000, dy: -20_000), styleMask: [.borderless], backing: .buffered,
            defer: false)
        window.colorSpace = .sRGB
        window.backgroundColor = .clear
        window.appearance = NSAppearance(named: look)
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(100))
        host.layoutSubtreeIfNeeded()
        let cache = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: cache)
        window.contentView = nil
        let png = try #require(cache.retagging(with: .sRGB)?.representation(using: .png, properties: [:]))
        let rep = try #require(NSBitmapImageRep(data: png))
        try #require(rep.pixelsWide == Int(size.width) * 2 && rep.samplesPerPixel == 4, "a 2x picture with alpha")
        let first = rep.bitmapFormat.contains(.alphaFirst)
        let straight = rep.bitmapFormat.contains(.alphaNonpremultiplied)
        var bytes: [Int] = []
        var pixel = [Int](repeating: 0, count: 4)
        for row in 0..<rep.pixelsHigh {
            for col in 0..<rep.pixelsWide {
                rep.getPixel(&pixel, atX: col, y: row)
                let alpha = first ? pixel[0] : pixel[3]
                let colour = first ? Array(pixel[1...3]) : Array(pixel[0...2])
                bytes += (straight ? colour.map { ($0 * alpha + 127) / 255 } : colour) + [alpha]
            }
        }
        return Drawn(width: rep.pixelsWide, height: rep.pixelsHigh, bytes: bytes)
    }

    /// The pixel at device pixel `col`, `row`.
    func at(_ col: Int, _ row: Int) -> [Int] { Array(bytes[(row * width + col) * 4..<(row * width + col) * 4 + 4]) }

    /// Each channel's sum over the picture.
    var sums: [Double] {
        (0..<4).map { channel in Double(stride(from: channel, to: bytes.count, by: 4).reduce(0) { $0 + bytes[$1] }) }
    }

    /// `pixel` is `hex` (`#rrggbb`), opaque, within 6 a channel.
    static func isColor(_ pixel: [Int], _ hex: String) -> Bool {
        let want = [1, 3, 5].map { Int(hex.dropFirst($0).prefix(2), radix: 16) ?? -99 }
        return pixel[3] >= 250 && zip(pixel.prefix(3), want).allSatisfy { abs($0 - $1) <= 6 }
    }
}

/// LD-943, F-955 (E5-S12 C3): every kind and size of Btn, ready, is the
/// mockup's `.btn`, and disabled it is that look at 55 % (`.inp.off`), faded
/// whole as CSS's opacity, light and dark; a Btn in a group dimmed as a whole
/// is not dimmed again.
@MainActor
@Suite(.serialized)
struct BtnLookTests {
    init() { Fonts.register() }

    /// `.btn`'s fill and border of each kind (app.css `.win.light`,
    /// `.win.dark`); nil: none (`.btn.ghost`).
    static func css(_ kind: Btn.Kind, dark: Bool) -> (fill: String?, line: String?) {
        switch kind {
        case .plain: dark ? ("#131315", "#3a3a40") : ("#ffffff", "#cdd0d3")
        case .primary: dark ? ("#ededef", "#ededef") : ("#1d1f20", "#1d1f20")
        case .danger: dark ? ("#ff6b70", "#ff6b70") : ("#c4242a", "#c4242a")
        case .ghost: (nil, nil)
        }
    }

    /// The height of each size, which is also the device row of its middle.
    static func height(_ size: Btn.Size) -> Int {
        switch size {
        case .small: 28
        case .medium: 32
        case .large: 36
        case .huge: 44
        }
    }

    @Test("LD-943 C3: every kind and size, ready as the mockup's .btn and disabled at 55 %, light and dark")
    func matrix() async throws {
        for look in [NSAppearance.Name.aqua, .darkAqua] {
            for kind in [Btn.Kind.plain, .primary, .ghost, .danger] {
                for size in [Btn.Size.small, .medium, .large, .huge] {
                    let button = Button("Save") {}.buttonStyle(Btn(kind: kind, size: size))
                    let ready = try await Drawn.of(button, look)
                    let off = try await Drawn.of(button.disabled(true), look)
                    let name = "\(kind) \(size), \(look.rawValue)"
                    let want = Self.css(kind, dark: look == .darkAqua)
                    let middle = Self.height(size)
                    // Ready: the fill 4 points in, and the border at the edge.
                    let (fill, line) = (ready.at(8, middle), ready.at(0, middle))
                    #expect(want.fill.map { Drawn.isColor(fill, $0) } ?? (fill[3] == 0), "\(name): fill \(fill)")
                    #expect(want.line.map { Drawn.isColor(line, $0) } ?? (line[3] == 0), "\(name): border \(line)")
                    // Disabled: those two pixels at 55 % exactly, and the whole button at 55 %.
                    for (shown, col) in [(fill, 8), (line, 0)] {
                        let faded = off.at(col, middle)
                        #expect(
                            zip(faded, shown).allSatisfy { abs($0 - Int((Double($1) * 0.55).rounded())) <= 3 },
                            "\(name): \(faded) is not \(shown) at 55 %")
                    }
                    let ratios = zip(off.sums, ready.sums).map { $1 > 0 ? $0 / $1 : 0.55 }
                    #expect(ratios.allSatisfy { abs($0 - 0.55) <= 0.05 }, "\(name): disabled at \(ratios) of ready")
                }
            }
        }
    }

    @Test("LD-943: a Btn in a group dimmed as a whole (dimmed, an InputBox that is off) is not dimmed again")
    func dimmedGroups() async throws {
        for look in [NSAppearance.Name.aqua, .darkAqua] {
            let button = Button("Browse…") {}.buttonStyle(Btn(size: .small))
            let shown = try await Drawn.of(HStack { button }, look)
            let group = try await Drawn.of(HStack { button }.dimmed(true), look)
            let groupOff = try await Drawn.of(HStack { button.disabled(true) }.dimmed(true), look)
            #expect(group != shown, "the group is dimmed: \(look.rawValue)")
            #expect(groupOff == group, "its disabled Btn is not dimmed again: \(look.rawValue)")
            let box = try await Drawn.of(InputBox(off: true) { button }.frame(width: 120), look)
            let boxOff = try await Drawn.of(InputBox(off: true) { button.disabled(true) }.frame(width: 120), look)
            #expect(boxOff == box, "nor in an InputBox that is off: \(look.rawValue)")
        }
    }
}
