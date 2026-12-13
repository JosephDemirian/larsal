import LarsalCore
import SwiftUI

// The e23-s1 frames of an opened file (FIL-05.7): text, image, PDF and bytes.

/// `opened`, `image`, `pdf` and `binary`: the file in Larsal; no disk copy.
struct FolderViewFrame: View {
    @Bindable var flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: glyph, title: flow.viewName, text: subtitle, wide: true
        ) {
            DialogBody {
                if flow.bytes {
                    FolderBytesView(flow: flow)
                } else if flow.viewKind == .text {
                    FolderTextView(flow: flow)
                } else {
                    FolderPictureView(flow: flow)
                }
                FolderNotice(flow: flow)
            }
        } foot: {
            FileButton(title: "Lock Folder") { flow.lock() }
            FileButton(title: "Save Out…") { flow.askSaveOut() }
            FileButton(title: "Close File", primary: true, focus: true, role: .main) { flow.closeView() }
        }
    }

    private var glyph: String {
        switch flow.viewKind {
        case .text: "file-text"
        case .image: "file-image"
        case .pdf: "file-text"
        default: "file"
        }
    }

    private var subtitle: String {
        if flow.bytes { return "Opened in Larsal · Binary · exact byte view" }
        switch flow.viewKind {
        case .text: return "Opened in Larsal · Text · " + flow.crumbLine
        case .image: return "Opened in Larsal · Image · " + flow.pixels
        case .pdf: return "Opened in Larsal · PDF · page \(flow.pdfPage) of \(flow.pdfPages)"
        default: return "Opened in Larsal · Binary · exact byte view"
        }
    }
}

/// A text page of at most 64 KiB of source (FIL-05's text route).
struct FolderTextView: View {
    let flow: FolderFlow

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ScrollView(.vertical) {
                Text(verbatim: flow.page?.text ?? "").font(.sans(14)).lineSpacing(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(minHeight: 160, maxHeight: 320)
            Help(text: "page \(flow.pages.count) · original bytes unchanged").num()
        }
        .padding(20)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
        HStack(spacing: 8) {
            FileButton(title: "Previous Page") { flow.turnText(forward: false) }.disabled(flow.pages.count < 2)
            FileButton(title: "Next Page") { flow.turnText(forward: true) }.disabled(flow.page?.next == nil)
            FileButton(title: "View Bytes…") { flow.showBytes(true) }
        }
        .padding(.top, 14)
        FileNote(text: "No readable disk copy. Close ends this document’s views; Lock Folder closes all live files.")
    }
}

/// An image or a PDF page, decoded in memory and bounded (FIL-05's image and PDF routes).
struct FolderPictureView: View {
    let flow: FolderFlow

    var body: some View {
        let pdf = flow.viewKind == .pdf
        VStack(spacing: 0) {
            if let picture = flow.picture {
                Image(decorative: picture, scale: 1)
                    .resizable()
                    .scaledToFit()
                    .scaleEffect(flow.zoom)
                    .frame(maxWidth: .infinity, maxHeight: 210)
                    .clipped()
                    .accessibilityLabel(Text(verbatim: flow.viewName))
            }
        }
        .padding(16)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
        HStack(spacing: 8) {
            if pdf {
                FileButton(title: "Previous Page") { flow.turnPdf(forward: false) }.disabled(flow.pdfPage <= 1)
                FileButton(title: "Next Page") { flow.turnPdf(forward: true) }.disabled(flow.pdfPage >= flow.pdfPages)
                FileButton(title: "Zoom In") { flow.zoom = min(flow.zoom * 1.25, 4) }
            } else {
                FileButton(title: "Zoom Out") { flow.zoom = max(flow.zoom / 1.25, 0.25) }
                FileButton(title: "Fit Image", primary: true) { flow.zoom = 1 }
                FileButton(title: "Zoom In") { flow.zoom = min(flow.zoom * 1.25, 4) }
            }
            FileButton(title: "View Bytes…") { flow.showBytes(true) }
        }
        .padding(.top, 14)
        FileNote(
            text: pdf
                ? "No scripts, external links or readable disk copy."
                : "Image preview in memory; original bytes remain available. No readable disk copy.")
    }
}

/// `binary`: exact offsets and bytes, 128 at a time, 8 a line as the frame
/// draws them, for any file.
struct FolderBytesView: View {
    @Bindable var flow: FolderFlow

    /// "00000000  00 01 7f 80 ff 41 42 43  .....ABC": each 16-byte row as two
    /// lines of 8, the text column lined up (e23-s1 `binary`).
    static func lines(_ rows: [FolderByteRow]) -> [String] {
        rows.flatMap { row in
            let hex = row.hex.split(separator: " ")
            let text = Array(row.text)
            return stride(from: 0, to: hex.count, by: 8).map { start in
                let end = min(start + 8, hex.count)
                let bytes = hex[start..<end].joined(separator: " ").padding(toLength: 23, withPad: " ", startingAt: 0)
                return String(format: "%08llx", row.offset + UInt64(start)) + "  " + bytes + "  "
                    + String(text[min(start, text.count)..<min(end, text.count)])
            }
        }
    }

    var body: some View {
        let lines = Self.lines(flow.byteRows)
        VStack(alignment: .leading, spacing: 0) {
            Lab(title: "Byte offset")
            InputBox { PlainField(prompt: "0", text: $flow.offsetText, mono: true, label: "Byte offset") }
            Help(text: "Navigate any valid offset in the selected file.")
        }
        VStack(alignment: .leading, spacing: 2) {
            ForEach(lines, id: \.self) { line in
                Text(verbatim: line)
                    .font(.mono(12))
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
        .padding(.top, 14)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(verbatim: "Bytes"))
        .accessibilityValue(Text(verbatim: lines.joined(separator: "\n")))
        HStack(spacing: 8) {
            FileButton(title: "Go to Offset") { flow.goTyped() }
            FileButton(title: "Previous") {
                flow.go(flow.offset >= FolderFlow.bytePage ? flow.offset - FolderFlow.bytePage : 0)
            }
            .disabled(flow.offset == 0)
            FileButton(title: "Next") { flow.go(flow.offset + FolderFlow.bytePage) }
                .disabled(flow.offset + FolderFlow.bytePage >= flow.viewSize)
            if flow.viewKind != .binary {
                FileButton(title: "Back to View") { flow.showBytes(false) }
            }
        }
        .padding(.top, 14)
        FileNote(
            text:
                "Bounded byte pages support arbitrary file sizes. Text, image and PDF views also retain their own "
                + "meaningful presentation.")
    }
}
