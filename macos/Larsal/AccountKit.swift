import AppKit
import LarsalCore
import SwiftUI

/// MSG-ACCOUNT-KIT's Print and Save as PDF (SYN-06.7, E17-S4): one page with
/// the kit sheet's words and the kit's six lines. The kit goes nowhere else:
/// no log, no pasteboard, no file but the PDF the user saves (LD-220).
@MainActor
enum KitOutput {
    /// Save as PDF's panel: the path the user chose. Tests answer with a path
    /// under their own folder; no panel shows.
    static var savePanel: (String) -> URL? = { name in
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.allowedContentTypes = [.pdf]
        panel.canCreateDirectories = true
        return panel.runModal() == .OK ? panel.url : nil
    }

    /// Print's job: the print panel, then the printer the user picks. Tests
    /// set the job to save into a file under their own folder (`saveJobTo`)
    /// and run it only when it does.
    static var run: (NSPrintOperation) -> Bool = { $0.run() }

    /// Tests: the print job's disposition is "save" into this file, with no
    /// panel (NSPrintInfo's job saving URL); never a printer.
    static var saveJobTo: URL?

    /// MSG-ACCOUNT-KIT's help line (frame e16-s8-recovery-kit), on the sheet and the page.
    static let help =
        "With your account password, it adds a new Mac to your account when none of your other Macs is at hand."

    /// The page: the sheet's title, the six lines in the mono face, and its help line.
    static func page(_ kit: SyncKit) -> NSView {
        let mono = NSFont(name: "IBMPlexMono-Regular", size: 12) ?? .monospacedSystemFont(ofSize: 12, weight: .regular)
        let sans = NSFont(name: "IBMPlexSans-Regular", size: 12) ?? .systemFont(ofSize: 12)
        let bold = NSFont(name: "IBMPlexSans-SemiBold", size: 16) ?? .boldSystemFont(ofSize: 16)
        let ink = NSColor.black
        let text = NSMutableAttributedString()
        for (words, font) in [("This is your Recovery Kit.\n\n", bold), (kit.text + "\n\n", mono), (help, sans)] {
            text.append(NSAttributedString(string: words, attributes: [.font: font, .foregroundColor: ink]))
        }
        let view = NSTextView(frame: NSRect(x: 0, y: 0, width: 468, height: 648))
        view.isEditable = false
        view.isSelectable = false
        view.drawsBackground = false
        view.textStorage?.setAttributedString(text)
        return view
    }

    /// The page's print info: a fresh one, never the shared one.
    static func info() -> NSPrintInfo {
        let info = NSPrintInfo()
        info.horizontalPagination = .fit
        info.verticalPagination = .automatic
        info.isHorizontallyCentered = false
        info.isVerticallyCentered = false
        for margin in [\NSPrintInfo.topMargin, \.bottomMargin, \.leftMargin, \.rightMargin] {
            info[keyPath: margin] = 72
        }
        return info
    }

    /// Print: the same page, through the print panel (the owner's Mac QA,
    /// W-08); a test's job saves into its own file.
    static func printed(_ kit: SyncKit) -> Bool {
        let info = info()
        if let file = saveJobTo {
            info.jobDisposition = .save
            info.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = file
        }
        let operation = NSPrintOperation(view: page(kit), printInfo: info)
        operation.showsPrintPanel = saveJobTo == nil
        operation.showsProgressPanel = saveJobTo == nil
        operation.jobTitle = "Recovery Kit"
        return run(operation)
    }

    /// Save as PDF: the page as a new file where the user chose, never over
    /// an existing file, mode 0600, written once and synced.
    static func save(_ kit: SyncKit, to url: URL) throws {
        let data = NSMutableData()
        let page = page(kit)
        let operation = NSPrintOperation.pdfOperation(with: page, inside: page.bounds, to: data, printInfo: info())
        operation.showsPrintPanel = false
        operation.showsProgressPanel = false
        guard operation.run() else { throw KitError.notWritten }
        let file = open(url.path(percentEncoded: false), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard file >= 0 else { throw errno == EEXIST ? KitError.exists : KitError.notWritten }
        defer { close(file) }
        let written = (data as Data).withUnsafeBytes { write(file, $0.baseAddress, $0.count) }
        guard written == data.length, fsync(file) == 0 else {
            unlink(url.path(percentEncoded: false))
            throw KitError.notWritten
        }
    }

    enum KitError: Error {
        case exists, notWritten

        /// Proposed words (E17-S4): the save panel's own question covers most of it.
        var words: String {
            switch self {
            case .exists: "A file with this name exists. Larsal never writes over a file. Choose another name."
            case .notWritten: "Larsal could not save the Recovery Kit there. Nothing was saved."
            }
        }
    }
}

extension AccountModel {
    /// Print on the kit sheet.
    func printKit() {
        guard let kit else { return }
        _ = KitOutput.printed(kit)
    }

    /// Save as PDF on the kit sheet; a failure says so and the kit stays.
    func saveKit() {
        guard let kit, let url = KitOutput.savePanel("Larsal Recovery Kit.pdf") else { return }
        do {
            try KitOutput.save(kit, to: url)
        } catch {
            saveProblem = (error as? KitOutput.KitError)?.words ?? KitOutput.KitError.notWritten.words
        }
    }
}

/// A value of the kit and code sheets (LD-220, rule 10): Larsal's no-copy
/// field as a label, neither editable nor selectable nor focusable, with no
/// menu: no Copy, drag or Services request takes it out (as `NoCopyValue`).
struct FixedText: NSViewRepresentable {
    let text: String
    var mono = false
    var size: CGFloat = 14
    var line: CGFloat = 20
    var weight = NSFont.Weight.regular
    var kern: CGFloat = 0
    var center = false

    func makeNSView(context: Context) -> NoCopyTextField {
        let field = NoCopyTextField()
        field.isSelectable = false
        field.isEditable = false
        field.isBordered = false
        field.isBezeled = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.refusesFirstResponder = true
        field.maximumNumberOfLines = 0
        field.lineBreakMode = .byWordWrapping
        field.menu = nil
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateNSView(_ field: NoCopyTextField, context: Context) {
        let name =
            mono
            ? (weight == .medium ? "IBMPlexMono-Medium" : "IBMPlexMono-Regular")
            : (weight == .medium ? "IBMPlexSans-Medium" : "IBMPlexSans-Regular")
        let font =
            NSFont(name: name, size: size)
            ?? (mono ? .monospacedSystemFont(ofSize: size, weight: weight) : .systemFont(ofSize: size, weight: weight))
        let style = NSMutableParagraphStyle()
        style.minimumLineHeight = line
        style.maximumLineHeight = line
        style.alignment = center ? .center : .left
        let offset = (line - (font.ascender - font.descender)) / 2
        field.attributedStringValue = NSAttributedString(
            string: text,
            attributes: [
                .font: font, .kern: kern, .paragraphStyle: style, .baselineOffset: offset,
                .foregroundColor: NSColor(named: "text", bundle: appBundle) ?? .labelColor,
            ])
        field.setAccessibilityLabel(text)
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView field: NoCopyTextField, context: Context) -> CGSize? {
        let width = proposal.width ?? 10_000
        let size = field.cell?.cellSize(forBounds: NSRect(x: 0, y: 0, width: width, height: 10_000)) ?? .zero
        let fitted = proposal.width.map { min($0, ceil(size.width)) } ?? ceil(size.width)
        return CGSize(width: fitted, height: ceil(size.height))
    }
}

/// e16-s8-recovery-kit (mockup `kitDlg`): MSG-ACCOUNT-KIT, shown once.
/// Its values are AppKit labels with no selection, Copy, drag or Services.
struct KitCard: View {
    let model: AccountModel

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "identification-card", title: "This is your Recovery Kit.",
            text: "Print it or save it, and keep it safe. Larsal shows it only now."
        ) {
            DialogBody {
                if let kit = model.kit {
                    Panel(rows: [
                        AnyView(Fld(label: "Kit format") { FixedText(text: "1") }),
                        AnyView(Fld(label: "Server") { FixedText(text: kit.server, mono: true) }),
                        AnyView(
                            Fld(label: "Certificate") {
                                FixedText(text: AccountWords.lines(kit.fingerprint, 4), mono: true)
                            }),
                        AnyView(Fld(label: "Account") { FixedText(text: kit.account, mono: true) }),
                        AnyView(
                            Fld(label: "Account secret") {
                                FixedText(text: AccountWords.lines(kit.secret, 7), mono: true)
                            }),
                    ])
                }
                Help(text: KitOutput.help)
                if let problem = model.saveProblem {
                    Text(verbatim: problem).font(.sans(12)).foregroundStyle(Tok.negative).padding(.top, 6)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } foot: {
            SheetButton(title: "Print", action: model.printKit)
            Spacer(minLength: 0)
            SheetButton(title: "Save as PDF", action: model.saveKit)
            SheetButton(title: "Done", kind: .primary, action: model.leaveKit)
        }
    }
}

/// R2-2: the new Mac waits for the other Mac, after Continue on the code and
/// after its own Codes match: e16-s8-new-mac-code's title, the code field
/// replaced by MSG-ACCOUNT-WAITING (proposed words; no frame draws it, W-21),
/// counted down from the bridge's time left, and Cancel.
struct WaitingCard: View {
    let model: AccountModel

    var body: some View {
        DialogCard(tint: "cyan", glyph: "desktop", title: "Add this Mac to your account") {
            DialogBody {
                Text(verbatim: "Waiting for your other Mac. Keep Larsal open on both Macs until they finish.")
                    .lineSpacing(2).fixedSize(horizontal: false, vertical: true)
                Help(text: AccountWords.minutes(model.leftMs)).accessibilityAddTraits(.updatesFrequently)
            }
        } foot: {
            SheetButton(title: "Cancel", cancel: true, action: model.cancel)
        }
    }
}

private func typedFont(_ size: CGFloat) -> NSFont {
    NSFont(name: "IBMPlexMono-Regular", size: size) ?? .monospacedSystemFont(ofSize: size, weight: .regular)
}

/// R2-3: the new Mac's code field. Larsal's no-copy field (secure input
/// while focused; its editor has no Copy, drag, Services, spelling,
/// substitutions or Writing Tools): each change sends the whole text to
/// Rust's slot (LD-546's pattern), and Swift keeps no copy beyond the
/// field's own editing buffer.
struct TypedField: NSViewRepresentable {
    let label: String
    /// The frame's demo text; the app's field starts empty.
    var start = ""
    let typed: (String) -> Void

    func makeNSView(context: Context) -> NoCopyTextField {
        let field = NoCopyTextField()
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.usesSingleLineMode = true
        field.isAutomaticTextCompletionEnabled = false
        field.cell?.isScrollable = true
        field.font = typedFont(14)
        field.textColor = NSColor(named: "text", bundle: appBundle) ?? .labelColor
        field.stringValue = start
        field.setAccessibilityLabel(label)
        field.cell?.setAccessibilityLabel(label)
        field.delegate = context.coordinator
        return field
    }

    func updateNSView(_ field: NoCopyTextField, context: Context) {
        context.coordinator.typed = typed
        field.isEnabled = context.environment.isEnabled
    }

    func makeCoordinator() -> Coordinator { Coordinator(typed) }

    final class Coordinator: NSObject, NSTextFieldDelegate, NSTextViewDelegate {
        var typed: (String) -> Void

        init(_ typed: @escaping (String) -> Void) { self.typed = typed }

        func controlTextDidChange(_ note: Notification) {
            if let field = note.object as? NSTextField { typed(field.stringValue) }
        }

        func textDidChange(_ note: Notification) {
            if let view = note.object as? NSTextView { typed(view.string) }
        }
    }
}

/// R2-3: the kit's field, six lines: Larsal's no-copy editor as a text view
/// (no Copy, drag, Services, spelling, grammar, substitutions, completion or
/// Writing Tools, no undo copies), plain text only; each change sends the
/// whole text to Rust's slot, and Swift keeps no copy beyond the view's own
/// text storage.
struct TypedKit: NSViewRepresentable {
    let label: String
    let typed: (String) -> Void

    func makeNSView(context: Context) -> NSScrollView {
        // The view owns its text network (made with a frame only).
        let editor = NoCopyEditor(frame: .zero)
        editor.textContainer?.containerSize = NSSize(width: 0, height: CGFloat.greatestFiniteMagnitude)
        editor.textContainer?.widthTracksTextView = true
        editor.harden()
        editor.isRichText = false
        editor.importsGraphics = false
        editor.usesFontPanel = false
        editor.smartInsertDeleteEnabled = false
        editor.drawsBackground = false
        editor.font = typedFont(13)
        editor.textColor = NSColor(named: "text", bundle: appBundle) ?? .labelColor
        editor.insertionPointColor = editor.textColor ?? .labelColor
        editor.isVerticallyResizable = true
        editor.isHorizontallyResizable = false
        editor.autoresizingMask = [.width]
        editor.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        editor.setAccessibilityLabel(label)
        editor.delegate = context.coordinator
        let scroll = NSScrollView()
        scroll.drawsBackground = false
        scroll.borderType = .noBorder
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = editor
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.typed = typed
        (scroll.documentView as? NSTextView)?.isEditable = context.environment.isEnabled
    }

    func makeCoordinator() -> TypedField.Coordinator { TypedField.Coordinator(typed) }
}
