import AppKit
import LarsalCore
import SwiftUI

// The folder window and its dialogs: the e23-s1 frames of
// design/option-a/proposals.html (FIL-05, E23-S4).

/// MSG-FOLDER-LIMITS (FIL-05.18).
let folderLimits =
    "Names and file contents are encrypted. File counts, sizes and dates are visible to storage. "
    + "Anyone with the encrypted folder can test password guesses. Keep a backup."

/// The window (e23-s1 `list` and `empty`, 900 × 660): the top bar with the
/// title and Lock Folder, the list, its foot; each question over its scrim.
struct FolderWindowView: View {
    let flow: FolderFlow

    var body: some View {
        VStack(spacing: 0) {
            // `.wtop`: 52 tall, the title in the middle, Lock Folder at the right.
            HStack(spacing: 16) {
                Spacer(minLength: 0)
                Text(verbatim: flow.title).font(.sans(14, .semibold)).offset(x: -30)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                FileButton(title: "Lock Folder") { flow.lock() }.disabled(flow.folder == nil)
            }
            .padding(.leading, 78)
            .padding(.trailing, 18)
            .frame(height: 52)
            VStack(spacing: 0) {
                ScrollView(.vertical) {
                    if flow.folder != nil {
                        FolderListBody(flow: flow)
                            .padding(.horizontal, 28)
                            .padding(.vertical, 24)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .scrollIndicators(.never)
                .frame(maxHeight: .infinity)
                HStack(spacing: 8) {
                    Text(verbatim: flow.folder == nil ? "" : flow.countLine)
                    Spacer(minLength: 0)
                    Text(verbatim: "Classic format 8 · local password")
                }
                .font(.sans(12))
                .foregroundStyle(Tok.muted)
                .padding(.horizontal, 20)
                .padding(.vertical, 14)
                .overlay(alignment: .top) { Rectangle().fill(Tok.rule).frame(height: 1) }
            }
            .background(Tok.surface, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Tok.border))
            .padding([.horizontal, .bottom], 8)
        }
        .font(.sans(14))
        .foregroundStyle(Tok.text)
        .background(Tok.ground)
        .overlay {
            if flow.screen != .list {
                ZStack(alignment: .top) {
                    Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
                    ScrollView(.vertical) { FolderDialog(flow: flow).padding(.vertical, 52) }
                        .scrollIndicators(.never)
                }
            }
        }
        .onExitCommand { flow.cancel() }
        .background(WindowChromeView())
    }
}

/// The list: path, actions, rows or the empty drop target, and the limits.
struct FolderListBody: View {
    let flow: FolderFlow

    var body: some View {
        let row = flow.selectedRow
        let file = row?.kind == .file
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                FileButton(title: "Up") { flow.up() }.disabled(flow.crumbs.count < 2)
                FileButton(title: flow.crumbLine) {}
                    .accessibilityLabel(Text(verbatim: "Path: " + flow.crumbLine))
                FileButton(title: "Refresh") { flow.refresh() }
            }
            HStack(spacing: 8) {
                FileButton(title: "Add Files…", primary: true, focus: true) { flow.chooseFilesToAdd() }
                FileButton(title: "New Folder…") { flow.askNewFolder() }
                FileButton(title: "Open") { flow.askOpen() }.disabled(!file)
                FileButton(title: "Save Out…") { flow.askSaveOut() }.disabled(!file)
                FileButton(title: "Rename…") { flow.askRename() }.disabled(row == nil)
                FileButton(title: "Delete…") { flow.askDelete() }.disabled(row == nil || row?.kind == .other)
            }
            .padding(.top, 14)
            if flow.rows.isEmpty {
                FolderEmpty(flow: flow)
            } else {
                FolderTable(flow: flow)
            }
            FolderNotice(flow: flow)
            FileNote(text: folderLimits)
            HStack(spacing: 8) {
                FileButton(title: "Details…") { flow.screen = .details }
                // FIL-05.13 and FIL-06.14's review: no story builds it yet (C1R2-12, carried).
                FileButton(title: "Review Recovery…") {}.disabled(true)
            }
            .padding(.top, 14)
        }
        .dropDestination(for: URL.self) { urls, _ in flow.drop(urls) }
    }
}

/// `empty`: a working drop target and Choose Files… (FIL-05.5, FIL-05.6).
struct FolderEmpty: View {
    let flow: FolderFlow

    var body: some View {
        VStack(spacing: 0) {
            Glyph(name: "folder-plus")
            Text(verbatim: "Add your first files").font(.sans(16, .semibold)).lineBox(16, 22)
                .padding(.top, 12)
                .padding(.bottom, 8)
                .accessibilityAddTraits(.isHeader)
            // Files only: the folder-tree import is not built yet (FIL-05.6, carried).
            Text(verbatim: "Drop files here. Originals stay where they are.").font(.sans(12))
                .foregroundStyle(Tok.muted).lineBox(12, 16).padding(.top, 6).padding(.bottom, 12)
            FileButton(title: "Choose Files…", primary: true) { flow.chooseFilesToAdd() }
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 24)
        .padding(.vertical, 40)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border, style: StrokeStyle(dash: [3, 3])))
        .padding(.top, 22)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text(verbatim: "Add Files drop target"))
    }
}

/// The rows: Name, Kind, Size, Storage modified (an untrusted observation).
struct FolderTable: View {
    let flow: FolderFlow

    var body: some View {
        VStack(spacing: 0) {
            FolderColumns(name: "Name", kind: "Kind", size: "Size", stored: "Storage modified", glyph: nil)
                .foregroundStyle(Tok.muted)
                .accessibilityAddTraits(.isHeader)
            ForEach(flow.rows, id: \.item) { row in
                let chosen = flow.selected == row.item
                FolderColumns(
                    name: row.name.isEmpty ? "Unreadable name" : row.name, kind: Self.kind(row),
                    size: row.size.map(Self.size) ?? "—", stored: row.stored.map(Self.stored) ?? "—",
                    glyph: Self.glyph(row)
                )
                .background(chosen ? Tok.active : .clear)
                .overlay(alignment: .top) { Rectangle().fill(Tok.rule).frame(height: 1) }
                .contentShape(Rectangle())
                .onTapGesture(count: 2) { flow.enter(row) }
                .onTapGesture { flow.selected = row.item }
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(chosen ? [.isButton, .isSelected] : [.isButton])
                .accessibilityAction { flow.selected = row.item }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
        .padding(.top, 22)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text(verbatim: "Encrypted-folder files"))
    }

    static func kind(_ row: FolderRow) -> String {
        switch row.kind {
        case .file: "File"
        case .folder: "Folder"
        case .other: "Unsupported item"
        }
    }

    static func glyph(_ row: FolderRow) -> String {
        switch row.kind {
        case .file: "file-text"
        case .folder: "folder"
        case .other: "link"
        }
    }

    static func size(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .decimal)
    }

    /// "Today, 09:12", "Yesterday", "Oct 20".
    static func stored(_ unix: Int64) -> String {
        let day = Formats.modified(unix)
        return day == "Today" ? "Today, " + Formats.time(unix) : day
    }
}

/// One row's four columns, 13 points.
struct FolderColumns: View {
    let name: String
    let kind: String
    let size: String
    let stored: String
    let glyph: String?

    var body: some View {
        HStack(spacing: 0) {
            HStack(spacing: 6) {
                if let glyph { Glyph(name: glyph) }
                Text(verbatim: name).lineLimit(1).truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Text(verbatim: kind).frame(width: 150, alignment: .leading)
            Text(verbatim: size).num().frame(width: 110, alignment: .leading)
            Text(verbatim: stored).num().frame(width: 160, alignment: .leading)
        }
        .font(.sans(13))
        .padding(.horizontal, 8)
        .padding(.vertical, glyph == nil ? 8 : 12)
    }
}

/// The flow's fixed words, in the list and the dialogs.
struct FolderNotice: View {
    let flow: FolderFlow

    var body: some View {
        if flow.notice == FolderFlow.stopping {
            // C1R3-03: the neutral answer to Cancel, until its result is known.
            FolderInfo(text: FolderFlow.stopping).accessibilityAddTraits(.updatesFrequently)
        } else if let notice = flow.notice {
            FolderBanner(text: notice)
        }
        // C1R4-02: an earlier cleanup's unproven removal, under the words that show now.
        if flow.olderUncertain && flow.notice != FolderFlow.uncertain {
            FolderBanner(text: FolderFlow.uncertain)
        }
    }
}

/// An error banner: the circled exclamation icon and the words, on the red tint.
private struct FolderBanner: View {
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Glyph(name: "warning-circle")
            Text(verbatim: text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.sans(13))
        .foregroundStyle(Tok.negInk)
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Tok.negBg, in: RoundedRectangle(cornerRadius: 10))
        .padding(.top, 16)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.updatesFrequently)
    }
}

/// `.notice.neu`: plain information.
struct FolderInfo: View {
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Glyph(name: "info").padding(.top, 1)
            Text(verbatim: text).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .font(.sans(13))
        .foregroundStyle(Tok.text)
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(Tok.raised, in: RoundedRectangle(cornerRadius: 10))
        .padding(.top, 16)
        .accessibilityElement(children: .combine)
    }
}

/// A labelled plain name field (New Folder, Rename): names are not secrets.
struct FolderNameField: View {
    let label: String
    @Binding var text: String
    var help: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Lab(title: label)
            InputBox { PlainField(prompt: "", text: $text, label: label) }
            if let help { Help(text: help) }
        }
        .padding(.top, 14)
    }
}

/// `e23Demo`: the selected file, its size and place.
struct FolderFileCard: View {
    let flow: FolderFlow

    var body: some View {
        let row = flow.selectedRow
        HStack(spacing: 12) {
            Tile(color: Tok.tileColor("cyan"), glyph: "file-text", size: 36)
            VStack(alignment: .leading, spacing: 0) {
                Text(verbatim: row?.name ?? "").font(.sans(14, .semibold))
                Text(verbatim: (row?.size.map(FolderTable.size) ?? "—") + " · " + flow.crumbLine)
                    .font(.sans(12)).foregroundStyle(Tok.muted).num()
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
    }
}

/// The frame of the flow's screen.
struct FolderDialog: View {
    let flow: FolderFlow

    var body: some View {
        switch flow.screen {
        case .own: FolderOwnFrame(flow: flow)
        case .weak: FolderWeakFrame(flow: flow)
        case .unlock: FolderUnlockFrame(flow: flow)
        case .vault: FolderVaultFrame(flow: flow)
        case .newFolder: FolderNewFrame(flow: flow)
        case .rename: FolderRenameFrame(flow: flow)
        case .delete: FolderDeleteFrame(flow: flow)
        case .saveOut: FolderSaveOutFrame(flow: flow)
        case .complete: FolderCompleteFrame(flow: flow)
        case .progress: FolderProgressFrame(flow: flow)
        case .partialAdd: FolderPartialFrame(flow: flow)
        case .error: FolderErrorFrame(flow: flow)
        case .locked: FolderLockedFrame(flow: flow)
        case .details: FolderDetailsFrame(flow: flow)
        case .view: FolderViewFrame(flow: flow)
        case .add: FolderAddFrame(flow: flow)
        case .openAsk: FolderOpenAskFrame(flow: flow)
        case .list: EmptyView()
        }
    }
}
