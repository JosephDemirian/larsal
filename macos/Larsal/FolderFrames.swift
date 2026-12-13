import LarsalCore
import SwiftUI

// The e23-s1 frames of creating, unlocking and changing a folder (FIL-05.2 to FIL-05.4, FIL-05.10, FIL-05.11).

/// `own`: the folder password and its repeat, with live help (FIL-05.3).
struct FolderOwnFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "key", title: "Choose the folder password",
            text: "A long, unique password protects this folder.", wide: true
        ) {
            DialogBody {
                Segments(items: ["Own Password", "Generate and Save in Vault"], selected: 0) { index in
                    if index == 1 { flow.notice = FolderFlow.later }
                }
                .accessibilityElement(children: .contain)
                .accessibilityLabel(Text(verbatim: "Password source"))
                FileSecret(label: "Password", help: flow.passwordHelp) { flow.type(.password, $0) }
                    .padding(.top, 14)
                FileSecret(label: "Repeat password", help: flow.repeatHelp) { flow.type(.repeated, $0) }
                    .padding(.top, 14)
                FolderNotice(flow: flow)
                FileNote(text: "Losing the password means losing access to this folder.")
                FileNote(text: folderLimits)
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Create Encrypted Folder", primary: true, focus: true, role: .main) { flow.create() }
                .disabled(!flow.hasPassword || !flow.hasRepeat)
        }
    }
}

/// `weak`: Cancel is the default; Return never confirms (FIL-01.7).
struct FolderWeakFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "orange", glyph: "warning", title: "Use this password?",
            text: "This password may be easy to guess. Anyone with the encrypted folder can test guesses.",
            wide: true
        ) {
            DialogBody {
                FileWarn(lines: ["Choose a longer password, or explicitly continue with the one you entered."])
                FileNote(text: "The passwords must match. Return and Escape choose Cancel.")
            }
        } foot: {
            FileButton(title: "Cancel", focus: true, role: .main) { flow.cancel() }
            FileButton(title: "Use Anyway") { flow.create(acceptWeak: true) }
        }
    }
}

/// `unlock`: the folder's own password, or Choose from Vault… (FIL-05.4).
struct FolderUnlockFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "lock-open", title: "Unlock Encrypted Folder",
            text: flow.folderName + " · selected storage folder", wide: true
        ) {
            DialogBody {
                FileSecret(label: "Folder password") { flow.type(.password, $0) }
                HStack(spacing: 8) {
                    FileButton(title: "Choose from Vault…") { flow.chooseEntry() }
                }
                .padding(.top, 14)
                FolderNotice(flow: flow)
                FileNote(text: "Works with your password vault closed. No password is remembered automatically.")
                FileNote(text: folderLimits)
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Unlock Folder", primary: true, focus: true, role: .main) { flow.unlock() }
                .disabled(!flow.hasPassword)
        }
    }
}

/// `vault`: the entry chosen in the main window, its value never shown.
struct FolderVaultFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "teal", glyph: "vault", title: "Choose a saved folder password",
            text: "Choose one protected value from an unlocked vault.", wide: true
        ) {
            DialogBody {
                FileField(label: "Vault and entry", value: flow.entry?.place ?? "")
                FileField(label: "Protected field", value: "Password · hidden").padding(.top, 14)
                FolderNotice(flow: flow)
                FileNote(
                    text:
                        "The selected password is used only for this folder. "
                        + "Changing the entry or switching vaults cancels this operation.")
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Use Selected Password", primary: true, focus: true, role: .main) {
                flow.unlockWithEntry()
            }
        }
    }
}

/// `newfolder`: its own sheet, the parent and the name (FIL-05.11).
struct FolderNewFrame: View {
    @Bindable var flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "folder-plus", title: "New Folder",
            text: "Create a folder inside " + flow.crumbLine + ".", wide: true
        ) {
            DialogBody {
                FileField(label: "Parent folder", value: flow.crumbLine)
                FolderNameField(label: "Folder name", text: $flow.newName, help: flow.notice)
                FileNote(text: "Choose a name that can be used safely on this disk.")
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Create Folder", primary: true, focus: true, role: .main) { flow.makeFolder() }
                .disabled(flow.newName.isEmpty)
        }
    }
}

/// `rename`: checked names, never over another item (FIL-05.11).
struct FolderRenameFrame: View {
    @Bindable var flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "pencil-simple", title: "Rename File or Folder",
            text: "The encrypted contents stay in this folder.", wide: true
        ) {
            DialogBody {
                FolderNameField(label: "New name", text: $flow.newName, help: flow.notice)
                FileNote(
                    text: "Names are checked for this disk. A collision requires another name; nothing is replaced.")
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Rename", primary: true, focus: true, role: .main) { flow.rename() }
                .disabled(flow.newName.isEmpty)
        }
    }
}

/// `delete`: the item and its scope; Cancel is the default (FIL-05.11).
struct FolderDeleteFrame: View {
    static let warning =
        "Encrypted recovery copies are kept before deletion. Cloud history and backups may retain older copies."
    let flow: FolderFlow

    var body: some View {
        DialogCard(tint: "orange", glyph: "trash", title: "Delete selected items?", text: flow.deleteLine, wide: true) {
            DialogBody {
                FileWarn(lines: [Self.warning])
                FolderNotice(flow: flow)
                FileNote(text: "Changed items stop deletion for review. This does not securely erase data.")
            }
        } foot: {
            FileButton(title: "Cancel", focus: true, role: .main) { flow.cancel() }
            FileButton(title: "Delete") { flow.delete() }
        }
    }
}

/// `add`: what will be added, checked before any copy starts; a taken name
/// offers Keep Both or Cancel, never a replace (FIL-05.6).
struct FolderAddFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "file-arrow-up", title: "Add files to " + flow.folderName,
            text: "Drop files into this window, or choose them.", wide: true
        ) {
            DialogBody {
                VStack(spacing: 0) {
                    Text(verbatim: "Drop files here").font(.sans(14, .semibold))
                    Help(text: "No links, packages or special files")
                    FileButton(title: "Choose Files…", primary: true, focus: true) { flow.chooseFilesToAdd() }
                        .padding(.top, 12)
                }
                .frame(maxWidth: .infinity)
                .padding(20)
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border, style: StrokeStyle(dash: [3, 3])))
                .dropDestination(for: URL.self) { urls, _ in flow.drop(urls) }
                // C1R3-02: a refused drop's words show here, not only behind the dialog.
                FolderNotice(flow: flow)
                FileField(label: "Add to", value: flow.crumbLine).padding(.top, 14)
                // FIL-05.12 (C1R2-04): the preflight runs off the screen thread; the frame says so.
                FileNote(text: flow.checkingAdd ? "Checking the chosen items…" : flow.addLine)
                if !flow.addRefused.isEmpty {
                    FileWarn(lines: [FolderFlow.input, flow.refusedLine]).padding(.top, 14)
                }
                if flow.addTaken {
                    FileWarn(lines: [FolderFlow.exists]).padding(.top, 14)
                    HStack(spacing: 8) {
                        FileButton(title: "Keep Both") { flow.addNow(keepBoth: true) }
                            .disabled(!flow.addRefused.isEmpty)
                    }
                    .padding(.top, 14)
                }
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Add Encrypted Copies", primary: true, role: .main) { flow.addNow() }
                .disabled(!flow.addRefused.isEmpty || flow.addTaken || flow.addItems.isEmpty)
        }
    }
}

/// `open`: Open is deliberate; what it keeps and what it does not (FIL-05.7).
struct FolderOpenAskFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "file-text", title: "Open in Larsal", text: "View the selected file inside Larsal.",
            wide: true
        ) {
            DialogBody {
                FolderFileCard(flow: flow)
                FolderInfo(
                    text:
                        "No readable disk copy is created for Open. Closing the view or locking the folder "
                        + "closes its live file views.")
                FileNote(
                    text:
                        "Text, images and PDF pages have their own presentation. Any supported file also has "
                        + "exact byte navigation. Save Out explicitly saves a readable copy.")
                FileNote(text: "Anyone who can see or capture your screen can read displayed content.")
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Open File", primary: true, focus: true, role: .main) { flow.open() }
        }
    }
}

/// `saveout`: a new readable file, never over another (FIL-05.10).
struct FolderSaveOutFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "orange", glyph: "file-arrow-down", title: "Save Out a Readable Copy",
            text: "This saved copy is not encrypted. It stays after Larsal locks.", wide: true
        ) {
            DialogBody {
                FolderFileCard(flow: flow)
                FileField(label: "Save as", value: flow.destination?.lastPathComponent ?? flow.selectedRow?.name ?? "")
                    .padding(.top, 14)
                FileField(
                    label: "Destination",
                    value: flow.destination?.deletingLastPathComponent().path(percentEncoded: false)
                        ?? "Choose a new file name"
                )
                .padding(.top, 14)
                HStack(spacing: 8) {
                    FileButton(title: "Choose Destination…") { flow.chooseDestination() }
                }
                .padding(.top, 14)
                FolderNotice(flow: flow)
                FileNote(
                    text:
                        "An existing file is never replaced. Only the selected file is saved; "
                        + "no app opens automatically.")
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.cancel() }
            FileButton(title: "Save Readable Copy", primary: true, focus: true, role: .main) { flow.saveOut() }
                .disabled(flow.destination == nil)
        }
    }
}
