import LarsalCore
import SwiftUI

// The e23-s1 frames of the work and its ends (FIL-05.10, FIL-05.12, FIL-05.14, FIL-05.18).

/// `complete`: the saved path as plain text; nothing opens (FIL-05.10).
struct FolderCompleteFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "teal", glyph: "check-circle", title: "Readable copy saved",
            text: "Your encrypted source is unchanged.", wide: true
        ) {
            DialogBody {
                FileField(label: "Saved to", value: flow.savedPlace)
                FileNote(
                    text:
                        "This saved copy is not encrypted. It stays after Larsal locks. "
                        + "No app was opened automatically.")
            }
        } foot: {
            FileButton(title: "Done", primary: true, focus: true, role: .main) { flow.cancel() }
        }
    }
}

/// `progress`: the named phase, a bar when its size is known, Cancel
/// (FIL-05.12); Reduce Motion changes nothing here, the bar never moves by itself.
struct FolderProgressFrame: View {
    let flow: FolderFlow

    var body: some View {
        let step = flow.progress?.step ?? .unlocking
        let title = FolderFlow.title(of: step)
        // Save Out and Open share their first two phases; a chosen destination is Save Out.
        let saving = flow.destination != nil
        DialogCard(
            tint: "cyan", glyph: "shield-check", title: title, text: Self.sentence(step, saving: saving), wide: true
        ) {
            DialogBody {
                GeometryReader { box in
                    ZStack(alignment: .leading) {
                        RoundedRectangle(cornerRadius: 8).fill(Tok.border)
                        RoundedRectangle(cornerRadius: 8).fill(Tok.accent)
                            .frame(width: box.size.width * (flow.fraction ?? 0))
                    }
                }
                .frame(height: 8)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .accessibilityElement()
                .accessibilityLabel(Text(verbatim: title))
                .accessibilityValue(Text(verbatim: flow.progressLine))
                Help(text: flow.progressLine).num()
                    .accessibilityAddTraits(.updatesFrequently)
                // C1R3-03: Cancel is answered at once, in neutral words.
                FolderNotice(flow: flow)
                if saving && (step == .preparing || step == .checking || step == .savingCopy) {
                    FolderInfo(text: "Preparing encrypted copy → Checking file → Saving readable copy")
                }
                FileNote(
                    text:
                        "Cancel revokes new work; an in-flight disk call or password check may need to finish cleanup.")
            }
        } foot: {
            FileButton(title: "Cancel", focus: true, role: .cancel) { flow.cancel() }
        }
    }

    /// What the work is for, under its phase's name (FIL-05.12; e23-s1 `progress` for Save Out).
    static func sentence(_ step: FolderStep, saving: Bool) -> String {
        switch step {
        case .unlocking, .creating: "The password check takes a moment and cannot be shortened."
        case .adding: "Preparing the selected files. Your originals stay where they are."
        case .deleting: "Removing the selected items."
        case .preparing, .checking, .savingCopy:
            saving
                ? "Preparing the selected file before saving a readable copy."
                : "Preparing the selected file before it opens in Larsal."
        }
    }
}

/// `partialadd`: the completed files stay, the pending ones were not added,
/// and why the add stopped (FIL-05.6, C1R2-01). The incomplete copy is named
/// only once its cleanup has a result (C1R2-03).
struct FolderPartialFrame: View {
    let flow: FolderFlow

    var body: some View {
        let done = Int(flow.progress?.completed ?? 0)
        let completed = Array(flow.adding.prefix(done))
        let pending = Array(flow.adding.dropFirst(done))
        let cancelled = flow.stopWords == nil
        DialogCard(
            tint: "orange", glyph: "files", title: "Add stopped · completed files kept",
            text: "\(completed.count) encrypted cop\(completed.count == 1 ? "y" : "ies") completed · "
                + "\(pending.count) pending item\(pending.count == 1 ? "" : "s") "
                + (cancelled ? "cancelled" : "not added"),
            wide: true
        ) {
            DialogBody {
                VStack(alignment: .leading, spacing: 0) {
                    Text(verbatim: "Completed").font(.sans(14, .semibold))
                    Help(text: completed.joined(separator: " · "))
                    Text(verbatim: "Pending · not added").font(.sans(14, .semibold)).padding(.top, 12)
                    Help(text: pending.joined(separator: " · ") + (cancelled ? " · cancelled before completion" : ""))
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(18)
                .background(Tok.surface, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Tok.border))
                if !flow.partialWarnings.isEmpty {
                    FileWarn(lines: flow.partialWarnings).padding(.top, 14)
                }
                FileNote(text: flow.partialNote)
            }
        } foot: {
            FileButton(title: "Done", primary: true, focus: true, role: .main) { flow.donePartial() }
        }
    }
}

/// `error`: one generic failure, no wrong-password oracle (FIL-06.18).
struct FolderErrorFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "orange", glyph: "warning-circle", title: "This encrypted folder or file could not be opened.",
            text: "Check the password and try again.", wide: true
        ) {
            DialogBody {
                FileNote(text: "Use Details to check supported formats and the limits of this folder’s protection.")
                HStack(spacing: 8) {
                    FileButton(title: "Compatibility Details…") { flow.screen = .details }
                }
                .padding(.top, 14)
            }
        } foot: {
            FileButton(title: "Cancel", role: .cancel) { flow.close() }
            FileButton(title: "Try Again", primary: true, focus: true, role: .main) { flow.again() }
        }
    }
}

/// `locked`: every view and handle went; nothing resumes (FIL-05.14).
struct FolderLockedFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "teal", glyph: "lock", title: "Encrypted Folder Locked",
            text: "This encrypted folder is locked. Unlock it to see its files.", wide: true
        ) {
            DialogBody {
                FileNote(
                    text:
                        "All live document views and handles were revoked. Names and readable views are hidden; "
                        + "running operations will not resume automatically. "
                        + "Recovery names are decrypted only after unlock.")
                // FIL-05.12: Rust's lock runs off the screen thread; the window says so meanwhile.
                if flow.locking {
                    Help(text: "Locking…").accessibilityAddTraits(.updatesFrequently)
                }
            }
        } foot: {
            FileButton(title: "Close", focus: true, role: .cancel) { flow.close() }
            FileButton(title: "Unlock Folder", primary: true, role: .main) { flow.again() }
                .disabled(flow.locking)
        }
    }
}

/// `details`: what the folder protects, and what it does not (FIL-05.18).
struct FolderDetailsFrame: View {
    let flow: FolderFlow

    var body: some View {
        DialogCard(
            tint: "cyan", glyph: "info", title: "What this folder protects",
            text: "Names and file contents are encrypted.", wide: true
        ) {
            DialogBody {
                FolderInfo(text: "Storage can see file counts, sizes, dates, name lengths and changes over time.")
                FileNote(
                    text:
                        "An old valid file or another valid file can be substituted without breaking encryption. "
                        + "This format cannot always detect replay or complete trailing-chunk removal.")
                FileNote(
                    text:
                        "Storage can also point a folder’s link at another folder’s items, or change the layout "
                        + "of the key file, without breaking encryption.")
                FileNote(
                    text:
                        "Larsal keeps observed conflicting versions for review. It cannot recover a version that "
                        + "storage never delivers. Keep an independent backup.")
                FileNote(
                    text:
                        "Open stays in Larsal without a readable disk copy. Save Out keeps a readable copy. "
                        + "Screen capture may show displayed content. Changing the password cannot revoke copies "
                        + "or old wrapped keys retained elsewhere.")
            }
        } foot: {
            FileButton(title: "Done", primary: true, focus: true, role: .main) {
                flow.screen = flow.folder == nil ? .unlock : .list
            }
        }
    }
}
