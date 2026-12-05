import LarsalCore
import SwiftUI

// E24-S3c: the notice frames (ssh-unknown, git-error) and the git signing
// recipe (git-setup), apart from SshKeyUse.swift.

/// Frames `e24-s1-ssh-unknown` (INT-06.E24.09, INT-06.E24.29: Larsal did not
/// sign, because macOS could not verify the program asking) and
/// `e24-s1-git-error` (E24-S3c: a git signature was not made).
struct SshNoticeDialog: View {
    let window: MainWindowModel
    let notice: SshQuestion

    var body: some View {
        DialogCard(
            tint: "teal", glyph: SshKeyUseDialog.glyph(notice.kind), title: notice.heading, text: notice.text,
            width: 600
        ) {
            DialogBody { SshPromptNote(text: notice.note, top: 0) }
        } foot: {
            // Frame git-error closes; ssh-unknown's one button reads Deny.
            SheetButton(title: notice.kind == .gitError ? "Close" : "Deny", cancel: true) { window.closeSshNotice() }
        }
    }
}

struct SshNoticeSheet: View {
    let window: MainWindowModel
    let notice: SshQuestion

    var body: some View {
        ZStack(alignment: .top) {
            Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
            SshNoticeDialog(window: window, notice: notice).padding(.top, 52)
        }
        .onExitCommand { window.closeSshNotice() }
    }
}

/// Frame `e24-s1-git-setup` (E24-S3c, INT-06.E24.23): the repository-local
/// git signing recipe of each key of Larsal's agent, to review and copy.
/// Rust words the recipe in git config file syntax (`git_recipe`); Larsal
/// writes no git setting and no trust store.
struct SshGitSetupDialog: View {
    let model: LarsalSettingsModel
    let recipes: [SshGitRecipe]

    /// W-QS-08, word for word, under the recipe (T28).
    static let quantum =
        "SSH keys, and the git signatures Larsal makes with them, use the key types SSH servers and git accept, "
        + "as OpenSSH defines them. Protection against quantum computers for an SSH session comes from your ssh "
        + "program and the server, not from Larsal. A future quantum computer could make new git signatures in "
        + "your SSH key's name, so a git signature made today may not prove later who made it."

    static let verifying =
        "Verification needs an allowed-signers file and respects revocation. "
        + "No git configuration or trust store is changed here."

    static let proves = "A signature proves the key, not a hosting account."

    var body: some View {
        DialogCard(
            tint: "teal", glyph: "shield-check", title: "Sign git commits with Larsal",
            text: "Review this recipe for one repository.", width: 600
        ) {
            DialogBody {
                if recipes.isEmpty {
                    SshPromptNote(text: "Unlock a vault that holds an SSH key to see its recipe.", top: 0)
                }
                ForEach(Array(recipes.enumerated()), id: \.offset) { index, recipe in
                    SshPromptPanel {
                        SshGitPart(label: "Repository settings", value: recipe.recipe, top: 0)
                        SshGitPart(label: "To sign tags too", value: recipe.tag)
                        SshGitPart(label: "Allowed signers example", value: recipe.allowedSigners)
                    }
                    .padding(.top, index > 0 ? 14 : 0)
                    HStack(spacing: 8) {
                        Button("Copy Public Key") { model.copyGit(recipe, .publicKey) }.buttonStyle(Btn(size: .large))
                        Button("Copy Recipe") { model.copyGit(recipe, .recipe) }.buttonStyle(Btn(size: .large))
                    }
                    .padding(.top, 14)
                }
                if let copied = model.gitCopied {
                    SshPromptNote(text: "\(copied) copied.")
                }
                SshPromptNote(text: Self.quantum)
                SshPromptNote(text: Self.verifying)
                SshPromptNote(text: Self.proves)
            }
        } foot: {
            SheetButton(title: "Done", kind: .primary) { model.closeGitRecipe() }
        }
    }
}

/// One labelled part of the git recipe, its value selectable in the mono face.
private struct SshGitPart: View {
    let label: String
    let value: String
    var top: CGFloat = 12

    var body: some View {
        Text(verbatim: label).font(.sans(14, .semibold)).padding(.top, top)
        Text(verbatim: value.hasSuffix("\n") ? String(value.dropLast()) : value)
            .font(.mono(12)).textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 4)
    }
}

struct SshGitSetupSheet: View {
    let model: LarsalSettingsModel
    let recipes: [SshGitRecipe]

    var body: some View {
        ZStack(alignment: .top) {
            Tok.scrim.contentShape(Rectangle()).accessibilityHidden(true)
            ScrollView { SshGitSetupDialog(model: model, recipes: recipes).padding(.vertical, 52) }
        }
    }
}

// Git signing recipe (E24-S3c, frame `git-setup`): public data only; Larsal
// writes no git setting.
extension LarsalSettingsModel {
    /// Git Signing Recipe…: one recipe for each key of Larsal's agent.
    func reviewGitRecipe() {
        gitCopied = nil
        gitRecipes = session.sshGitRecipes()
    }

    func closeGitRecipe() {
        gitRecipes = nil
        gitCopied = nil
    }

    /// Copy Recipe or Copy Public Key, through Rust's clipboard rules.
    func copyGit(_ recipe: SshGitRecipe, _ what: SshGitCopy) {
        do {
            gitCopied = try session.copySshGit(recipe: recipe, what: what).label
        } catch {
            self.error = Self.message(error)
        }
    }
}
