import AppKit
import LarsalCore
import SwiftUI
import Testing

// E24-S3c: frames git-approval, git-error and git-setup (E24-S29: keyboard,
// VoiceOver, wrapping, both themes; T28: W-QS-08 under the recipe only).
@MainActor
extension SshKeyUseTests {
    /// A git-setup recipe as Rust words it (`git_recipe`), demo key only.
    static let demoKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoDemoDemoDemoDemoDemoDemoDemoDemoDemoDemo"
    static let recipe = SshGitRecipe(
        publicKey: demoKey + " demo",
        recipe: "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n"
            + "\tprogram = /Applications/Larsal.app/Contents/MacOS/larsal-sign\n"
            + "[user]\n\tsigningkey = \"key::" + demoKey + "\"\n"
            + "[commit]\n\tgpgsign = true\n",
        tag: "[tag]\n\tgpgsign = true\n",
        allowedSigners: "you@example.com namespaces=\"git\" " + demoKey)
    /// git-approval's words, as Rust words them (server.rs `Question`, `Kind::Git`).
    static let gitWords = Words(
        heading: "Allow git signing with Development key?",
        text: "Local relay · direct caller unknown",
        panel: [
            "Requester / code hint: larsal-sign · Larsal bundle relay; direct caller unknown",
            "Namespace / repository: git · Unknown repository",
            "Selected key: \(SshKeyUseTests.fingerprint)",
            SshKeyUseTests.digest,
        ],
        note: "Once only: the direct caller is unknown. Signing does not mean you reviewed the commit "
            + "or prove a hosting account identity.")
    /// git-error's words (`Kind::GitError`).
    static let gitErrorWords = Words(
        heading: "Signature could not be made",
        text: "No new signature file was written.",
        panel: [],
        note: "The request was denied, expired, changed or the vault locked. Existing files are unchanged. "
            + "Start a new signing request.")

    @Test("E24-S29 e24-s1-git-approval, -git-error, -git-setup offscreen in both themes; quantum only under the recipe")
    func gitFrames() async throws {
        let window = MainWindowModel(session: Session())
        let ask = SshAsk(question: Self.question(.git), shown: Self.start)
        let approval = try await shoot(SshKeyUseDialog(window: window, ask: ask), "e24-s1-git-approval")
        // The panel shows each line as its label and its value (SshPromptPanel).
        let parts = Self.words(.git).panel.flatMap { $0.components(separatedBy: ": ") }
        for line in parts + [Self.relayCode, Self.fingerprint] {
            #expect(approval.contains(line), "\(line)")
        }
        // C1-F6: the full fingerprint once, as the panel's "Selected key".
        #expect(approval.components(separatedBy: Self.fingerprint).count == 2, "the fingerprint once")
        #expect(!approval.contains("Runtime code identity remains to be checked."))
        #expect(!approval.contains("(demo)"))
        let notice = Self.question(.gitError)
        let error = try await shoot(SshNoticeDialog(window: window, notice: notice), "e24-s1-git-error")
        #expect(error.contains("Signature could not be made") && error.contains("Close"))
        let settings = LarsalSettingsModel(session: Session())
        let setup = try await shoot(SshGitSetupDialog(model: settings, recipes: [Self.recipe]), "e24-s1-git-setup")
        #expect(setup.contains(SshGitSetupDialog.quantum), "W-QS-08 word for word")
        #expect(setup.contains(SshGitSetupDialog.proves) && setup.contains(SshGitSetupDialog.verifying))
        let empty = try await shoot(SshGitSetupDialog(model: settings, recipes: []), "e24-s1-git-setup-empty")
        #expect(empty.contains("Unlock a vault that holds an SSH key to see its recipe."))
        // T28: no other screen of this story says "quantum".
        for (name, said) in [("git-approval", approval), ("git-error", error)] {
            #expect(!said.localizedCaseInsensitiveContains("quantum"), "\(name)")
        }
        let recipe = try #require(setup.range(of: "Repository settings"))
        let words = try #require(setup.range(of: SshGitSetupDialog.quantum))
        #expect(recipe.upperBound < words.lowerBound, "W-QS-08 is under the recipe")
    }

    @Test("INT-06.E24.19 E24-S29: git-approval: Return and Escape deny, Space allows after the guard")
    func gitKeyboard() throws {
        let window = MainWindowModel(session: Session())
        for code: UInt16 in [36, 76, 53] {
            window.sshAsk = SshAsk(question: Self.question(.git), shown: Self.start)
            try Self.tap(window, 48, at: Self.start + 2)
            #expect(window.sshAsk?.focus == .allowOnce)
            #expect(window.sshKey(try Self.key(code), at: Self.start + 3))
            #expect(window.sshAsk == nil, "key \(code): Deny")
        }
        window.sshAsk = SshAsk(question: Self.question(.git), shown: Self.start)
        try Self.tap(window, 48, at: Self.start + 0.2)
        try Self.tap(window, 49, at: Self.start + 0.5)
        #expect(window.sshAsk?.verifying == nil, "inside the first second")
        try Self.tap(window, 49, at: Self.start + 2)
        #expect(window.sshAsk?.verifying == .allowOnce, "the password step")
        window.denySsh()
    }

    @Test("E24-S3c ruling R2: the dialog shows the code line as Rust words it; the path is a hint line")
    func codeLineAsWorded() async throws {
        let window = MainWindowModel(session: Session())
        let screen = Screen(window)
        var question = Self.question(.once)
        question.code = "Code: com.apple.ssh-keygen · Not signed by a known developer (ad hoc) · code 99aa"
        question.verified = false
        question.path = "/private/tmp/look alike/ssh-keygen"
        window.sshAsk = SshAsk(question: question, shown: Self.start - 2)
        await screen.settle()
        let strings = screen.strings()
        #expect(strings.contains(question.code))
        #expect(strings.contains("Path (a hint only): /private/tmp/look alike/ssh-keygen"))
        #expect(!strings.contains { $0.contains("Verified") }, "ad hoc code is never called verified")
        window.denySsh()
    }

    @Test("E24-S29 git-setup: the SSH page opens the recipe; Done closes it; Larsal writes no git setting")
    func gitSetupSheet() async throws {
        let model = settingsModel()
        model.go(.ssh)
        let screen = SettingsScreen(model)
        await screen.settle()
        #expect(screen.node("Sign git commits with Larsal") != nil)
        #expect(screen.node(SshGitSetupDialog.quantum) == nil, "T28: the SSH page itself has no W-QS-08")
        try await screen.press("Git Signing Recipe…")
        #expect(model.gitRecipes == [], "no vault is open: no key")
        #expect(screen.node("Unlock a vault that holds an SSH key to see its recipe.") != nil)
        #expect(screen.node(SshGitSetupDialog.quantum) != nil)
        try await screen.press("Done")
        #expect(model.gitRecipes == nil)
        model.query = "git signing"
        await screen.settle()
        #expect(model.visiblePages == [.ssh])
    }
}
