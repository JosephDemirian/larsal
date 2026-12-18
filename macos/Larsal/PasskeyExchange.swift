import AppKit
import AuthenticationServices
import LarsalCore
import SwiftUI

/// E24-S5: passkeys in and out of Larsal by the credential exchange format (INT-04.E24.12 to .21), on macOS 26
/// and later, through the OS's exchange managers behind this one seam. Rust reviews, checks the vault password
/// for this exact export or import, holds every key, and commits an import through the vault's save; Swift shows
/// the frames `e24-s1-exchange…` and makes the OS calls (`ExchangeCustody` hands the keys over). Sendable, as the
/// managers are main-actor classes: the export's OS call runs in a Task the sheet keeps (R4-10).
@available(macOS 26.0, *)
@MainActor
protocol CredentialExchangeManager: AnyObject, Sendable {
    /// `ASCredentialExportManager.requestExport(for: nil)`: the system's chooser; the negotiated format version.
    func requestExport() async throws -> ASExportedCredentialData.FormatVersion
    /// `ASCredentialExportManager.exportCredentials(_:)`: the custody boundary of an export (INT-04.E24.21).
    func exportCredentials(_ data: ASExportedCredentialData) async throws
    /// `ASCredentialImportManager.importCredentials(token:)`.
    func importCredentials(token: UUID) async throws -> ASExportedCredentialData
}

/// The system's managers. No test makes one: tests set `PasskeyExchanges.makeManager`.
@available(macOS 26.0, *)
@MainActor
final class SystemCredentialExchange: CredentialExchangeManager {
    struct NoWindow: Error {}
    struct NoExport: Error {}

    /// The export's manager from the chooser to the transfer: the OS keeps the chosen app in it, so both calls
    /// go to one manager. It holds no key. Not main-actor state: the OS's async calls run off the main actor.
    nonisolated(unsafe) private var exporter: ASCredentialExportManager?

    func requestExport() async throws -> ASExportedCredentialData.FormatVersion {
        guard let anchor = PasskeyExchangePanel.window ?? NSApp.keyWindow else { throw NoWindow() }
        let manager = ASCredentialExportManager(presentationAnchor: anchor)
        exporter = manager
        return try await manager.requestExport(for: nil).formatVersion
    }

    func exportCredentials(_ data: ASExportedCredentialData) async throws {
        guard let manager = exporter else { throw NoExport() }
        exporter = nil
        try await manager.exportCredentials(data)
    }

    func importCredentials(token: UUID) async throws -> ASExportedCredentialData {
        try await ASCredentialImportManager().importCredentials(token: token)
    }
}

/// The frames, in the order a transfer meets them.
enum ExchangeStep: Equatable {
    /// `e24-s1-exchange`.
    case start
    /// `e24-s1-exchange-review`.
    case review(ExportReview)
    /// The fresh check of the vault password for this exact export or import (INT-04.E24.14; no frame yet).
    case verify(importing: Bool)
    /// `e24-s1-exchange-duplicates`.
    case importReview(ImportReview)
    /// `e24-s1-exchange-progress`: the OS's chooser, the other app, or Larsal waiting for its token.
    case progress
    /// `e24-s1-exchange-complete`, or an export's end.
    case complete(ExchangeEnd)
    /// `e24-s1-exchange-error`.
    case error
    /// `e24-s1-exchange-unavailable`.
    case unavailable
}

/// One exchange sheet: the vault, the selection, the step, and Rust's export or import while it runs.
@MainActor
@Observable
final class PasskeyExchange {
    /// A refusal Swift makes itself: Rust's fixed words are shown (INT-04.E24.16).
    struct Refused: Error {}

    let session: Session
    let vault: UInt64
    let vaultName: String
    /// The list's selection, by entry id.
    let selected: [String]
    var step: ExchangeStep
    /// UL-PW of the verify step; handed to Rust once, then cleared.
    var password = ""
    /// Rust's words after a try.
    private(set) var problem: String?
    /// "Save in": Imported Passkeys first ("" id), then each group outside the recycle bin.
    var places: [PlaceRow] = []
    var place = ""
    /// The exchange frame's account panel: the selected passkey.
    var first: ExchangeRow?
    /// Import from Another Provider… was pressed: the next OS token for this sheet is taken.
    private(set) var waiting = false
    /// R4-7 (LD-219 (1)): Mask User Names, as the sheet opened; the view masks every account it draws. No default
    /// value: `init` sets it first, through the property's own initializer, before `step` (an observed property
    /// with a default would be set through its setter there, before `self` is whole).
    var maskUserNames: Bool
    /// R4-9 (b): the commit runs off the main thread; Confirm waits for it.
    private(set) var working = false
    /// R4-10: the Task of the export's OS call; Cancel Transfer, a close and every lock cancel it (`finish`).
    private(set) var transfer: Task<Void, any Error>?
    /// Rust's export, from the review to its end; never a key.
    private var export: ExchangeExport?
    /// Rust's import, from the OS's data to its end; never a key.
    private var incoming: ExchangeImport?

    init(session: Session, vault: UInt64, vaultName: String, selected: [String]) {
        self.session = session
        self.vault = vault
        self.vaultName = vaultName
        self.selected = selected
        maskUserNames = session.settings().flag(key: "display.hide_usernames")
        // INT-04.E24.13: on macOS 14 and 15, or without the API, nothing is prepared.
        guard PasskeyExchanges.supported() else {
            step = .unavailable
            return
        }
        step = .start
        export = selected.isEmpty ? nil : try? session.passkeyExport(vault: vault, selected: selected)
        first = export.flatMap { export in
            let review = export.review()
            return (review.ready + review.deviceBound + review.notExportable).first
        }
    }

    /// Whether this sheet is still the one shown: a lock or a close ends it, and a late answer then does nothing.
    private var live: Bool { PasskeyExchanges.shown === self }

    /// Export Selected Passkeys…: the review (INT-04.E24.14, .19).
    func reviewExport() {
        guard let export else { return }
        step = .review(export.review())
    }

    /// Import from Another Provider…: Larsal waits for the OS's token from the other app (INT-04.E24.13).
    func waitForImport() {
        export?.finish()
        export = nil
        problem = nil
        waiting = true
        step = .progress
    }

    /// Verify and Choose Provider… or Verify and Import (INT-04.E24.14).
    func askVerification() {
        guard live else { return }
        switch step {
        case .review(let review) where !review.ready.isEmpty: step = .verify(importing: false)
        case .importReview(let review) where review.new > 0: step = .verify(importing: true)
        default: break
        }
    }

    /// Return: Cancel (or Done) is the default of every step (INT-04.E24.14).
    func returnKey() { PasskeyExchanges.close() }

    /// Confirm in the verify step: the typed text goes to Rust once and the field clears. After a lock or a close
    /// (APP-02.15 step 5) the sheet is gone and Confirm does nothing.
    func confirm() async {
        let typed = password
        password = ""
        guard live, !working, case .verify(let importing) = step else { return }
        do {
            if importing {
                try incoming?.verify(password: typed)
                await commit()
            } else {
                try export?.verify(password: typed)
                problem = nil
                await runExport()
            }
        } catch {
            problem = message(error)
        }
    }

    /// The import into the chosen group, through the vault's save (INT-04.E24.18). R4-9 (b): off the main thread,
    /// as the unlock does, so Cancel and every lock work meanwhile; after one, Rust stores nothing and wipes what
    /// the step made when it returns, and the closed sheet stays as it was.
    private func commit() async {
        guard let incoming else { return }
        problem = nil
        working = true
        let group: String? = place.isEmpty ? nil : place
        let slow = PasskeyExchanges.slowStage
        let done = await Task.detached { () -> ImportDone? in
            slow?()
            return try? incoming.commit(group: group)
        }.value
        working = false
        guard live else { return }
        self.incoming = nil
        if let done {
            step = .complete(.imported(done))
        } else {
            incoming.cancel()
            step = .error
        }
    }

    /// The export: the OS's chooser, Rust's staged passkeys read again, and the one handover.
    func runExport() async {
        guard let export, #available(macOS 26.0, *), let manager = PasskeyExchanges.manager() else {
            return unavailable()
        }
        step = .progress
        let version: ASExportedCredentialData.FormatVersion
        do {
            version = try await manager.requestExport()
        } catch {
            return chooserFailed(error)
        }
        // INT-04.E24.21: nothing after a close. INT-04.E24.12: only CXF 1.0, as the OS negotiated it.
        guard live, step == .progress else { return }
        guard ExchangeCustody.cxf(version) != nil else { return unavailable() }
        guard let staged = try? export.stage() else {
            // INT-04.E24.14: a changed selection or vault needs a new review and verification; after a lock
            // (Rust ended the export, INT-04.E24.21) there is none and the sheet closes.
            finish()
            guard let again = try? session.passkeyExport(vault: vault, selected: selected) else {
                return PasskeyExchanges.close()
            }
            self.export = again
            step = .review(again.review())
            return
        }
        // R4-10 (INT-04.E24.21): the OS call runs in a Task the sheet keeps, which Cancel Transfer, a close and
        // every lock cancel; the SDK has no cancel call of its own, and the buffers are overwritten when it returns.
        let transfer = Task { try await ExchangeCustody.handOver(export, staged, to: manager) }
        self.transfer = transfer
        do {
            try await transfer.value
            step = .complete(.sent(staged.count))
        } catch {
            step = .complete(.uncertain)
        }
        finish()
    }

    /// The chooser failed, before the custody boundary: nothing left Larsal. A cancel says so; any other failure is
    /// INT-04.E24.13's unavailable state, with Move Passkeys… again as the retry.
    private func chooserFailed(_ error: Error) {
        guard live else { return }
        guard Self.cancelled(error) else { return unavailable() }
        finish()
        step = .complete(.cancelled)
    }

    /// The token the OS gave (INT-04.E24.13): the other app's data, fed to Rust and overwritten, then the review.
    /// R4-9 (b): Rust's key checks (`finish`) and the review run off the main thread, as the unlock does, so Cancel
    /// and every lock work meanwhile; after one, Rust wipes what the step made when it returns.
    func receive(token: UUID) async {
        guard #available(macOS 26.0, *), let manager = PasskeyExchanges.manager() else { return unavailable() }
        waiting = false
        step = .progress
        guard let payload = try? await manager.importCredentials(token: token) else { return unavailable() }
        // INT-04.E24.21: a late answer after a close is only overwritten, never read into a vault.
        let version = ExchangeCustody.cxf(payload.formatVersion) ?? ""
        let reader = live ? (try? session.passkeyImport(version: version)) : nil
        let incoming = try? ExchangeCustody.take(consume payload, into: reader)
        guard live else { return }
        do {
            guard let incoming else { throw Refused() }
            self.incoming = incoming
            places = try session.exchangePlaces(vault: vault)
            place = places.first?.id ?? ""
            let (id, slow) = (vault, PasskeyExchanges.slowStage)
            let review = await Task.detached { () -> ImportReview? in
                slow?()
                do {
                    try incoming.finish()
                    return try incoming.review(vault: id)
                } catch {
                    return nil
                }
            }.value
            guard live else { return }
            guard let review else { throw Refused() }
            step = .importReview(review)
        } catch {
            finish()
            step = .error
        }
    }

    /// The error frame's Review Selection…: wait for the other app again.
    func reviewAgain() { waitForImport() }

    /// Cancel, Cancel Transfer, Done, Escape, Return, or a lock: Rust wipes what it holds (INT-04.E24.21).
    func finish() {
        transfer?.cancel()
        transfer = nil
        export?.finish()
        export = nil
        incoming?.cancel()
        incoming = nil
        password = ""
        waiting = false
    }

    private func unavailable() {
        finish()
        step = .unavailable
    }

    private static func cancelled(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        let error = error as NSError
        return error.domain == ASAuthorizationError.errorDomain
            && error.code == ASAuthorizationError.Code.canceled.rawValue
    }
}

/// The sheet's presenter, the OS seam and the incoming activity: each a closure tests replace, so a test never
/// shows a window or a system sheet and never calls the OS's managers (AGENTS.md rule 10).
@MainActor
enum PasskeyExchanges {
    /// CXF's exporter RP ID: Larsal's bundle identifier (the card names none; proposed).
    static let exporter = "app.larsal.desktop"
    /// The OS's managers; `nil` on macOS 14 and 15. Tests give a fake.
    static var makeManager: () -> AnyObject? = {
        if #available(macOS 26.0, *) { return SystemCredentialExchange() }
        return nil
    }
    /// Shows the sheet, or hides it with `nil`.
    static var present: (PasskeyExchange?) -> Void = { PasskeyExchangePanel.present($0) }
    /// Tests: each buffer right after its overwrite.
    static var wiped: ((Data) -> Void)?
    /// Tests (R4-9 (b)): a slow stage, run off the main thread before Rust's key checks and before the commit.
    static var slowStage: (@Sendable () -> Void)?
    private(set) static var shown: PasskeyExchange?
    /// INT-04.E24.13: each token is taken once.
    private(set) static var used: Set<UUID> = []
    /// APP-02.15 step 5: Rust ends the shown sheet when its vault locks or closes, or on Lock Everything.
    private static var watching: SheetWatch?

    @available(macOS 26.0, *)
    static func manager() -> CredentialExchangeManager? { makeManager() as? CredentialExchangeManager }

    /// INT-04.E24.13: the exchange API is there.
    static func supported() -> Bool {
        if #available(macOS 26.0, *) { return manager() != nil }
        return false
    }

    /// Vault › Move Passkeys… for the shown vault and its selected passkey. A lock or a close of that vault, or
    /// Lock Everything, closes it inside the lock (APP-02.15 step 5), after Rust ended its exchange (INT-04.E24.21).
    static func start(session: Session, vault: UInt64, name: String, selected: [String]) {
        close()
        let model = PasskeyExchange(session: session, vault: vault, vaultName: name, selected: selected)
        shown = model
        watching = session.watchSheet(vault: vault, sheet: SheetEnd { close() })
        present(model)
    }

    /// The OS's exchange activity: only `ASCredentialExchangeActivity` with an `ASCredentialImportToken` not
    /// seen before, while a sheet waits for it (Import from Another Provider…); anything else is ignored.
    static func receive(_ activity: NSUserActivity) -> Bool {
        guard #available(macOS 26.0, *) else { return false }
        return receive(type: activity.activityType, token: activity.userInfo?[ASCredentialImportToken])
    }

    static func receive(type: String, token: Any?) -> Bool {
        guard #available(macOS 26.0, *), type == ASCredentialExchangeActivity else { return false }
        let uuid = (token as? UUID) ?? (token as? String).flatMap(UUID.init(uuidString:))
        // A token is spent once seen, also when nothing waits for it.
        guard let uuid, used.insert(uuid).inserted, let model = shown, model.waiting else { return false }
        Task { await model.receive(token: uuid) }
        return true
    }

    static func close() {
        watching = nil
        guard let model = shown else { return }
        model.finish()
        shown = nil
        present(nil)
    }

    /// R3-7 (APP-02.15 step 5): a lock of `vault` closes its exchange sheet and its Import Passkey dialog before
    /// the questions of steps 7 and 8, ending the exchange as a lock does; a lock then cancelled leaves them closed.
    /// Only `session`'s sheets: each session numbers its vaults from 1, so another session's vault can have this id.
    static func closeSheets(of vault: UInt64, in session: Session) {
        if let model = shown, model.session === session, model.vault == vault { close() }
        guard let dialog = PasskeyImports.shown, dialog.session === session, dialog.vault == vault else { return }
        PasskeyImports.close()
    }
}
