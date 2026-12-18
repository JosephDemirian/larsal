import AppKit
import LarsalCore
import Observation

/// E17-S4: the account sheets of one server (frames e16-s8-account to
/// e16-s8-compare-mac) over larsal-ffi's account bridge (sync_account.rs).
/// Every state a sheet shows comes from the bridge; no account rule is here.
/// The account password, and on the new Mac the typed approval code and
/// Recovery Kit, go to Rust at each keystroke (`AccountTyped`) and Swift
/// keeps no copy (LD-546, R2-3). Two values cross (LD-220): the Recovery
/// Kit, held only while its sheet shows (R3-1: Create Account gives it until
/// Done), and the approval code, while Add a Mac shows it. Calls that reach
/// the server run off the main thread, one at a time across the session's
/// sheets (the bridge holds one request per server, R4-2); none starts once
/// the sheet was left (R3-3).
@MainActor
@Observable
final class AccountModel {
    enum Choice: CaseIterable { case create, join, kit }

    enum Step: Equatable {
        /// e16-s8-account: create, add this Mac, or the Recovery Kit.
        case choice
        /// e16-s8-sign-up.
        case signUp
        /// e16-s8-recovery-kit: shown until Done (R3-1).
        case kit
        /// e16-s8-new-mac-code.
        case code
        /// Use your Recovery Kit: the kit typed (proposed words).
        case kitEntry
        /// e16-s8-add-mac, on the Mac that approves.
        case addMac
        /// The new Mac waits for the other Mac (MSG-ACCOUNT-WAITING, R2-2).
        case waiting
        /// e16-s8-compare-mac: MSG-CODE-COMPARE's 6 digits.
        case compare(String)
        /// e16-s8-account-unlock, on the new Mac.
        case unlock
        /// A message by its card's id: MSG-CODE-FAILED and a request's other
        /// ends, or a refusal (R2-5).
        case message(SyncMessage)
    }

    let session: Session
    /// The server, `https://host:port`; from the kit's Server line when the
    /// kit comes first (R2-6).
    private(set) var address: String
    /// This sheet runs on the Mac that approves (Add a Mac…); Sign In on
    /// MSG-SYNC-SIGNED-OUT makes it the new Mac's sheet.
    private(set) var approving: Bool
    /// Use your Recovery Kit from Add a Server (R2-6): the kit names the
    /// server, which is added only when the account unlock works.
    let kitFirst: Bool
    var step: Step
    var choice = Choice.create
    private(set) var busy = false
    /// The calls whose turn in the chain came (R5-5: `busy` comes earlier,
    /// with the press); the tests wait for it.
    @ObservationIgnored private(set) var started = 0
    /// The Recovery Kit while its sheet shows, from Create Account (LD-220).
    /// Done drops it, and nothing gives it again; leaving the sheet drops it
    /// and it stays due (R3-1).
    var kit: SyncKit?
    /// The approval code while Add a Mac shows it (LD-220).
    var code: String?
    /// The request's time left on the bridge's clock (SYN-06.11's 15 minutes).
    var leftMs: UInt64 = 0
    /// The account password fields, in Rust (LD-546).
    let typed = AccountTyped()
    private(set) var check = SyncPasswordCheck(rating: nil, longEnough: false, matches: false)
    private(set) var passwordLength = 0
    private(set) var repeatLength = 0
    /// Show (APP-07.11): the one value the user asked for, until Hide.
    private(set) var shown: String?
    /// The fields are made again (Show, Generate, a clear).
    private(set) var turn = 0
    /// The server's certificate, for Add a Mac's panel (SYN-03.3): the one
    /// the sheet's caller holds (R5-6: the page read it off the main thread).
    var fingerprint: String
    /// Save as PDF's failure, under the kit's help line.
    var saveProblem: String?
    /// The code and kit fields hold text: the text is in Rust's slots (R2-3).
    private(set) var hasCode = false
    private(set) var hasKit = false
    /// Where a message's OK goes: back to a step, or the sheet closes.
    private var afterMessage: Step?
    /// The sheet was left (R3-1, R3-3): no call starts, and a kit that
    /// comes later is dropped where it arrives.
    private(set) var gone = false
    /// The bridge's calls of every account sheet of this session, one after
    /// the other (R4-2): a new sheet's first call waits for a left sheet's
    /// call and its cancel, so two sheets of one server never cross. Kept by
    /// session, as the bridge keeps its requests: a sheet from the kit
    /// learns its server only from its first call's answer.
    private static var chains: [ObjectIdentifier: Task<Void, Never>] = [:]
    private var last: Task<Void, Never>? {
        get { Self.chains[ObjectIdentifier(session)] }
        set { Self.chains[ObjectIdentifier(session)] = newValue }
    }
    /// The poll runs about once a second while a request waits; the frames' demo models turn it off.
    @ObservationIgnored var polls = true
    /// Closes the sheet; then the page reads the account again.
    @ObservationIgnored var close: () -> Void = {}
    /// Where the sheet hears a lock of everything and a quit (R2-3); tests
    /// give a private one.
    @ObservationIgnored var center = NotificationCenter.default

    /// No bridge call (R5-6): `fingerprint` comes from the caller.
    init(session: Session, address: String, fingerprint: String = "", approving: Bool = false, kitFirst: Bool = false) {
        self.session = session
        self.address = address
        self.fingerprint = fingerprint
        self.approving = approving
        self.kitFirst = kitFirst
        step = approving ? .addMac : kitFirst ? .kitEntry : .choice
    }

    /// The steps where the other Mac can change the request.
    var polling: Bool {
        switch step {
        case .addMac, .waiting, .compare: true
        default: false
        }
    }

    /// Continue on e16-s8-account.
    func proceed() {
        step =
            switch choice {
            case .create: .signUp
            case .join: .code
            case .kit: .kitEntry
            }
    }

    // MARK: The sign-up (e16-s8-sign-up) and the account unlock's field

    func passwordTyped(_ text: String) {
        if let got = try? typed.setPassword(text: text) { check = got }
        passwordLength = text.count
        if shown != nil { shown = text }
    }

    func repeatTyped(_ text: String) {
        if let got = try? typed.setRepeat(text: text) { check = got }
        repeatLength = text.count
    }

    /// The eye button and Control-H.
    func toggleShow() {
        shown = shown == nil ? typed.password() : nil
        turn += 1
    }

    /// Generate (FEA-02.17): a value in both fields, shown.
    func generate() {
        guard let value = try? typed.generate(session: session) else { return }
        if let got = try? typed.setRepeat(text: value) { check = got }
        shown = value
        passwordLength = value.count
        repeatLength = value.count
        turn += 1
    }

    /// Create Account: the account, then its Recovery Kit, shown until Done;
    /// a refusal shows its card (R2-5). An answer after the sheet was left
    /// leaves no kit here: the page reads the account again (R3-1).
    func create() async {
        await serial { [self] in
            let (session, address, typed) = (session, address, typed)
            let made = await Task.detached { session.syncCreateAccount(address: address, typed: typed) }.value
            guard !gone else { return close() }
            switch made {
            case .kit(let made):
                clearTyped()
                kit = made
                step = .kit
            case .refused(let message):
                show(message, then: .signUp)
            }
        }
    }

    /// Done on the kit: it goes, and no route shows it again (LD-220, R3-1:
    /// the bridge marks it done; a save that fails leaves it due).
    func leaveKit() {
        kit = nil
        try? session.syncKitDone(address: address)
        finish()
    }

    // MARK: Add this Mac (e16-s8-new-mac-code) and the Recovery Kit

    /// The code field's whole text after a change, to Rust's slot (R2-3).
    func codeTyped(_ text: String) {
        hasCode = typed.setSlot(slot: .code, text: text)
    }

    /// The kit field's whole text after a change, to Rust's slot (R2-3).
    func kitTyped(_ text: String) {
        hasKit = typed.setSlot(slot: .kit, text: text)
    }

    /// Continue on the code: the bridge takes it from its slot (R2-3).
    func join() async {
        hasCode = false
        await request { session, address, typed in session.syncJoinAccount(address: address, typed: typed) }
    }

    /// Continue on the kit: the bridge takes it from its slot (R2-3). When
    /// the kit comes first, its Server line names the server (R2-6).
    func recover() async {
        hasKit = false
        guard kitFirst else {
            return await request { session, address, typed in
                session.syncRecoverAccount(address: address, typed: typed)
            }
        }
        await serial { [self] in
            let (session, typed) = (session, typed)
            let start = await Task.detached { session.syncRecoverByKit(typed: typed) }.value
            if !start.address.isEmpty { address = start.address }
            apply(start.shown)
        }
    }

    /// Add a Mac… on the Mac that approves: the code and the request.
    func addMac() async {
        await request { session, address, _ in session.syncAddMac(address: address) }
    }

    /// One look at the request.
    func poll() async {
        guard polling else { return }
        await request { session, address, _ in session.syncApprovalPoll(address: address) }
    }

    /// Codes match or Codes differ (SYN-05.5): only here does a side act.
    func answer(match: Bool) async {
        guard case .compare = step else { return }
        await request { session, address, _ in session.syncApprovalAnswer(address: address, codesMatch: match) }
    }

    /// The account unlock: the password from Rust's field (SYN-06.11 step 6,
    /// SYN-06.12). A refusal (fewer than 8 characters, before anything is
    /// sent; MSG-ACCOUNT-RESTORE-FAILED) leaves the request for another try.
    func unlock() async {
        await serial { [self] in
            let (session, address, typed) = (session, address, typed)
            let shown = await Task.detached { session.syncFinishAccount(address: address, typed: typed) }.value
            clearTyped()
            apply(shown)
        }
    }

    /// Cancel and Escape: the sheet is left. They do nothing on the kit and
    /// while Create Account runs (R3-1).
    func cancel() {
        guard step != .kit, !(step == .signUp && busy) else { return }
        leave()
    }

    /// Cancel, Escape, closing the settings window, a lock of everything, a
    /// quit (R2-3, R3-1, R3-3): what was typed is wiped and a kit shown is
    /// dropped (it stays due); after the call that runs, the request ends on
    /// both Macs, with the address read then (the kit's own path learns it
    /// late); the bridge does nothing when no request is there.
    func leave() {
        gone = true
        kit = nil
        clearTyped()
        code = nil
        let (session, before) = (session, last)
        last = Task { [self] in
            await before?.value
            let address = address
            await Task.detached { session.syncApprovalCancel(address: address) }.value
        }
        close()
    }

    /// A message's button (SyncAlertCard's, by the card's id): Sign In on
    /// MSG-SYNC-SIGNED-OUT makes this the new Mac's sheet (e16-s8-account);
    /// Cancel closes it; OK goes back to the step, or the sheet closes.
    func messageDone(_ button: String = "OK") {
        let after = afterMessage
        afterMessage = nil
        switch button {
        case "Sign In":
            approving = false
            code = nil
            step = .choice
        case "Cancel":
            cancel()
        default:
            if let after { step = after } else { close() }
        }
    }

    /// The request's answer, as the sheets show it. After the sheet was left
    /// it changes nothing here (LD-220: no late code is held); the page reads
    /// the account again (R3-3).
    func apply(_ shown: SyncApproval) {
        guard !gone else { return close() }
        switch shown {
        case .code(let code, let left):
            self.code = code
            leftMs = left
            step = .addMac
        case .waiting(let left):
            leftMs = left
            // R2-2: the new Mac's own card; the approving Mac keeps Add a Mac.
            if !approving { step = .waiting }
        case .compare(let digits, let left):
            code = nil
            leftMs = left
            step = .compare(digits)
        case .password:
            step = .unlock
        case .done:
            finish()
        case .ended(let message):
            code = nil
            clearTyped()
            show(message, then: nil)
        case .refused(let message):
            // R2-5: by its card's id; the step stays for another try, and
            // Add a Mac, which has nothing to try again, closes.
            show(message, then: step == .addMac ? nil : step)
        }
    }

    /// Every call that reaches the request waits for the one before; none
    /// starts once the sheet was left (R3-3). The sheet is busy from the
    /// call on, also while it waits for the chain (R5-5).
    func serial(_ work: @escaping @MainActor () async -> Void) async {
        let before = last
        busy = true
        let next = Task { @MainActor in
            await before?.value
            guard !gone else { return }
            busy = true
            started += 1
            await work()
            busy = false
        }
        last = next
        await next.value
    }

    private func request(_ call: @escaping @Sendable (Session, String, AccountTyped) -> SyncApproval) async {
        await serial { [self] in
            let (session, address, typed) = (session, address, typed)
            apply(await Task.detached { call(session, address, typed) }.value)
        }
    }

    private func show(_ message: SyncMessage, then: Step?) {
        afterMessage = then
        step = .message(message)
    }

    private func finish() {
        clearTyped()
        code = nil
        close()
    }

    /// The fields' and slots' text goes from Rust, and the fields are made
    /// again empty (Cancel, a closed sheet, a lock, a quit, R2-3).
    private func clearTyped() {
        typed.clear()
        hasCode = false
        hasKit = false
        shown = nil
        passwordLength = 0
        repeatLength = 0
        check = SyncPasswordCheck(rating: nil, longEnough: false, matches: false)
        turn += 1
    }
}
