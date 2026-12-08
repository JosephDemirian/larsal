import AppKit
import Foundation
import SafariServices

/// Larsal's Safari app extension (INT-01.12, INT-01.13; story E7-S7e, B7).
/// Safari hands it each native message of Larsal's Safari web extension
/// (`browser.runtime.sendNativeMessage`, read from `SFExtensionMessageKey`):
/// the frame's JSON text, which it copies unchanged into one socket frame to
/// Larsal's `bridge.sock` in the app group's folder, and it completes the
/// request with Larsal's one reply frame, unchanged. It never parses either,
/// and keeps nothing between requests: no stored property, no static
/// variable, a new connection for each request (Larsal finds Safari sessions
/// by `sid`, INT-01.14), closed before the request completes, and no log line.
nonisolated final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let message = (context.inputItems.first as? NSExtensionItem)?.userInfo?[SFExtensionMessageKey]
        let reply = NSExtensionItem()
        reply.userInfo = [SFExtensionMessageKey: SafariRelay.relay(message)]
        context.completeRequest(returningItems: [reply], completionHandler: nil)
    }
}

/// The relay of one message (INT-01.13) with its bounds, and the three plain
/// errors it answers itself, with the same bytes as larsal-bridge (INT-01.5):
/// 43 for a message over [`maxFrame`] (INT-01.3: nothing is sent), and 44 or
/// 45 whenever Larsal is not reachable.
nonisolated enum SafariRelay {
    /// The largest frame either way: JSON bytes after the 4-byte length (INT-01.3).
    static let maxFrame = 1_048_576
    /// One try to reach Larsal's socket, in milliseconds (INT-01.5).
    static let connectWait = 1_000
    /// The longest wait for Larsal's reply, in milliseconds: the longest a
    /// request may wait for the user (INT-04.18's passkey limit; the connect
    /// dialog's 120 s, INT-01.45). Safari's own limit is V-INT01-2.
    static let replyWait = 600_000

    /// The reply to `message`: Larsal's reply frame as text, unchanged; 43
    /// when the message is over [`maxFrame`]; 44 or 45 when it is not the
    /// frame's text, or Larsal does not take it, closes the connection early,
    /// sends a frame of 0 or over [`maxFrame`] bytes or no UTF-8, or does not
    /// answer within [`replyWait`].
    ///
    /// Where Larsal is found is read for each request, never kept: the
    /// launch's `environment`, the `team` this extension is signed with, the
    /// app group's `container` (INT-01.13) and the `running` app lookup of
    /// INT-01.5. A test passes stand-ins for the last two (R2-3), so it never
    /// asks for a real group container.
    static func relay(
        _ message: Any?, environment: [String: String] = ProcessInfo.processInfo.environment,
        team: String? = Signing.teamID(), container: (String) -> URL? = Signing.container,
        running: (String) -> Bool = SafariRelay.running
    ) -> String {
        guard let text = message as? String else { return unreachable(environment: environment, running: running) }
        let body = Array(text.utf8)
        guard body.count <= maxFrame else { return plain(43) }
        guard let folder = Signing.groupFolder(team: team, environment: environment, container: container),
            let link = open(URL(fileURLWithPath: folder).appending(path: "bridge.sock").path)
        else { return unreachable(environment: environment, running: running) }
        defer { Darwin.close(link) }
        let deadline = now() + UInt64(replyWait) * 1_000_000
        let prefix = withUnsafeBytes(of: UInt32(body.count).littleEndian) { Array($0) }
        guard send(prefix + body, to: link, until: deadline),
            let head = receive(4, from: link, until: deadline),
            case let length = head.withUnsafeBytes({ $0.loadUnaligned(as: UInt32.self) }),
            case let count = Int(UInt32(littleEndian: length)), (1...maxFrame).contains(count),
            let reply = receive(count, from: link, until: deadline)
        else { return unreachable(environment: environment, running: running) }
        guard let answer = String(bytes: reply, encoding: .utf8), Array(answer.utf8) == reply else {
            return unreachable(environment: environment, running: running)
        }
        return answer
    }

    /// INT-01.5: 45 when Larsal runs for this user, else 44. A Debug launch
    /// started by a test asks Larsal's single-instance socket in its instance
    /// folder (APP-09.7), as larsal-bridge does there; any other launch asks
    /// `running` for an app with Larsal's bundle id.
    static func unreachable(environment: [String: String], running: (String) -> Bool) -> String {
        if let instance = Signing.testInstance(environment) {
            let socket = instance.appending(path: "app.larsal.desktop-debug.sock").path
            guard let link = open(socket) else { return plain(44) }
            Darwin.close(link)
            return plain(45)
        }
        #if DEBUG
            let larsal = "app.larsal.desktop.debug"
        #else
            let larsal = "app.larsal.desktop"
        #endif
        return plain(running(larsal) ? 45 : 44)
    }

    /// Whether an app with the bundle id `larsal` runs for this user.
    static func running(_ larsal: String) -> Bool {
        !NSRunningApplication.runningApplications(withBundleIdentifier: larsal).isEmpty
    }

    /// A plain error of INT-01.40.
    static func plain(_ number: Int) -> String { "{\"type\":\"error\",\"error\":\(number)}" }

    /// The uptime clock, in nanoseconds.
    static func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }

    /// A new non-blocking connection to the socket at `path` within
    /// [`connectWait`]; `nil` when Larsal does not take it.
    static func open(_ path: String) -> Int32? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let name = Array(path.utf8)
        guard name.count < MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: name) }
        let link = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard link >= 0 else { return nil }
        var flag: Int32 = 1
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connected =
            setsockopt(link, SOL_SOCKET, SO_NOSIGPIPE, &flag, socklen_t(MemoryLayout<Int32>.size)) == 0
            && fcntl(link, F_SETFL, fcntl(link, F_GETFL) | O_NONBLOCK) == 0
            && (withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(link, $0, size) }
            } == 0
                || ((errno == EINPROGRESS || errno == EAGAIN)
                    && wait(link, POLLOUT, until: now() + UInt64(connectWait) * 1_000_000) && failure(link) == 0))
        if connected { return link }
        Darwin.close(link)
        return nil
    }

    /// The socket's pending error after a connect.
    static func failure(_ link: Int32) -> Int32 {
        var error: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        return getsockopt(link, SOL_SOCKET, SO_ERROR, &error, &size) == 0 ? error : -1
    }

    /// Waits until `link` is ready for `events` or the `deadline` passes.
    static func wait(_ link: Int32, _ events: Int32, until deadline: UInt64) -> Bool {
        var entry = pollfd(fd: link, events: Int16(events), revents: 0)
        while true {
            let left = deadline > now() ? Int32(clamping: (deadline - now()) / 1_000_000) : 0
            let ready = poll(&entry, 1, left)
            if ready > 0 { return true }
            if ready == 0 || errno != EINTR { return false }
        }
    }

    /// Writes all of `bytes` before the `deadline`.
    static func send(_ bytes: [UInt8], to link: Int32, until deadline: UInt64) -> Bool {
        var sent = 0
        while sent < bytes.count {
            let wrote = bytes.withUnsafeBytes { all in
                all.baseAddress.map { Darwin.write(link, $0 + sent, all.count - sent) } ?? -1
            }
            if wrote > 0 {
                sent += wrote
            } else if wrote < 0 && (errno == EAGAIN || errno == EINTR) {
                guard wait(link, POLLOUT, until: deadline) else { return false }
            } else {
                return false
            }
        }
        return true
    }

    /// Reads exactly `count` bytes before the `deadline`; `nil` when the
    /// stream ends first.
    static func receive(_ count: Int, from link: Int32, until deadline: UInt64) -> [UInt8]? {
        var bytes = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let read = bytes.withUnsafeMutableBytes { all in
                all.baseAddress.map { Darwin.read(link, $0 + got, all.count - got) } ?? -1
            }
            if read > 0 {
                got += read
            } else if read < 0 && (errno == EAGAIN || errno == EINTR) {
                guard wait(link, POLLIN, until: deadline) else { return nil }
            } else {
                return nil
            }
        }
        return bytes
    }
}
