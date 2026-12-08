// WebKit's side of the Safari tests (story E7-S7e; INT-11.43, INT-01.13). test_safari.py compiles this
// file with Larsal's own app extension sources (macos/LarsalSafari/SafariWebExtensionHandler.swift and
// Signing.swift, a Debug build: -D DEBUG) and runs it inside the driver's sandbox. It holds one WKWebView
// with a non-persistent data store in a window that is never ordered front (rule 10): no Dock icon, no
// focus, no Safari. Every page it loads comes from the test's server on 127.0.0.1 at PORT: any other
// navigation is refused, and the server's pages allow loads from their own origin only (default-src
// 'self'). Each page gets the test's stand-in for the extension APIs (its user
// script); `browser.runtime.sendNativeMessage` reaches the real SafariWebExtensionHandler class in this
// process, as Safari hands a message to the app extension: an NSExtensionContext whose one input item
// holds the message under SFExtensionMessageKey. The handler finds its socket folder as in a test launch
// (LARSAL_TEST_INSTANCE_DIR).
//
// Usage: webkit_safari USER_SCRIPT PORT. One JSON command per line on standard input, one JSON
// answer per line on standard output, with the command's "id":
//   {"cmd":"handle","message":M}      the handler with a test request holding M: {"reply": text or null}
//   {"cmd":"group","team":T,"environment":E}  Signing.groupFolder with a recording containerURL stand-in:
//                                      {"folder": path or null, "asked": [group names]}
//   {"cmd":"relay","message":M,"environment":E,"team":T,"folder":F,"running":B}  SafariRelay.relay as a
//                                      launch with environment E: the group container lookup gives F, the
//                                      running-app lookup B; each records what it was asked (R2-3):
//                                      {"reply": text, "asked": [group names], "looked": [bundle ids]}
//   {"cmd":"connect","family":F,"host":H,"port":P}  one connection of this process to H:P (F "inet" or
//                                      "inet6") or to the unix socket at H (F "unix"), as its sandbox lets
//                                      it (R2-6): {"result": "made", "refused" (EPERM, EACCES) or "error N"}
//   {"cmd":"load","url":U}            loads U in the main frame: {"loaded": U}
//   {"cmd":"eval","frame":F,"js":J}    J as an async function body in frame F ("main" or a page path a
//                                      frame registered): {"value": its JSON value}
//   {"cmd":"appearance","dark":B}     the web view's appearance (prefers-color-scheme)
//   {"cmd":"shot","rect":[x,y,w,h]}   a PNG of that part of the web view, base64: {"png": ...}
// The first line is {"ready":true,"pid":P,"webkit":WebKit.framework's CFBundleVersion}.
// Events: {"event":"native","n":count} after each native message's reply; {"event":"refused","url":U} for a
// navigation away from the test's server. An error: {"error": text}.
import AppKit
import Foundation
import SafariServices
import WebKit

/// One request as Safari hands it to the app extension: its one input item holds `message` under
/// SFExtensionMessageKey. The items the handler completes the request with go to `done`.
nonisolated final class TestRequest: NSExtensionContext, @unchecked Sendable {
    let message: Any?
    let done: @Sendable (String?, Int) -> Void

    init(message: Any?, done: @escaping @Sendable (String?, Int) -> Void) {
        self.message = message
        self.done = done
        super.init()
    }

    override var inputItems: [Any] {
        let item = NSExtensionItem()
        if let message { item.userInfo = [SFExtensionMessageKey: message] }
        return [item]
    }

    override func completeRequest(returningItems items: [Any]?, completionHandler: (@Sendable (Bool) -> Void)?) {
        let reply = (items?.first as? NSExtensionItem)?.userInfo?[SFExtensionMessageKey] as? String
        done(reply, items?.count ?? 0)
        completionHandler?(true)
    }
}

/// Calls the real handler class off the main thread, as Safari does, and gives its reply.
nonisolated func relay(_ message: Any?) async -> (String?, Int) {
    let box = UncheckedMessage(value: message)
    return await withCheckedContinuation { (next: CheckedContinuation<(String?, Int), Never>) in
        DispatchQueue.global().async {
            let request = TestRequest(message: box.value) { next.resume(returning: ($0, $1)) }
            SafariWebExtensionHandler().beginRequest(with: request)
        }
    }
}

nonisolated struct UncheckedMessage: @unchecked Sendable { let value: Any? }

func say(_ object: [String: Any]) {
    let data = (try? JSONSerialization.data(withJSONObject: object, options: [.fragmentsAllowed])) ?? Data("{}".utf8)
    FileHandle.standardOutput.write(data + Data("\n".utf8))
}

/// JSON-safe: what callAsyncJavaScript gives, as JSONSerialization takes it.
func plain(_ value: Any?) -> Any {
    guard let value else { return NSNull() }
    if value is NSNull || value is String || value is NSNumber { return value }
    if let list = value as? [Any] { return list.map(plain) }
    if let map = value as? [String: Any] { return map.mapValues(plain) }
    return String(describing: value)
}

final class Pages: NSObject, WKNavigationDelegate, WKScriptMessageHandler, WKScriptMessageHandlerWithReply {
    var web: WKWebView!
    var window: NSWindow!
    var frames: [String: WKFrameInfo] = [:]
    var loading: [(Int, String)] = []
    var natives = 0
    var port = 0

    func start(script: String, port: Int) {
        self.port = port
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let content = config.userContentController
        content.addUserScript(WKUserScript(source: script, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        content.add(self, name: "frame")
        content.addScriptMessageHandler(self, contentWorld: .page, name: "native")
        web = WKWebView(frame: NSRect(x: 0, y: 0, width: 1400, height: 1000), configuration: config)
        web.navigationDelegate = self
        // Rule 10: a borderless window far off every screen, never ordered front, never key.
        window = NSWindow(
            contentRect: NSRect(x: -30000, y: -30000, width: 1400, height: 1000), styleMask: [.borderless],
            backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = web
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        if let path = message.body as? String { frames[path] = message.frameInfo }
    }

    func userContentController(
        _ controller: WKUserContentController, didReceive message: WKScriptMessage
    ) async -> (Any?, String?) {
        let (reply, _) = await relay(message.body)
        natives += 1
        say(["event": "native", "n": natives])
        return (reply, nil)
    }

    /// Rule 7: a frame goes only to the test's server (or about:, data: and blob:).
    func webView(
        _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        let url = action.request.url
        let ours = url?.scheme == "http" && url?.host == "127.0.0.1" && url?.port == port
        if ours || ["about", "data", "blob"].contains(url?.scheme ?? "") { return decisionHandler(.allow) }
        say(["event": "refused", "url": url?.absoluteString ?? ""])
        decisionHandler(.cancel)
    }

    /// WebKit wraps each CryptoKey that IndexedDB keeps (idkey.js) with a master key, and by default reads and
    /// writes that key in the login keychain. Safari gives an extension its own; the harness gives a fixed
    /// demo key, so no keychain is ever asked (WKNavigationDelegatePrivate).
    @objc(_webCryptoMasterKeyForWebView:completionHandler:)
    func webCryptoMasterKey(_ webView: WKWebView, completionHandler: @escaping (Data?) -> Void) {
        completionHandler(Data(repeating: 0x4C, count: 16))
    }

    @objc(_webCryptoMasterKeyForWebView:)
    func webCryptoMasterKey(_ webView: WKWebView) -> Data { Data(repeating: 0x4C, count: 16) }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let done = loading
        loading = []
        for (id, url) in done { say(["id": id, "loaded": url]) }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        fail(error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        fail(error)
    }

    func fail(_ error: Error) {
        let done = loading
        loading = []
        for (id, _) in done { say(["id": id, "error": "load: \(error.localizedDescription)"]) }
    }

    func run(_ line: String) {
        guard let data = line.data(using: .utf8),
            let command = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
            let id = command["id"] as? Int, let name = command["cmd"] as? String
        else { return say(["error": "bad command: \(line)"]) }
        switch name {
        case "handle":
            let message = UncheckedMessage(value: command["message"])
            Task {
                let (reply, items) = await relay(message.value)
                say(["id": id, "reply": reply as Any? ?? NSNull(), "items": items])
            }
        case "load":
            let url = command["url"] as? String ?? ""
            guard let address = URL(string: url) else { return say(["id": id, "error": "no url"]) }
            frames = [:]
            loading.append((id, url))
            web.load(URLRequest(url: address))
        case "eval":
            evaluate(id, command["js"] as? String ?? "", command["frame"] as? String ?? "main")
        case "group":
            // LD-332 (3), F-258: Signing.groupFolder with a recording stand-in for containerURL.
            var asked: [String] = []
            let environment = command["environment"] as? [String: String] ?? [:]
            let folder = Signing.groupFolder(team: command["team"] as? String, environment: environment) {
                asked.append($0)
                return URL(fileURLWithPath: "/containers/\($0)")
            }
            say(["id": id, "folder": folder as Any? ?? NSNull(), "asked": asked])
        case "relay":
            // R2-3: the relay in a launch not started by a test, with stand-ins for the group container and
            // the running-app lookup, so the real ones are never asked.
            var asked: [String] = []
            var looked: [String] = []
            let folder = command["folder"] as? String
            let runs = command["running"] as? Bool == true
            let reply = SafariRelay.relay(
                command["message"], environment: command["environment"] as? [String: String] ?? [:],
                team: command["team"] as? String,
                container: { name in
                    asked.append(name)
                    return folder.map { URL(fileURLWithPath: $0) }
                },
                running: { bundle in
                    looked.append(bundle)
                    return runs
                })
            say(["id": id, "reply": reply, "asked": asked, "looked": looked])
        case "connect":
            say(["id": id, "result": connectOnce(command)])
        case "appearance":
            web.appearance = NSAppearance(named: command["dark"] as? Bool == true ? .darkAqua : .aqua)
            say(["id": id, "dark": command["dark"] as Any? ?? false])
        case "shot":
            shot(id, command["rect"] as? [Double] ?? [])
        default:
            say(["id": id, "error": "unknown command \(name)"])
        }
    }

    func evaluate(_ id: Int, _ js: String, _ frame: String) {
        let info = frame == "main" ? nil : frames[frame]
        if frame != "main" && info == nil { return say(["id": id, "error": "no frame \(frame)"]) }
        web.callAsyncJavaScript(js, arguments: [:], in: info, in: .page) { result in
            switch result {
            case .success(let value): say(["id": id, "value": plain(value)])
            case .failure(let error): say(["id": id, "error": "js: \(error)"])
            }
        }
    }

    func shot(_ id: Int, _ rect: [Double]) {
        guard rect.count == 4 else { return say(["id": id, "error": "rect"]) }
        let config = WKSnapshotConfiguration()
        config.rect = NSRect(x: rect[0], y: rect[1], width: rect[2], height: rect[3])
        config.afterScreenUpdates = true
        web.takeSnapshot(with: config) { image, error in
            guard let image, let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil),
                let png = NSBitmapImageRep(cgImage: cg).representation(using: .png, properties: [:])
            else { return say(["id": id, "error": "shot: \(String(describing: error))"]) }
            say(["id": id, "png": png.base64EncodedString(), "size": [cg.width, cg.height]])
        }
    }
}

/// R2-6: one connection of this process, as its sandbox lets it; closed at once.
func connectOnce(_ command: [String: Any]) -> String {
    let family = command["family"] as? String ?? ""
    let host = command["host"] as? String ?? ""
    if family == "unix" {
        guard let link = SafariRelay.open(host) else { return "refused" }
        Darwin.close(link)
        return "made"
    }
    let port = in_port_t(UInt16(command["port"] as? Int ?? 0).bigEndian)
    let domain = family == "inet6" ? AF_INET6 : AF_INET
    let link = socket(domain, SOCK_STREAM, 0)
    guard link >= 0 else { return "error \(errno)" }
    defer { Darwin.close(link) }
    var made: Int32
    if domain == AF_INET {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else { return "error host" }
        let size = socklen_t(address.sin_len)
        made = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(link, $0, size) }
        }
    } else {
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = port
        guard inet_pton(AF_INET6, host, &address.sin6_addr) == 1 else { return "error host" }
        let size = socklen_t(address.sin6_len)
        made = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(link, $0, size) }
        }
    }
    if made == 0 { return "made" }
    return errno == EPERM || errno == EACCES ? "refused" : "error \(errno)"
}

@main
struct Harness {
    static func main() {
        let arguments = CommandLine.arguments
        guard arguments.count == 3, let script = try? String(contentsOfFile: arguments[1], encoding: .utf8),
            let port = Int(arguments[2])
        else {
            say(["error": "usage: webkit_safari USER_SCRIPT PORT"])
            exit(2)
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)  // no Dock icon, never frontmost
        let pages = Pages()
        pages.start(script: script, port: port)
        let webkit = Bundle(for: WKWebView.self).infoDictionary?["CFBundleVersion"] as? String ?? ""
        say(["ready": true, "pid": Int(getpid()), "webkit": webkit])
        Thread.detachNewThread {
            while let line = readLine() {
                DispatchQueue.main.async { MainActor.assumeIsolated { pages.run(line) } }
            }
            DispatchQueue.main.async { exit(0) }
        }
        app.run()
    }
}
