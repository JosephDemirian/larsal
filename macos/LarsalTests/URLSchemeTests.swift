import AppKit
import Foundation
import LarsalCore
import Testing

/// APP-09.25-a's project half (E7-S6b): read from the project file and the
/// plist it names, never from a built Release bundle. No Release build is
/// made on this Mac, because its build registers the bundle, and so the
/// scheme, with LaunchServices.
enum ReleaseScheme {
    /// Each way `project` (project.pbxproj's bytes) breaks APP-09.25, each
    /// naming the rule; `plist` reads a file the project names (from macos/).
    static func problems(project: Data, plist: (String) throws -> Data) throws -> [String] {
        let root = try PropertyListSerialization.propertyList(from: project, format: nil) as? [String: Any]
        let objects = root?["objects"] as? [String: [String: Any]] ?? [:]
        // Each configuration's owner: its target's name, or the project.
        var owners: [String: String] = [:]
        for object in objects.values {
            let list = objects[object["buildConfigurationList"] as? String ?? ""]
            for id in list?["buildConfigurations"] as? [String] ?? [] {
                owners[id] = object["name"] as? String ?? "the project"
            }
        }
        var problems = phaseProblems(objects)
        var release: [String] = []
        for (id, object) in objects where object["isa"] as? String == "XCBuildConfiguration" {
            let place = "\(owners[id] ?? "no list") \(object["name"] as? String ?? "")"
            // F-1110: every key starting with baseConfigurationReference is a base file.
            if object.keys.contains(where: { $0.hasPrefix("baseConfigurationReference") }) {
                problems.append("APP-09.25-a: \(place) takes build settings from a base file")
            }
            for (key, value) in object["buildSettings"] as? [String: Any] ?? [:] where key.hasPrefix("INFOPLIST_") {
                if place == "Larsal Release" && key == "INFOPLIST_FILE", let file = value as? String {
                    release.append(file)
                } else {
                    problems += try plistProblem(key, value, plist).map { ["APP-09.25-a: \(place) \($0)"] } ?? []
                }
            }
        }
        guard release.count == 1 else {
            return problems.sorted() + ["APP-09.25-a: Larsal's Release configuration names no plist with the scheme"]
        }
        let entry: [String: Any] = [
            "CFBundleTypeRole": "Viewer", "CFBundleURLName": "app.larsal.desktop",
            "CFBundleURLSchemes": ["app.larsal.desktop"],
        ]
        let found = try PropertyListSerialization.propertyList(from: plist(release[0]), format: nil) as? NSDictionary
        if (found?["CFBundleURLTypes"] as? NSArray)?.isEqual(to: [entry]) != true {
            problems.append("APP-09.25-a: the Release plist's URL types are not the one scheme app.larsal.desktop")
        }
        return problems.sorted()
    }

    /// F-1110 (E7-S7e): a build phase that writes an Info.plist would pass every key the
    /// configurations hold.
    static func phaseProblems(_ objects: [String: [String: Any]]) -> [String] {
        var problems: [String] = []
        for phase in objects.values where phase["isa"] as? String == "PBXShellScriptBuildPhase" {
            let script = phase["shellScript"] as? String ?? ""
            for word in ["Info.plist", "INFOPLIST_PATH", "PlistBuddy", "CFBundleURLTypes"] where script.contains(word) {
                problems.append("APP-09.25-a: the build phase \(phase["name"] as? String ?? "") names \(word)")
            }
        }
        return problems
    }

    /// F-1110: a conditional key (`INFOPLIST_FILE[sdk=macosx*]`, `[arch=…]`) counts as the plain one;
    /// any other configuration's plist, the Safari app extension's among them (E7-S7e), is read and
    /// declares no URL type.
    static func plistProblem(_ key: String, _ value: Any, _ plist: (String) throws -> Data) throws -> String? {
        switch key.prefix(while: { $0 != "[" }) {
        case "INFOPLIST_PREPROCESS":
            return "runs the preprocessor over Info.plist (\(key))"
        case "INFOPLIST_FILE":
            guard let file = value as? String,
                let other = try PropertyListSerialization.propertyList(from: plist(file), format: nil) as? NSDictionary,
                other["CFBundleURLTypes"] == nil
            else { return "names \(value) (\(key)); only Larsal's Release declares a URL type" }
            return nil
        default:
            return nil
        }
    }
}

/// E7-S6b (APP-09.25, LD-557): the Open Larsal URL at the app delegate, and
/// the scheme in the Release configuration only. Each delegate is made over
/// a test session (never `Session.shared()`, the guarded tool's limit 36),
/// its bring to front counts, and only its URL-open method is called, never
/// a launch method.
@MainActor
@Suite(.serialized)
struct URLSchemeTests {
    /// How often a delegate brought Larsal to the front.
    final class Fronts {
        var count = 0
    }

    /// A delegate whose launch has ended (`early` is nil), unless `launching`.
    func delegate(_ fronts: Fronts, launching: Bool = false) -> AppDelegate {
        let delegate = AppDelegate(window: MainWindowModel(session: Session())) { fronts.count += 1 }
        if !launching { delegate.early = nil }
        return delegate
    }

    /// A demo vault in a folder of the test's private temp folder, never
    /// under /tmp/spec-app09.
    func demoVault(_ name: String) throws -> URL {
        let folder = ParityDemo.temporaryDirectory.appending(path: "e7s6b-\(name)-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let vault = folder.appending(path: "Personal.larsalvault")
        try FileManager.default.copyItem(
            at: ParityDemo.root.appending(path: "testdata/option-a-personal.larsalvault"), to: vault)
        return vault
    }

    @Test("APP-09.25-b: the delegate brings Larsal to the front once for open, never for the 11 other forms")
    func delegateOpensOnlyTheOpenURL() async throws {
        let fronts = Fronts()
        let app = delegate(fronts)
        app.application(NSApplication.shared, open: [URL(string: "app.larsal.desktop://open")!])
        #expect(fronts.count == 1, "APP-09.25-b: the app delegate hands app.larsal.desktop://open to URLOpen.handle")
        let once = fronts.count
        let vault = try demoVault("b")
        defer { try? FileManager.default.removeItem(at: vault.deletingLastPathComponent()) }
        for url in PlatformTests.otherForms.map({ URL(string: $0)! }) + [vault] {
            app.application(NSApplication.shared, open: [url])
        }
        await app.window.opening?.value
        #expect(fronts.count == once, "APP-09.25-b: every other form calls the activation seam zero times")
    }

    @Test("APP-09.23, APP-09.25: a file URL opens as a file: kept until the launch ends, opened by the window after")
    func fileURLOpensAsAFile() async throws {
        let fronts = Fronts()
        let vault = try demoVault("file")
        defer { try? FileManager.default.removeItem(at: vault.deletingLastPathComponent()) }
        let launching = delegate(fronts, launching: true)
        launching.application(NSApplication.shared, open: [vault])
        #expect(launching.early == [vault.path(percentEncoded: false)], "APP-09.23: a file waits for the launch's end")
        let app = delegate(fronts)
        app.application(NSApplication.shared, open: [vault])
        await app.window.opening?.value
        #expect(app.window.vaults.map(\.name) == ["Personal"], "APP-09.23: after the launch the window opens the file")
        #expect(fronts.count == 0, "APP-09.25: a file URL never brings Larsal to the front")
    }

    @Test("APP-09.25, APP-09.21: Open Larsal before the launch ends waits for step 13; other forms are dropped")
    func earlyOpenWaitsForTheLaunch() {
        let fronts = Fronts()
        let launching = delegate(fronts, launching: true)
        for text in PlatformTests.otherForms {
            launching.application(NSApplication.shared, open: [URL(string: text)!])
        }
        #expect(!launching.frontAfterLaunch, "APP-09.25: another form before the launch ends is dropped")
        launching.application(NSApplication.shared, open: [URL(string: "app.larsal.desktop://open")!])
        #expect(launching.frontAfterLaunch, "APP-09.25: Open Larsal is kept for after APP-09.21's step 13")
        #expect(fronts.count == 0, "APP-09.25: nothing comes to the front before the launch ends")
        #expect(launching.early == [], "APP-09.23: no file was asked for")
    }

    @Test("APP-09.25-a: only Larsal's Release configuration names a plist, and it declares the one scheme")
    func onlyReleaseDeclaresTheScheme() throws {
        let macos = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appending(path: "..")
            .standardizedFileURL
        let project = try Data(contentsOf: macos.appending(path: "Larsal.xcodeproj/project.pbxproj"))
        let problems = try ReleaseScheme.problems(project: project) { try Data(contentsOf: macos.appending(path: $0)) }
        #expect(problems.isEmpty, "\(problems)")
    }

    @Test("F-1110: a conditional key, a base file reference or a phase that writes Info.plist is found")
    func everyOtherWayToTheSchemeIsFound() throws {
        let macos = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appending(path: "..")
            .standardizedFileURL
        let text = try String(contentsOf: macos.appending(path: "Larsal.xcodeproj/project.pbxproj"), encoding: .utf8)
        let read = { (file: String) throws -> Data in try Data(contentsOf: macos.appending(path: file)) }
        let debug = "PRODUCT_BUNDLE_IDENTIFIER = app.larsal.desktop.debug; "
        // Checker 1's input and the others F-1110 names, each in a copy of this project.
        let ways = [
            (debug, debug + "\"INFOPLIST_FILE[sdk=macosx*]\" = LarsalRelease.plist; "),
            (debug, debug + "\"INFOPLIST_PREPROCESS[arch=arm64]\" = YES; "),
            ("isa = XCBuildConfiguration;", "isa = XCBuildConfiguration; baseConfigurationReferenceAnchor = X;"),
        ]
        for (old, new) in ways {
            #expect(text.contains(old), "the project still holds \(old)")
            let changed = Data(text.replacingOccurrences(of: old, with: new).utf8)
            #expect(try !ReleaseScheme.problems(project: changed, plist: read).isEmpty, "not found: \(new)")
        }
        // R2-7 (C1-07): each word a phase must not name has a copy of its own, a phase line that names that
        // word alone, found by that word only.
        let phase = "set -e\\nout="
        let lines = [
            "Info.plist": "cp x \\\"$TARGET_BUILD_DIR/Larsal.app/Contents/Info.plist\\\"",
            "INFOPLIST_PATH": "cp x \\\"$TARGET_BUILD_DIR/$INFOPLIST_PATH\\\"",
            "PlistBuddy": "/usr/libexec/PlistBuddy -c x y",
            "CFBundleURLTypes": "defaults write x CFBundleURLTypes -array",
        ]
        #expect(text.components(separatedBy: phase).count == 2, "the Safari package phase starts with \(phase)")
        for (word, line) in lines {
            let changed = Data(text.replacingOccurrences(of: phase, with: "set -e\\n\(line)\\nout=").utf8)
            let found = try ReleaseScheme.problems(project: changed, plist: read)
            #expect(found == ["APP-09.25-a: the build phase Safari package names \(word)"], "\(word): \(found)")
        }
    }

    @Test("APP-09.25-a: the Debug Larsal.app, its Safari app extension and LarsalTests.xctest declare no URL types")
    func debugBundlesDeclareNoScheme() throws {
        let products = try #require(Bundle.allBundles.first { $0.bundleURL.pathExtension == "xctest" })
            .bundleURL.deletingLastPathComponent()
        for bundle in ["Larsal.app", "LarsalSafari.appex", "LarsalTests.xctest"] {
            let data = try Data(contentsOf: products.appending(path: "\(bundle)/Contents/Info.plist"))
            let info = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            #expect(info?["CFBundleIdentifier"] != nil, "\(bundle)'s Info.plist is read")
            #expect(info?["CFBundleURLTypes"] == nil, "APP-09.25-a: the Debug \(bundle) declares a URL scheme")
        }
    }
}
