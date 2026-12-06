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
        var problems: [String] = []
        var release: [String] = []
        for (id, object) in objects where object["isa"] as? String == "XCBuildConfiguration" {
            let place = "\(owners[id] ?? "no list") \(object["name"] as? String ?? "")"
            let settings = object["buildSettings"] as? [String: Any] ?? [:]
            if object["baseConfigurationReference"] != nil || settings["INFOPLIST_PREPROCESS"] != nil {
                problems.append("APP-09.25-a: \(place) takes Info.plist keys from a base file or the preprocessor")
            }
            guard let file = settings["INFOPLIST_FILE"] as? String else { continue }
            if place == "Larsal Release" {
                release.append(file)
            } else {
                problems.append("APP-09.25-a: \(place) names an Info.plist; only a release build declares the scheme")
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

    @Test("APP-09.25-a: the Debug Larsal.app and LarsalTests.xctest of this build declare no URL types")
    func debugBundlesDeclareNoScheme() throws {
        let products = try #require(Bundle.allBundles.first { $0.bundleURL.pathExtension == "xctest" })
            .bundleURL.deletingLastPathComponent()
        for bundle in ["Larsal.app", "LarsalTests.xctest"] {
            let data = try Data(contentsOf: products.appending(path: "\(bundle)/Contents/Info.plist"))
            let info = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            #expect(info?["CFBundleIdentifier"] != nil, "\(bundle)'s Info.plist is read")
            #expect(info?["CFBundleURLTypes"] == nil, "APP-09.25-a: the Debug \(bundle) declares a URL scheme")
        }
    }
}
