import Foundation
import LarsalCore
import Security
import Testing

/// E7-S7e (INT-01.12, INT-01.13, B7; LD-332 (3)): the Safari app extension
/// this build made, read from its files and its code signature (nothing is
/// launched or registered), where an install build puts it, and the F-258
/// seam of the app group's folder. Only an install build (Release, as
/// scripts/repro-build.sh makes it) puts the app extension into
/// Larsal.app/Contents/PlugIns: the Debug Larsal.app that tests launch holds
/// none, so a test launch has nothing to register (the lead's ruling L1,
/// LD-1150). The relay itself is tested by calling the handler with a test
/// request and a test socket folder (extension/test/test_safari.py).
struct SafariExtensionTests {
    /// This build's products folder (LarsalTests.xctest's own).
    func products() throws -> URL {
        try #require(Bundle.allBundles.first { $0.bundleURL.pathExtension == "xctest" }).bundleURL
            .deletingLastPathComponent()
    }

    /// macos/, read from this file's place in the source tree.
    func macos() -> URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().appending(path: "..").standardizedFileURL
    }

    /// The objects of macos/Larsal.xcodeproj/project.pbxproj.
    func projectObjects() throws -> [String: [String: Any]] {
        let project = try Data(contentsOf: macos().appending(path: "Larsal.xcodeproj/project.pbxproj"))
        let root = try PropertyListSerialization.propertyList(from: project, format: nil) as? [String: Any]
        return root?["objects"] as? [String: [String: Any]] ?? [:]
    }

    /// The entitlements in the code signature of `bundle`.
    func entitlements(_ bundle: URL) throws -> [String: Any] {
        var code: SecStaticCode?
        try #require(SecStaticCodeCreateWithPath(bundle as CFURL, [], &code) == errSecSuccess)
        var info: CFDictionary?
        try #require(
            SecCodeCopySigningInformation(
                try #require(code), SecCSFlags(rawValue: kSecCSRequirementInformation), &info) == errSecSuccess)
        let found = info as? [String: Any]
        return found?[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
    }

    @Test("E7-S7e: the Safari app extension is built with build.py's Safari build in its Resources")
    func theSafariExtensionHoldsTheSafariBuild() throws {
        let appex = try products().appending(path: "LarsalSafari.appex/Contents")
        let data = try Data(contentsOf: appex.appending(path: "Info.plist"))
        let info = try #require(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        let point = info["NSExtension"] as? [String: Any]
        #expect(point?["NSExtensionPointIdentifier"] as? String == "com.apple.Safari.web-extension")
        #expect(point?["NSExtensionPrincipalClass"] as? String == "LarsalSafari.SafariWebExtensionHandler")
        #expect(info["CFBundleIdentifier"] as? String == "app.larsal.desktop.debug.safari")
        #expect(info["CFBundleURLTypes"] == nil, "APP-09.25-a: the app extension declares no URL scheme")
        let resources = appex.appending(path: "Resources")
        let manifest = try Data(contentsOf: resources.appending(path: "manifest.json"))
        let built = try #require(try JSONSerialization.jsonObject(with: manifest) as? [String: Any])
        let safari = (built["browser_specific_settings"] as? [String: Any])?["safari"] as? [String: Any]
        #expect(safari?["strict_min_version"] as? String == "18.4", "INT-11.2: the Safari build's minimum")
        #expect(built["key"] == nil && built["minimum_chrome_version"] == nil, "INT-11.2: no Chrome member")
        #expect((built["background"] as? [String: Any])?["scripts"] as? [String] == ["background.js"])
        // INT-11.1: every file as written, the background and the popup's page among them.
        let extensionFolder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appending(path: "../../extension").standardizedFileURL
        for name in ["background.js", "target.js", "popup/popup.html", "popup/popup.js"] {
            let shipped = try Data(contentsOf: resources.appending(path: name))
            #expect(try shipped == Data(contentsOf: extensionFolder.appending(path: name)), "\(name) as written")
        }
    }

    @Test("E7-S7e: an install build puts the app extension in Larsal.app/Contents/PlugIns; Debug's Larsal.app has none")
    func onlyAnInstallBuildPutsTheExtensionInsideLarsal() throws {
        let objects = try projectObjects()
        let targets = objects.values.filter { $0["isa"] as? String == "PBXNativeTarget" }
        let larsal = try #require(targets.first { $0["name"] as? String == "Larsal" })
        let phases = (larsal["buildPhases"] as? [String] ?? []).compactMap { objects[$0] }
        let embeds = phases.filter { $0["isa"] as? String == "PBXCopyFilesBuildPhase" }
        let files = embeds.flatMap { $0["files"] as? [String] ?? [] }.compactMap { objects[$0]?["fileRef"] as? String }
        #expect(embeds.count == 1 && embeds[0]["dstSubfolderSpec"] as? String == "13", "E7-S7e: into PlugIns")
        #expect(embeds.first?["runOnlyForDeploymentPostprocessing"] as? String == "1", "L1: install builds only")
        #expect(files.compactMap { objects[$0]?["path"] as? String } == ["LarsalSafari.appex"])
        let script = try String(contentsOf: macos().appending(path: "../scripts/repro-build.sh"), encoding: .utf8)
        #expect(script.contains("DEPLOYMENT_POSTPROCESSING=YES"), "the Release build installs, so it embeds")
        let plugIns = try products().appending(path: "Larsal.app/Contents/PlugIns").path
        #expect(!FileManager.default.fileExists(atPath: plugIns), "L1: the Debug Larsal.app tests launch holds none")
    }

    @Test("R2-7: the Safari package phase declares its inputs and output and makes Resources again from empty")
    func theSafariPackagePhaseMakesACleanCopy() throws {
        let phase = try #require(
            try projectObjects().values.first {
                $0["isa"] as? String == "PBXShellScriptBuildPhase" && $0["name"] as? String == "Safari package"
            })
        // build.py's files, Larsal's version and the word list in; the package's manifest out.
        let inputs = [
            "$(SRCROOT)/../extension", "$(SRCROOT)/../Cargo.toml",
            "$(SRCROOT)/../crates/larsal-core/src/generator/eff_large_wordlist.txt",
        ]
        #expect(phase["inputPaths"] as? [String] == inputs)
        let manifest = "$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/manifest.json"
        #expect(phase["outputPaths"] as? [String] == [manifest])
        // A clean copy: the Resources folder, which holds the package alone, is removed before the copy, so no
        // file an earlier build copied stays (C1-10).
        let lines = (phase["shellScript"] as? String ?? "").split(separator: "\n").map(String.init)
        let removed = lines.firstIndex(of: "rm -rf \"$out\" \"$res\"") ?? lines.count
        let copied = lines.firstIndex(of: "cp -R \"$out/.\" \"$res/\"") ?? -1
        #expect(removed < copied, "R2-7: Resources is removed before the package is copied in: \(lines)")
        #expect(lines.contains("res=\"${TARGET_BUILD_DIR:?}/${UNLOCALIZED_RESOURCES_FOLDER_PATH:?}\""))
    }

    @Test("R2-2, LD-332 (3): Larsal's launch makes its browser bridge with the group folder from Signing")
    func theLaunchTakesTheGroupFolderFromSigning() throws {
        // BrowserLaunch.browsers is the launch's call, built here (C1-02): a test launch gives the bridge the
        // stand-in folder and never asks for the container; another launch gives it the container's folder;
        // no team id, neither (INT-01.15). The bridge is made by a stand-in that records what it was given.
        let folder = ParityDemo.temporaryDirectory.appending(path: "r2-2-\(UUID().uuidString.prefix(8))").path
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let settings = Session().settings()
        var asked: [String] = []
        var made: [[String?]] = []
        let container = { (group: String) -> URL? in
            asked.append(group)
            return URL(fileURLWithPath: "/containers/\(group)")
        }
        let make = { (store: LarsalSettingsStore, team: String?, group: String?) -> Browsers in
            made.append([team, group])
            return Browsers.inFolder(settings: store, folder: folder)
        }
        let launch = { (team: String?, environment: [String: String]) in
            _ = BrowserLaunch.browsers(
                settings: settings, team: team, environment: environment, container: container, make: make)
        }
        launch("ABCDE12345", ["LARSAL_TEST_INSTANCE_DIR": "/tmp/t"])
        #expect(made == [["ABCDE12345", "/tmp/t/group"]] && asked.isEmpty, "F-258: \(made) \(asked)")
        launch("ABCDE12345", [:])
        #expect(made.last == ["ABCDE12345", "/containers/ABCDE12345.app.larsal.browser"])
        #expect(asked == ["ABCDE12345.app.larsal.browser"])
        launch(nil, [:])
        #expect(made.last == [nil, nil] && asked.count == 1, "INT-01.15")
        // AppDelegateLaunch.swift, which LarsalTests does not build, passes the settings alone, so the rest are
        // Signing's; no other Swift file of Larsal or its app extension calls containerURL.
        let text = try String(contentsOf: macos().appending(path: "Larsal/AppDelegateLaunch.swift"), encoding: .utf8)
        let lines = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        let calls = lines.filter { $0.contains("Browsers(") || $0.contains("BrowserLaunch.") }
        #expect(calls == ["let browsers = BrowserLaunch.browsers(settings: settings)"])
        var found: [String] = []
        for part in ["Larsal", "LarsalSafari"] {
            let root = macos().appending(path: part)
            for file in try FileManager.default.subpathsOfDirectory(atPath: root.path) where file.hasSuffix(".swift") {
                let code = try String(contentsOf: root.appending(path: file), encoding: .utf8)
                let count = code.components(separatedBy: "containerURL(").count - 1
                found += Array(repeating: "\(part)/\(file)", count: count)
            }
        }
        #expect(found == ["LarsalSafari/Signing.swift"], "LD-332 (3): containerURL is called in \(found)")
    }

    @Test("B7: the app group on Larsal and on its app extension, which alone is sandboxed")
    func theAppGroupIsOnBothAndOnlyTheExtensionIsSandboxed() throws {
        let larsal = try entitlements(try products().appending(path: "Larsal.app"))
        let appex = try entitlements(try products().appending(path: "LarsalSafari.appex"))
        let groups = try #require(appex["com.apple.security.application-groups"] as? [String])
        #expect(groups.count == 1 && groups[0].hasSuffix("app.larsal.browser"), "INT-01.13: \(groups)")
        #expect(larsal["com.apple.security.application-groups"] as? [String] == groups, "B7: the same group")
        #expect(appex["com.apple.security.app-sandbox"] as? Bool == true, "B7: the app extension is sandboxed")
        #expect(larsal["com.apple.security.app-sandbox"] == nil, "Larsal itself is not sandboxed")
        // This build is for testing: Xcode gives every sandboxed target these two exceptions so XCTest can
        // reach it (native runs 1 and 2), with exactly these values. Whether a Release build is free of them
        // is read in CANDIDATE-NOTES (repro-build.sh's proposed check), not here.
        let testing: [String: [String]] = [
            "com.apple.security.temporary-exception.files.absolute-path.read-only": ["/"],
            "com.apple.security.temporary-exception.mach-lookup.global-name": [
                "com.apple.testmanagerd", "com.apple.dt.testmanagerd.runner", "com.apple.coresymbolicationd",
            ],
        ]
        for (key, value) in testing where appex[key] != nil {
            #expect(appex[key] as? [String] == value, "only Xcode's testing exception: \(key)")
        }
        let allowed = Set(testing.keys).union([
            "com.apple.security.app-sandbox", "com.apple.security.application-groups",
            "com.apple.security.get-task-allow",
        ])
        #expect(Set(appex.keys).subtracting(allowed).isEmpty, "B7: only the group: \(appex.keys.sorted())")
    }

    @Test("LD-332 (3), F-258: a test launch never asks for the group's container; it gets the stand-in folder")
    func aTestLaunchNeverCallsContainerURL() {
        var asked: [String] = []
        let folder = Signing.groupFolder(team: "ABCDE12345", environment: ["LARSAL_TEST_INSTANCE_DIR": "/tmp/t"]) {
            asked.append($0)
            return URL(fileURLWithPath: "/Users/someone/Library/Group Containers/ABCDE12345.app.larsal.browser")
        }
        #expect(asked.isEmpty, "F-258: containerURL was called in a test launch for \(asked)")
        #expect(folder == "/tmp/t/group", "LD-332 (3): the stand-in folder under the test's instance folder")
    }

    @Test("LD-332 (3): a launch not started by a test asks for ‹team id›.app.larsal.browser; none without a team")
    func aNormalLaunchAsksForTheGroupContainer() {
        var asked: [String] = []
        let container = { (group: String) -> URL? in
            asked.append(group)
            return URL(fileURLWithPath: "/containers/\(group)")
        }
        let folder = Signing.groupFolder(team: "ABCDE12345", environment: [:], container: container)
        #expect(asked == ["ABCDE12345.app.larsal.browser"])
        #expect(folder == "/containers/ABCDE12345.app.larsal.browser")
        #expect(Signing.groupFolder(team: nil, environment: [:], container: container) == nil, "INT-01.15")
        #expect(asked.count == 1)
    }
}
