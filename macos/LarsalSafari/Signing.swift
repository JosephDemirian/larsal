import Foundation
import Security

/// Larsal's own code signature and its app group (INT-01.13, INT-01.15), for
/// Larsal and for its Safari app extension, which both build this file
/// (E7-S7e; moved here from AppDelegateLaunch.swift).
nonisolated enum Signing {
    /// The app group's name after the team id: `‹team id›.app.larsal.browser`.
    static let group = "app.larsal.browser"

    /// The team id this code is signed with; `nil` in an ad hoc or unsigned build.
    static func teamID() -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
            SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
            SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                == errSecSuccess,
            let info = info as? [String: Any]
        else { return nil }
        return info[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// The instance folder of a Debug launch started by a test
    /// (`LARSAL_TEST_INSTANCE_DIR`); always `nil` in a Release build, which
    /// reads no test variable.
    static func testInstance(_ environment: [String: String] = ProcessInfo.processInfo.environment) -> URL? {
        #if DEBUG
            return environment["LARSAL_TEST_INSTANCE_DIR"].map { URL(fileURLWithPath: $0) }
        #else
            return nil
        #endif
    }

    /// The app group `‹team id›.app.larsal.browser`'s container (INT-01.13),
    /// `nil` without a team id (INT-01.15). LD-332 (3), F-258: a launch
    /// started by a test never calls `containerURL`, which would make the
    /// container in the real Library; it gets the stand-in `group` folder
    /// under its instance folder, the one larsal-ffi's `Browsers::new` uses
    /// there too (INT-01.10).
    static func groupFolder(
        team: String?, environment: [String: String] = ProcessInfo.processInfo.environment,
        container: (String) -> URL? = Signing.container
    ) -> String? {
        if let instance = testInstance(environment) { return instance.appending(path: "group").path }
        return team.flatMap { container("\($0).\(group)")?.path }
    }

    /// The app group `name`'s container: the one call of `containerURL` in
    /// Larsal and its app extension (LD-332 (3)).
    static func container(_ name: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: name)
    }
}
