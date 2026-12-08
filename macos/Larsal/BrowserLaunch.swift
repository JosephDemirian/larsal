import Foundation
import LarsalCore

/// E7-S6 (INT-01): the browser bridge a launch makes, moved here from
/// AppDelegateLaunch.swift by E7-S7e (R2-2) so that LarsalTests builds it.
enum BrowserLaunch {
    /// The bridge for Larsal's `settings`, with the team id Larsal is signed
    /// with and the app group's folder from `Signing.groupFolder`: LD-332 (3),
    /// F-258, a launch started by a test never asks for the group's
    /// container. The launch passes the settings alone; LarsalTests gives
    /// stand-ins for the rest.
    static func browsers(
        settings: LarsalSettingsStore, team: String? = Signing.teamID(),
        environment: [String: String] = ProcessInfo.processInfo.environment,
        container: (String) -> URL? = Signing.container,
        make: (LarsalSettingsStore, String?, String?) -> Browsers = {
            Browsers(settings: $0, teamId: $1, groupFolder: $2)
        }
    ) -> Browsers {
        make(settings, team, Signing.groupFolder(team: team, environment: environment, container: container))
    }
}
